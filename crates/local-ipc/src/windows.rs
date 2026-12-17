//! Windows の名前付きパイプ。
//!
//! - パイプには「作った利用者と SYSTEM だけ」のアクセス制御を付ける。別の利用者はつなげない。
//! - ネットワーク越しの接続は受けない。
//! - つなぐ側は、相手のプロセスが同じ利用者のものかを確かめる。アプリが動いていないあいだに
//!   別の利用者が同じ名前で待ち受けていても、そこへは何も送らない。
//! - 読み書きは重複入出力で行い、待つ上限を付けられるようにする。

use std::io;
use std::path::Path;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use sha2::{Digest, Sha256};
use windows::core::{Error, HSTRING, PCWSTR, PWSTR};
use windows::Win32::Foundation::{
    CloseHandle, LocalFree, ERROR_BROKEN_PIPE, ERROR_IO_PENDING, ERROR_NO_DATA, ERROR_PIPE_BUSY, ERROR_PIPE_CONNECTED,
    ERROR_PIPE_NOT_CONNECTED, GENERIC_READ, GENERIC_WRITE, HANDLE, HLOCAL, WAIT_OBJECT_0, WAIT_TIMEOUT, WIN32_ERROR,
};
use windows::Win32::Security::Authorization::{
    ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows::Win32::Security::{
    EqualSid, GetTokenInformation, TokenUser, PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
};
use windows::Win32::Storage::FileSystem::{
    CreateFileW, ReadFile, WriteFile, FILE_FLAG_FIRST_PIPE_INSTANCE, FILE_FLAG_OVERLAPPED, FILE_SHARE_NONE, OPEN_EXISTING,
    PIPE_ACCESS_DUPLEX, SECURITY_IDENTIFICATION, SECURITY_SQOS_PRESENT,
};
use windows::Win32::System::Pipes::{
    ConnectNamedPipe, CreateNamedPipeW, GetNamedPipeServerProcessId, WaitNamedPipeW, PIPE_READMODE_BYTE,
    PIPE_REJECT_REMOTE_CLIENTS, PIPE_TYPE_BYTE, PIPE_UNLIMITED_INSTANCES, PIPE_WAIT,
};
use windows::Win32::System::Threading::{
    CreateEventW, GetCurrentProcess, OpenProcess, OpenProcessToken, WaitForSingleObject, INFINITE,
    PROCESS_QUERY_LIMITED_INFORMATION,
};
use windows::Win32::System::IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED};

const BUFFER: u32 = 64 * 1024;

/// 閉じ忘れのないハンドル。
struct Handle(HANDLE);

// SAFETY: カーネルのハンドルは、どのスレッドからでも使える。
unsafe impl Send for Handle {}
// SAFETY: 同上。重複入出力では、操作ごとに別の OVERLAPPED とイベントを使う。
unsafe impl Sync for Handle {}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: このハンドルはここだけが持っている。
        let _ = unsafe { CloseHandle(self.0) };
    }
}

fn is(error: &Error, code: WIN32_ERROR) -> bool {
    error.code() == code.to_hresult()
}

/// パスから名前付きパイプの名前を作る。データの置き場所は利用者ごとに違うので、名前も利用者ごとに違う。
fn pipe_name(path: &Path) -> HSTRING {
    let digest = Sha256::digest(path.to_string_lossy().to_lowercase().as_bytes());
    HSTRING::from(format!(r"\\.\pipe\nohack-{}", hex::encode(&digest[..16])))
}

/// プロセスを動かしている利用者の識別子（SID）。中身は `TOKEN_USER` で、SID はその中を指す。
struct UserSid(Vec<u64>);

impl UserSid {
    fn of(process: HANDLE) -> io::Result<Self> {
        let mut token = HANDLE::default();
        // SAFETY: token は有効な書き込み先。
        unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) }?;
        let token = Handle(token);
        let mut needed = 0u32;
        // SAFETY: 大きさを問い合わせるだけ（失敗して必要な大きさが返る）。
        let _ = unsafe { GetTokenInformation(token.0, TokenUser, None, 0, &mut needed) };
        if needed == 0 {
            return Err(io::Error::last_os_error());
        }
        // u64 の配列にして、構造体に必要な整列を満たす。
        let mut buffer = vec![0u64; (needed as usize).div_ceil(8)];
        // SAFETY: buffer は needed バイト以上あり、書き込める。
        unsafe { GetTokenInformation(token.0, TokenUser, Some(buffer.as_mut_ptr().cast()), needed, &mut needed) }?;
        Ok(Self(buffer))
    }

    fn sid(&self) -> PSID {
        // SAFETY: buffer の先頭には GetTokenInformation が書いた TOKEN_USER がある。
        unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
    }

    fn text(&self) -> io::Result<String> {
        let mut text = PWSTR::null();
        // SAFETY: sid は有効。text は有効な書き込み先で、返った文字列は LocalFree で解放する。
        unsafe { ConvertSidToStringSidW(self.sid(), &mut text) }?;
        // SAFETY: text は上で得た NUL 終端の文字列。
        let string = unsafe { text.to_string() };
        // SAFETY: text は LocalAlloc で確保されたもの。
        unsafe { LocalFree(Some(HLOCAL(text.0.cast()))) };
        string.map_err(|_| io::ErrorKind::InvalidData.into())
    }

    fn same_as(&self, other: &Self) -> bool {
        // SAFETY: どちらも有効な SID。
        unsafe { EqualSid(self.sid(), other.sid()) }.is_ok()
    }
}

/// 「この利用者と SYSTEM だけ」のアクセス制御。
struct OwnerOnly(PSECURITY_DESCRIPTOR);

// SAFETY: 作ったあとは読むだけのメモリ。
unsafe impl Send for OwnerOnly {}
// SAFETY: 同上。
unsafe impl Sync for OwnerOnly {}

impl OwnerOnly {
    fn new() -> io::Result<Self> {
        // SAFETY: 自分のプロセスを指す擬似ハンドルで、閉じる必要はない。
        let me = UserSid::of(unsafe { GetCurrentProcess() })?;
        let sddl = HSTRING::from(format!("D:P(A;;GA;;;{})(A;;GA;;;SY)", me.text()?));
        let mut descriptor = PSECURITY_DESCRIPTOR::default();
        // SAFETY: descriptor は有効な書き込み先。返ったメモリは LocalFree で解放する。
        unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(&sddl, SDDL_REVISION_1, &mut descriptor, None) }?;
        Ok(Self(descriptor))
    }

    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0 .0,
            bInheritHandle: false.into(),
        }
    }
}

impl Drop for OwnerOnly {
    fn drop(&mut self) {
        // SAFETY: LocalAlloc で確保されたメモリで、ここだけが持っている。
        unsafe { LocalFree(Some(HLOCAL(self.0 .0))) };
    }
}

fn event() -> io::Result<Handle> {
    // SAFETY: 名前のない、手動リセットのイベントを作るだけ。
    Ok(Handle(unsafe { CreateEventW(None, true, false, PCWSTR::null()) }?))
}

fn millis(timeout: Option<Duration>) -> u32 {
    match timeout {
        Some(t) => u32::try_from(t.as_millis()).unwrap_or(INFINITE - 1).clamp(1, INFINITE - 1),
        None => INFINITE,
    }
}

/// 重複入出力を 1 つ始めて、終わるか時間切れになるまで待つ。転送したバイト数を返す。
///
/// 返るときには、操作は終わっているか取り消し済みで、カーネルは `start` に渡したバッファも
/// OVERLAPPED も参照していない。
fn overlapped(
    pipe: HANDLE,
    wake: &Handle,
    timeout: Option<Duration>,
    start: impl FnOnce(*mut OVERLAPPED) -> windows::core::Result<()>,
) -> windows::core::Result<Option<u32>> {
    let mut state = OVERLAPPED { hEvent: wake.0, ..Default::default() };
    let mut transferred = 0u32;
    match start(&mut state) {
        Ok(()) => {}
        Err(e) if is(&e, ERROR_IO_PENDING) => {
            // SAFETY: wake は有効なイベント。
            let waited = unsafe { WaitForSingleObject(wake.0, millis(timeout)) };
            if waited == WAIT_TIMEOUT {
                // SAFETY: state はこの操作のもの。取り消しが済むまで待ってから返る。
                unsafe {
                    let _ = CancelIoEx(pipe, Some(&state));
                    // 取り消しより先に終わっていたら、その結果を返す（届いたデータを捨てない）。
                    return match GetOverlappedResult(pipe, &state, &mut transferred, true) {
                        Ok(()) => Ok(Some(transferred)),
                        Err(_) => Ok(None),
                    };
                }
            }
            if waited != WAIT_OBJECT_0 {
                return Err(Error::from_thread());
            }
        }
        Err(e) => return Err(e),
    }
    // SAFETY: 操作は終わっている。state と transferred は有効。
    unsafe { GetOverlappedResult(pipe, &state, &mut transferred, false) }?;
    Ok(Some(transferred))
}

pub struct Listener {
    name: HSTRING,
    access: OwnerOnly,
    /// 次の接続を受ける口。いつも 1 つ用意しておく（なくなると、つなぐ側が「相手がいない」と見る）。
    next: Mutex<Option<Handle>>,
}

impl Listener {
    pub fn bind(path: &Path) -> io::Result<Self> {
        let listener = Self { name: pipe_name(path), access: OwnerOnly::new()?, next: Mutex::new(None) };
        // 最初の口は「この名前を初めて作る」指定で作る。先に誰かが待ち受けていれば失敗する。
        let first = listener.instance(true)?;
        *listener.next.lock().unwrap_or_else(|e| e.into_inner()) = Some(first);
        Ok(listener)
    }

    fn instance(&self, first: bool) -> io::Result<Handle> {
        let mut open = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED;
        if first {
            open |= FILE_FLAG_FIRST_PIPE_INSTANCE;
        }
        let attributes = self.access.attributes();
        // SAFETY: 名前と attributes は呼び出しのあいだ生きている。
        let pipe = unsafe {
            CreateNamedPipeW(
                &self.name,
                open,
                PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                PIPE_UNLIMITED_INSTANCES,
                BUFFER,
                BUFFER,
                0,
                Some(&attributes),
            )
        };
        if pipe.is_invalid() {
            return Err(io::Error::last_os_error());
        }
        Ok(Handle(pipe))
    }

    pub fn accept(&self) -> io::Result<Stream> {
        let taken = self.next.lock().unwrap_or_else(|e| e.into_inner()).take();
        let pipe = match taken {
            Some(pipe) => pipe,
            None => self.instance(false)?,
        };
        let wake = event()?;
        // SAFETY: pipe は有効。state は overlapped が用意し、操作が終わるまで保つ。
        let connected = overlapped(pipe.0, &wake, None, |state| unsafe { ConnectNamedPipe(pipe.0, Some(state)) });
        match connected {
            Ok(_) => {}
            // 待ち始める前に相手がつないでいた。
            Err(e) if is(&e, ERROR_PIPE_CONNECTED) => {}
            Err(e) => return Err(e.into()),
        }
        // 次の接続のための口を、返す前に用意する。
        let next = self.instance(false)?;
        *self.next.lock().unwrap_or_else(|e| e.into_inner()) = Some(next);
        Stream::new(pipe)
    }
}

struct Shared {
    pipe: Handle,
    read_timeout: Mutex<Option<Duration>>,
    write_timeout: Mutex<Option<Duration>>,
}

pub struct Stream {
    shared: Arc<Shared>,
    /// この値の読み書きが終わったことを知らせるイベント。`try_clone` した側は別のものを持つ。
    wake: Handle,
}

impl Stream {
    fn new(pipe: Handle) -> io::Result<Self> {
        let shared = Shared { pipe, read_timeout: Mutex::new(None), write_timeout: Mutex::new(None) };
        Ok(Self { shared: Arc::new(shared), wake: event()? })
    }

    pub fn connect(path: &Path) -> io::Result<Self> {
        let name = pipe_name(path);
        for _ in 0..5 {
            // SAFETY: 名前は呼び出しのあいだ生きている。
            let opened = unsafe {
                CreateFileW(
                    &name,
                    GENERIC_READ.0 | GENERIC_WRITE.0,
                    FILE_SHARE_NONE,
                    None,
                    OPEN_EXISTING,
                    // 相手に、こちらの権限で動くこと（なりすまし）を許さない。
                    FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION,
                    None,
                )
            };
            match opened {
                Ok(pipe) => {
                    let pipe = Handle(pipe);
                    same_user_serves(&pipe)?;
                    return Self::new(pipe);
                }
                // 口がすべて使用中。空くのを少し待って、もう一度試す。
                Err(e) if is(&e, ERROR_PIPE_BUSY) => {
                    // SAFETY: 名前は呼び出しのあいだ生きている。
                    let _ = unsafe { WaitNamedPipeW(&name, 2000) };
                }
                Err(e) => return Err(e.into()),
            }
        }
        Err(io::ErrorKind::TimedOut.into())
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        *self.shared.read_timeout.lock().unwrap_or_else(|e| e.into_inner()) = timeout;
        Ok(())
    }

    pub fn set_write_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        *self.shared.write_timeout.lock().unwrap_or_else(|e| e.into_inner()) = timeout;
        Ok(())
    }

    pub fn try_clone(&self) -> io::Result<Self> {
        Ok(Self { shared: Arc::clone(&self.shared), wake: event()? })
    }

    pub fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let pipe = self.shared.pipe.0;
        let timeout = *self.shared.read_timeout.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: buf と state は、overlapped が返るまで有効（返るときには操作は終わっている）。
        let done = overlapped(pipe, &self.wake, timeout, |state| unsafe { ReadFile(pipe, Some(buf), None, Some(state)) });
        match done {
            Ok(Some(n)) => Ok(n as usize),
            Ok(None) => Err(io::ErrorKind::TimedOut.into()),
            // 相手が閉じた。
            Err(e) if is(&e, ERROR_BROKEN_PIPE) || is(&e, ERROR_PIPE_NOT_CONNECTED) || is(&e, ERROR_NO_DATA) => Ok(0),
            Err(e) => Err(e.into()),
        }
    }

    pub fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        let pipe = self.shared.pipe.0;
        let timeout = *self.shared.write_timeout.lock().unwrap_or_else(|e| e.into_inner());
        // SAFETY: buf と state は、overlapped が返るまで有効（返るときには操作は終わっている）。
        let done = overlapped(pipe, &self.wake, timeout, |state| unsafe { WriteFile(pipe, Some(buf), None, Some(state)) });
        match done {
            Ok(Some(n)) => Ok(n as usize),
            Ok(None) => Err(io::ErrorKind::TimedOut.into()),
            Err(e) if is(&e, ERROR_BROKEN_PIPE) || is(&e, ERROR_PIPE_NOT_CONNECTED) || is(&e, ERROR_NO_DATA) => {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            Err(e) => Err(e.into()),
        }
    }

    pub fn flush(&mut self) -> io::Result<()> {
        // 書いたものはすぐ相手に届く。FlushFileBuffers は相手が読み終えるまで止まるので使わない。
        Ok(())
    }
}

/// つないだ先で待ち受けているのが、自分と同じ利用者のプロセスかを確かめる。
fn same_user_serves(pipe: &Handle) -> io::Result<()> {
    let mut process_id = 0u32;
    // SAFETY: pipe は有効。process_id は有効な書き込み先。
    unsafe { GetNamedPipeServerProcessId(pipe.0, &mut process_id) }?;
    // SAFETY: 開いたハンドルは Handle が閉じる。
    let server = Handle(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, process_id) }?);
    let theirs = UserSid::of(server.0)?;
    // SAFETY: 自分のプロセスを指す擬似ハンドルで、閉じる必要はない。
    let mine = UserSid::of(unsafe { GetCurrentProcess() })?;
    if theirs.same_as(&mine) {
        Ok(())
    } else {
        Err(io::ErrorKind::PermissionDenied.into())
    }
}
