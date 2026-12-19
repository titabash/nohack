//! ほかのパスワードマネージャーからの直接の受け取り（macOS 26 以降、FIDO Credential Exchange）。
//!
//! 前のアプリで「データをほかのアプリに書き出す」→ NoHack を選ぶと、OS が NoHack に中身を渡す
//! （受け取りは Swift の橋渡し `macos/bridge/Exchange.swift`）。受け取った CXF の JSON は、
//! 確かめるまでこのプロセスのメモリーにだけ置き、画面は状態（`import_waiting`）を見て移行の画面を開く。
//! 確認と保存は、ファイルからの移行と同じ（[`crate::import`]）。

use std::sync::Mutex;

use zeroize::Zeroizing;

/// 受け取った JSON、または失敗の理由（画面に出す文）。
enum Received {
    Data(Zeroizing<Vec<u8>>),
    Failed(String),
}

static RECEIVED: Mutex<Option<Received>> = Mutex::new(None);
static ON_RECEIVE: Mutex<Option<Box<dyn Fn() + Send>>> = Mutex::new(None);

fn received() -> std::sync::MutexGuard<'static, Option<Received>> {
    RECEIVED.lock().unwrap_or_else(|e| e.into_inner())
}

/// 受け取りを待っている（画面が移行の画面を開くべき）か。
pub fn waiting() -> bool {
    received().is_some()
}

/// 受け取ったものを取り出す。JSON なら Ok、失敗していたら Err（画面に出す文）、何もなければ None。
pub fn take() -> Option<Result<Zeroizing<Vec<u8>>, String>> {
    received().take().map(|r| match r {
        Received::Data(d) => Ok(d),
        Received::Failed(m) => Err(m),
    })
}

/// 受け取りの準備をする。`on_receive` は受け取ったとき（失敗も含む）に呼ぶ（ウィンドウを出すなど）。
/// アプリのデリゲートができてから（setup の中で）呼ぶこと。
#[cfg(target_os = "macos")]
pub fn install(on_receive: impl Fn() + Send + 'static) {
    *ON_RECEIVE.lock().unwrap_or_else(|e| e.into_inner()) = Some(Box::new(on_receive));
    // SAFETY: Swift 側は受け口を覚えて、アプリのデリゲートにメソッドを足すだけ。メインスレッドで呼ぶ。
    let ok = unsafe { nohack_exchange_install(on_exchange) };
    if !ok {
        eprintln!("credential exchange: the app delegate was not ready");
    }
}

#[cfg(not(target_os = "macos"))]
pub fn install(_on_receive: impl Fn() + Send + 'static) {}

#[cfg(target_os = "macos")]
extern "C" {
    fn nohack_exchange_install(callback: extern "C" fn(*const u8, usize, *const std::ffi::c_char)) -> bool;
}

#[cfg(target_os = "macos")]
extern "C" fn on_exchange(data: *const u8, len: usize, error: *const std::ffi::c_char) {
    let result = if !data.is_null() {
        // SAFETY: Swift 側が、呼び出しの間だけ有効な len バイトを渡す。ここで写して持つ。
        Received::Data(Zeroizing::new(unsafe { std::slice::from_raw_parts(data, len) }.to_vec()))
    } else {
        // SAFETY: Swift 側が NUL 終端の文字列を渡す。
        let reason = if error.is_null() { String::new() } else { unsafe { std::ffi::CStr::from_ptr(error) }.to_string_lossy().into_owned() };
        Received::Failed(failure_message(&reason))
    };
    *received() = Some(result);
    if let Some(f) = ON_RECEIVE.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        f();
    }
}

fn failure_message(reason: &str) -> String {
    if reason == "token" {
        return i18n::tr!(
            "受け取りの情報が読めませんでした。前のアプリから、もう一度書き出してください。",
            "Couldn't read the transfer. Export again from your previous app."
        )
        .into();
    }
    let detail = reason.strip_prefix("failed: ").unwrap_or(reason);
    i18n::tr!("前のアプリから受け取れませんでした（{}）。", "Couldn't receive from your previous app ({}).").replace("{}", detail)
}

/// 検証用: OS を通さずに、受け取ったことにする。
#[cfg(test)]
pub fn receive_for_test(json: &[u8]) {
    *received() = Some(Received::Data(Zeroizing::new(json.to_vec())));
}
