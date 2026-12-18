//! Chrome の Native Messaging ホスト。
//!
//! Chrome が拡張の要求ごとに起動する小さな中継プログラム。標準入力で受けた要求を
//! デスクトップアプリのソケットへ渡し、応答を標準出力へ返す。Vault にも鍵にも触れない。
//!
//! Chrome は第 1 引数に呼び出し元（`chrome-extension://<id>/`）を渡す。これをそのまま
//! デスクトップアプリへ伝え、許可するかどうかはアプリが決める。拡張が送ってきた内容に
//! 呼び出し元の情報が含まれていても使わない。
//!
//! 使い方:
//!   nohack-native-host install    Chrome にこのホストを登録する（マニフェストを書き込む。
//!                                 Windows ではレジストリにその場所も書く）
//!   nohack-native-host manifest   登録内容を表示するだけ

#![forbid(unsafe_code)]

use std::io::{self, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use local_ipc::Stream;

use browser_protocol::{
    extension_origin, read_line_message, read_native_message, socket_path, write_line_message, write_native_message,
    Envelope, ErrorCode, FrameError, Request, Response, DEV_EXTENSION_ID, HOST_NAME,
};

fn manifest(executable: &Path) -> serde_json::Value {
    serde_json::json!({
        "name": HOST_NAME,
        "description": "NoHack browser bridge",
        "path": executable,
        "type": "stdio",
        "allowed_origins": [extension_origin(DEV_EXTENSION_ID)],
    })
}

/// マニフェストの置き場所。macOS と Linux では Chrome が決まった場所を探す。Windows では
/// 置き場所をレジストリで知らせるので、アプリのデータ置き場に書く。
#[cfg(not(windows))]
fn chrome_manifest_path() -> Option<PathBuf> {
    let home = PathBuf::from(std::env::var_os("HOME")?);
    #[cfg(target_os = "macos")]
    let dir = home.join("Library/Application Support/Google/Chrome/NativeMessagingHosts");
    #[cfg(not(target_os = "macos"))]
    let dir = home.join(".config/google-chrome/NativeMessagingHosts");
    Some(dir.join(format!("{HOST_NAME}.json")))
}
#[cfg(windows)]
fn chrome_manifest_path() -> Option<PathBuf> {
    Some(browser_protocol::data_dir()?.join("NativeMessagingHosts").join(format!("{HOST_NAME}.json")))
}

/// Windows のパスから、`canonicalize` が付ける `\\?\` を外す（Chrome はこの形のパスを起動できない）。
fn plain_path(path: PathBuf) -> PathBuf {
    match path.to_str().and_then(|s| s.strip_prefix(r"\\?\")) {
        Some(rest) if !rest.starts_with("UNC\\") => PathBuf::from(rest),
        _ => path,
    }
}

/// マニフェストの場所を Chrome に知らせる。Windows だけ必要で、この利用者のレジストリに書く。
#[cfg(not(windows))]
fn register(_manifest: &Path) -> io::Result<()> {
    Ok(())
}
#[cfg(windows)]
fn register(manifest: &Path) -> io::Result<()> {
    // PATH 上の別物を拾わないよう、Windows の場所にある reg.exe を名指しする。
    let reg = PathBuf::from(std::env::var_os("SystemRoot").ok_or(io::ErrorKind::NotFound)?).join("System32").join("reg.exe");
    let key = format!(r"HKCU\Software\Google\Chrome\NativeMessagingHosts\{HOST_NAME}");
    let status = std::process::Command::new(reg)
        .args(["add", &key, "/ve", "/t", "REG_SZ", "/d"])
        .arg(manifest)
        .arg("/f")
        .stdout(std::process::Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("reg.exe failed"))
    }
}

/// 1 つの要求をデスクトップアプリへ渡して応答を得る。失敗はすべて「使えない」として返す。
fn forward(socket: &Path, caller: &str, request: Request) -> Response {
    let attempt = || -> Result<Response, FrameError> {
        let stream = Stream::connect(socket)?;
        // 認証情報の要求は、利用者がデスクトップアプリで確認するまで応答が返らない。
        stream.set_read_timeout(Some(Duration::from_secs(130)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let mut writer = stream.try_clone()?;
        write_line_message(&mut writer, &Envelope { caller: caller.to_owned(), request })?;
        let line = read_line_message(&mut BufReader::new(stream))?;
        Ok(serde_json::from_slice(&line)?)
    };
    attempt().unwrap_or(Response::error(ErrorCode::Unavailable))
}

/// 入力が閉じるまで中継する。
fn relay(socket: &Path, caller: &str, input: &mut impl Read, output: &mut impl Write) -> Result<(), FrameError> {
    loop {
        let body = match read_native_message(input) {
            Ok(body) => body,
            Err(FrameError::Closed) => return Ok(()),
            Err(e) => return Err(e),
        };
        let response = match serde_json::from_slice::<Request>(&body) {
            Ok(request) => forward(socket, caller, request),
            Err(_) => Response::error(ErrorCode::BadRequest),
        };
        write_native_message(output, &response)?;
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let executable = match std::env::current_exe().and_then(|p| p.canonicalize()) {
        Ok(path) => plain_path(path),
        Err(e) => {
            eprintln!("cannot locate this executable: {e}");
            return ExitCode::FAILURE;
        }
    };
    match args.first().map(String::as_str) {
        Some("manifest") => {
            println!("{:#}", manifest(&executable));
            ExitCode::SUCCESS
        }
        Some("install") => {
            let Some(path) = chrome_manifest_path() else {
                eprintln!("cannot find where to put the manifest (HOME or APPDATA is not set)");
                return ExitCode::FAILURE;
            };
            let write = || -> io::Result<()> {
                if let Some(dir) = path.parent() {
                    std::fs::create_dir_all(dir)?;
                }
                std::fs::write(&path, format!("{:#}\n", manifest(&executable)))?;
                register(&path)
            };
            match write() {
                Ok(()) => {
                    println!("installed: {}", path.display());
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("failed to install {}: {e}", path.display());
                    ExitCode::FAILURE
                }
            }
        }
        // Chrome からの起動。第 1 引数が呼び出し元。
        Some(caller) if caller.starts_with("chrome-extension://") => {
            let Some(socket) = socket_path() else { return ExitCode::FAILURE };
            match relay(&socket, caller, &mut io::stdin().lock(), &mut io::stdout().lock()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(_) => ExitCode::FAILURE,
            }
        }
        _ => {
            eprintln!("usage: nohack-native-host install | manifest");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, Cursor};
    use local_ipc::Listener;

    /// デスクトップアプリの代わりに、受け取った封筒をそのまま検査して決まった応答を返す。
    fn fake_app(path: &Path, expect_caller: &'static str) {
        let listener = Listener::bind(path).unwrap();
        std::thread::spawn(move || {
            for stream in listener.incoming().flatten() {
                let mut writer = stream.try_clone().unwrap();
                let mut line = String::new();
                BufReader::new(stream).read_line(&mut line).unwrap();
                let envelope: Envelope = serde_json::from_str(&line).unwrap();
                let response = if envelope.caller == expect_caller {
                    Response::Status { exists: true, unlocked: false }
                } else {
                    Response::error(ErrorCode::NotAllowed)
                };
                write_line_message(&mut writer, &response).unwrap();
            }
        });
    }

    #[test]
    fn the_verbatim_prefix_is_removed_from_local_paths_only() {
        assert_eq!(plain_path(PathBuf::from(r"\\?\C:\Program Files\NoHack\host.exe")), PathBuf::from(r"C:\Program Files\NoHack\host.exe"));
        assert_eq!(plain_path(PathBuf::from(r"\\?\UNC\server\share\host.exe")), PathBuf::from(r"\\?\UNC\server\share\host.exe"));
        assert_eq!(plain_path(PathBuf::from("/usr/local/bin/host")), PathBuf::from("/usr/local/bin/host"));
    }

    fn frames(messages: &[&str]) -> Cursor<Vec<u8>> {
        let mut buf = Vec::new();
        for m in messages {
            buf.extend_from_slice(&(m.len() as u32).to_ne_bytes());
            buf.extend_from_slice(m.as_bytes());
        }
        Cursor::new(buf)
    }

    fn responses(bytes: Vec<u8>) -> Vec<Response> {
        let mut cursor = Cursor::new(bytes);
        let mut out = Vec::new();
        while let Ok(body) = read_native_message(&mut cursor) {
            out.push(serde_json::from_slice(&body).unwrap());
        }
        out
    }

    #[test]
    fn relays_requests_and_never_trusts_a_caller_claimed_by_the_extension() {
        let dir = PathBuf::from(format!("/tmp/nh-host-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("bridge.sock");
        fake_app(&socket, "chrome-extension://real/");

        // 拡張が caller を名乗っても無視され、Chrome が渡した値だけが使われる
        let mut input = frames(&[
            r#"{"type":"status"}"#,
            r#"{"type":"status","caller":"chrome-extension://real/"}"#,
            r#"{"type":"nonsense"}"#,
            "not json",
        ]);
        let mut output = Vec::new();
        relay(&socket, "chrome-extension://other/", &mut input, &mut output).unwrap();
        assert_eq!(
            responses(output),
            [
                Response::error(ErrorCode::NotAllowed),
                Response::error(ErrorCode::NotAllowed),
                Response::error(ErrorCode::BadRequest),
                Response::error(ErrorCode::BadRequest),
            ]
        );

        let mut output = Vec::new();
        relay(&socket, "chrome-extension://real/", &mut frames(&[r#"{"type":"status"}"#]), &mut output).unwrap();
        assert_eq!(responses(output), [Response::Status { exists: true, unlocked: false }]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn reports_unavailable_when_the_app_is_not_running() {
        let mut output = Vec::new();
        let socket = Path::new("/tmp/nh-host-no-such-socket");
        relay(socket, "chrome-extension://real/", &mut frames(&[r#"{"type":"status"}"#]), &mut output).unwrap();
        assert_eq!(responses(output), [Response::error(ErrorCode::Unavailable)]);
    }

    #[test]
    fn manifest_allows_only_our_extension() {
        let m = manifest(Path::new("/opt/nohack/nohack-native-host"));
        assert_eq!(m["name"], HOST_NAME);
        assert_eq!(m["type"], "stdio");
        assert_eq!(m["allowed_origins"], serde_json::json!([extension_origin(DEV_EXTENSION_ID)]));
    }
}
