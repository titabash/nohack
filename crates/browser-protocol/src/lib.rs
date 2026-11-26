//! ブラウザ拡張とデスクトップアプリの間の通信形式。
//!
//! 経路: 拡張 ⇄（Native Messaging）⇄ 仲介プログラム ⇄（Unix ソケット）⇄ デスクトップアプリ
//!
//! - 拡張と仲介プログラムは Vault にも鍵にも触れない。中継するだけ。
//! - どの項目を返すかはデスクトップアプリが決める。ページのオリジンと項目の URL の
//!   オリジンが完全に一致し、Vault が解錠中のときだけ認証情報を返す。
//! - 呼び出し元の拡張の識別子は Chrome が仲介プログラムに渡す値を使う。拡張の自己申告は使わない。
//!
//! この crate は Vault に依存しない。仲介プログラムに余計な権限とコードを持たせないため。

#![forbid(unsafe_code)]

use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Native Messaging のホスト名。拡張とホストのマニフェストで一致させる。
pub const HOST_NAME: &str = "com.moontechnica.nohack";
/// デスクトップアプリの識別子。データ置き場の場所を決める。
pub const APP_IDENTIFIER: &str = "com.moontechnica.nohack.dev";
/// 開発用の拡張の識別子（`extension/manifest.json` の `key` から決まる）。
pub const DEV_EXTENSION_ID: &str = "hegckmhilbokehmpffklegbddlknokfo";
const SOCKET_NAME: &str = "bridge.sock";
/// 1 メッセージの上限。Chrome 側の上限（ホスト→拡張 1MB）より十分小さくする。
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;

/// 拡張が送る要求。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    Status,
    /// このオリジンに一致する項目の一覧（パスワードは含まない）。
    Query { origin: String },
    /// 1 項目の認証情報。項目のオリジンが `origin` と一致するときだけ返る。
    Fill { id: String, origin: String },
}

/// 仲介プログラムがデスクトップアプリへ送る形。`caller` は Chrome が渡した呼び出し元。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub caller: String,
    pub request: Request,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedItem {
    pub id: String,
    pub title: String,
    pub username: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// デスクトップアプリが起動していない、または応答しない。
    Unavailable,
    /// 呼び出し元の拡張が許可されていない。
    NotAllowed,
    Locked,
    /// Vault がまだ作られていない。
    NoVault,
    /// 自動入力の対象にできないページ（https 以外など）。
    UnsupportedPage,
    /// 項目がない、またはこのページのものではない。区別しない。
    NotFound,
    /// 利用者がデスクトップアプリで許可しなかった（時間切れ、確認待ちが重なった場合を含む）。
    Denied,
    BadRequest,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Status { exists: bool, unlocked: bool },
    Items { items: Vec<MatchedItem> },
    Credentials { username: String, password: String },
    Error { code: ErrorCode },
}

impl Response {
    pub fn error(code: ErrorCode) -> Self {
        Self::Error { code }
    }
}

/// 拡張の識別子から、Chrome が仲介プログラムに渡す呼び出し元の文字列を作る。
pub fn extension_origin(extension_id: &str) -> String {
    format!("chrome-extension://{extension_id}/")
}

/// デスクトップアプリのデータ置き場。`NOHACK_DATA_DIR` があればそれを使う。
pub fn data_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("NOHACK_DATA_DIR") {
        return Some(PathBuf::from(dir));
    }
    let home = PathBuf::from(std::env::var_os("HOME")?);
    #[cfg(target_os = "macos")]
    return Some(home.join("Library/Application Support").join(APP_IDENTIFIER));
    #[cfg(not(target_os = "macos"))]
    return Some(home.join(".local/share").join(APP_IDENTIFIER));
}

pub fn socket_path() -> Option<PathBuf> {
    Some(data_dir()?.join(SOCKET_NAME))
}

/// 自動入力の照合に使うオリジン（`https://example.com` の形）。
///
/// https だけを対象にする。http は自分の端末（localhost）に限る。
/// 照合は完全一致で、サブドメインや似た名前を同じものとして扱わない。
/// フィッシング対策の要なので、緩めるときは慎重に。
pub fn web_origin(input: &str) -> Option<String> {
    let input = input.trim();
    if input.is_empty() {
        return None;
    }
    // 利用者が "github.com" のように書いた場合は https とみなす。
    let with_scheme = if input.contains("://") { input.to_owned() } else { format!("https://{input}") };
    let url = url::Url::parse(&with_scheme).ok()?;
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let host = url.host()?;
    let local = match &host {
        url::Host::Domain(d) => *d == "localhost",
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
    };
    match url.scheme() {
        "https" => {}
        "http" if local => {}
        _ => return None,
    }
    Some(url.origin().ascii_serialization())
}

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("stream closed")]
    Closed,
    #[error("message is larger than {MAX_MESSAGE_BYTES} bytes")]
    TooLarge,
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid json: {0}")]
    Json(#[from] serde_json::Error),
}

/// Native Messaging の 1 メッセージを読む（長さ 4 バイト + JSON）。
pub fn read_native_message(reader: &mut impl Read) -> Result<Vec<u8>, FrameError> {
    let mut len = [0u8; 4];
    match reader.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(FrameError::Closed),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_ne_bytes(len) as usize;
    if len > MAX_MESSAGE_BYTES {
        return Err(FrameError::TooLarge);
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    Ok(body)
}

pub fn write_native_message(writer: &mut impl Write, value: &impl Serialize) -> Result<(), FrameError> {
    let body = serde_json::to_vec(value)?;
    if body.len() > MAX_MESSAGE_BYTES {
        return Err(FrameError::TooLarge);
    }
    writer.write_all(&(body.len() as u32).to_ne_bytes())?;
    writer.write_all(&body)?;
    writer.flush()?;
    Ok(())
}

/// ソケット上の 1 メッセージを読む（改行区切りの JSON）。上限を超える行は読み切らずに拒否する。
pub fn read_line_message(reader: &mut impl io::BufRead) -> Result<Vec<u8>, FrameError> {
    let mut line = Vec::new();
    let read = reader.take(MAX_MESSAGE_BYTES as u64 + 1).read_until(b'\n', &mut line)?;
    if read == 0 {
        return Err(FrameError::Closed);
    }
    if line.last() != Some(&b'\n') {
        return Err(if line.len() > MAX_MESSAGE_BYTES { FrameError::TooLarge } else { FrameError::Closed });
    }
    line.pop();
    Ok(line)
}

pub fn write_line_message(writer: &mut impl Write, value: &impl Serialize) -> Result<(), FrameError> {
    let mut body = serde_json::to_vec(value)?;
    body.push(b'\n');
    writer.write_all(&body)?;
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn origins_are_normalized() {
        assert_eq!(web_origin("https://github.com/login?x=1").as_deref(), Some("https://github.com"));
        assert_eq!(web_origin("github.com").as_deref(), Some("https://github.com"));
        assert_eq!(web_origin(" HTTPS://GitHub.com:443/ ").as_deref(), Some("https://github.com"));
        assert_eq!(web_origin("https://example.com:8443").as_deref(), Some("https://example.com:8443"));
        assert_eq!(web_origin("http://localhost:3000/app").as_deref(), Some("http://localhost:3000"));
        assert_eq!(web_origin("http://127.0.0.1:8080").as_deref(), Some("http://127.0.0.1:8080"));
        // 国際化ドメインは Punycode に正規化される（見た目が似た文字を別物として扱う）
        assert_eq!(web_origin("https://bücher.example").as_deref(), Some("https://xn--bcher-kva.example"));
    }

    #[test]
    fn unsafe_or_unsupported_pages_have_no_origin() {
        for input in [
            "",
            "http://example.com",
            "ftp://example.com",
            "file:///etc/passwd",
            "chrome://settings",
            "javascript:alert(1)",
            "data:text/html,hi",
            "https://user:pass@example.com",
            "https://",
            "about:blank",
        ] {
            assert_eq!(web_origin(input), None, "{input}");
        }
    }

    #[test]
    fn lookalikes_do_not_match() {
        let real = web_origin("https://github.com").unwrap();
        for fake in [
            "https://github.com.evil.example",
            "https://evil.example/github.com",
            "https://login.github.com",
            "https://github.com:8443",
            "https://github.com@evil.example",
            "https://gíthub.com",
            "http://localhost",
        ] {
            assert_ne!(web_origin(fake), Some(real.clone()), "{fake}");
        }
    }

    #[test]
    fn requests_use_the_wire_names_the_extension_sends() {
        let q: Request = serde_json::from_str(r#"{"type":"query","origin":"https://a.example"}"#).unwrap();
        assert_eq!(q, Request::Query { origin: "https://a.example".into() });
        let f: Request = serde_json::from_str(r#"{"type":"fill","id":"abc","origin":"https://a.example"}"#).unwrap();
        assert_eq!(f, Request::Fill { id: "abc".into(), origin: "https://a.example".into() });
        assert!(serde_json::from_str::<Request>(r#"{"type":"dump_all"}"#).is_err());
        assert_eq!(
            serde_json::to_string(&Response::error(ErrorCode::Locked)).unwrap(),
            r#"{"type":"error","code":"locked"}"#
        );
    }

    #[test]
    fn native_framing_round_trips_and_limits_size() {
        let mut buf = Vec::new();
        write_native_message(&mut buf, &Request::Status).unwrap();
        let mut cursor = Cursor::new(buf);
        assert_eq!(read_native_message(&mut cursor).unwrap(), br#"{"type":"status"}"#);
        assert!(matches!(read_native_message(&mut cursor), Err(FrameError::Closed)));

        let mut huge = ((MAX_MESSAGE_BYTES + 1) as u32).to_ne_bytes().to_vec();
        huge.extend_from_slice(b"{}");
        assert!(matches!(read_native_message(&mut Cursor::new(huge)), Err(FrameError::TooLarge)));
    }

    #[test]
    fn line_framing_round_trips_and_limits_size() {
        let mut buf = Vec::new();
        write_line_message(&mut buf, &Request::Status).unwrap();
        write_line_message(&mut buf, &Request::Status).unwrap();
        let mut cursor = Cursor::new(buf);
        assert_eq!(read_line_message(&mut cursor).unwrap(), br#"{"type":"status"}"#);
        assert_eq!(read_line_message(&mut cursor).unwrap(), br#"{"type":"status"}"#);
        assert!(matches!(read_line_message(&mut cursor), Err(FrameError::Closed)));

        let endless = vec![b'a'; MAX_MESSAGE_BYTES * 2];
        assert!(matches!(read_line_message(&mut Cursor::new(endless)), Err(FrameError::TooLarge)));
        assert!(matches!(read_line_message(&mut Cursor::new(b"partial".to_vec())), Err(FrameError::Closed)));
    }
}
