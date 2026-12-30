//! NoHack のサーバーと話すための、最小の HTTP。中身は知らない。
//!
//! 送るのは本文だけ。端末やアプリの種類が分かる見出し（User-Agent など）は付けない。

#![forbid(unsafe_code)]

use std::io::Read;
use std::time::Duration;

/// サーバーの住所として受け付けるか。暗号化していない通信は、この端末の上での試験だけ。
pub fn valid_origin(origin: &str) -> bool {
    let local = |rest: &str| {
        let host = rest.split(':').next().unwrap_or_default();
        host == "localhost" || host == "127.0.0.1"
    };
    let plain = |rest: &str| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'));
    match (origin.strip_prefix("https://"), origin.strip_prefix("http://")) {
        (Some(rest), _) => plain(rest),
        (_, Some(rest)) => plain(rest) && local(rest),
        _ => false,
    }
}

fn client() -> Option<reqwest::blocking::Client> {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let builder = reqwest::blocking::Client::builder().timeout(Duration::from_secs(30)).redirect(reqwest::redirect::Policy::none());
    // Android では、OS の証明書を使うのに Java 側の準備が要る。代わりに、Mozilla の一覧を持つ。
    #[cfg(target_os = "android")]
    let builder = {
        let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
        builder.tls_backend_preconfigured(rustls::ClientConfig::builder().with_root_certificates(roots).with_no_client_auth())
    };
    builder.build().ok()
}

/// 本文を送り、応答の本文を返す。つながらない・`limit` より大きいときは None。
///
/// 待つ型の部品は、非同期の処理の中では作ることも捨てることもできないので、別のスレッドで使う。
pub fn post(url: &str, body: Vec<u8>, limit: usize) -> Option<Vec<u8>> {
    let send = || {
        let mut reply = Vec::new();
        client()?.post(url).body(body).send().ok()?.take(limit as u64 + 1).read_to_end(&mut reply).ok()?;
        (reply.len() <= limit).then_some(reply)
    };
    std::thread::scope(|scope| scope.spawn(send).join().ok().flatten())
}

#[cfg(test)]
mod tests {
    #[test]
    fn plain_text_is_only_for_this_machine() {
        for ok in ["https://box.example", "http://127.0.0.1:8788", "http://localhost:1"] {
            assert!(super::valid_origin(ok), "{ok}");
        }
        for bad in ["http://box.example", "https://", "https://a/b", "https://u@h", "ftp://a", "http://localhost.evil.example"] {
            assert!(!super::valid_origin(bad), "{bad}");
        }
    }
}
