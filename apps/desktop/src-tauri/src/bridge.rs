//! ブラウザ拡張からの要求の受け口。
//!
//! 仲介プログラムが端末内の通信路（Unix ソケット、Windows では名前付きパイプ）経由で要求を届ける。ここが判断の場所で、
//! 拡張や仲介プログラムの言い分は信用しない:
//!
//! - 呼び出し元が許可した拡張でなければ何も返さない。
//! - Vault が施錠中なら何も返さない（拡張から解錠はできない）。
//! - ページのオリジンと項目の URL のオリジンが完全に一致する項目だけを扱う。
//! - 一覧にパスワードは含めない。パスワードを返すのは、利用者が拡張で項目を選んだときの 1 件だけ。
//!
//! 通信路は同じ利用者だけが使える形で作る（local-ipc）。同じ利用者権限で動く別のプロセスは
//! 直接つなげるので、そこからの保護はここでは提供しない（README の限界を参照）。

use std::io::{BufReader, Write};
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use browser_protocol::{
    read_line_message, web_origin, write_line_message, Envelope, ErrorCode, FrameError, MatchedItem, Request, Response,
};
use hardware_security::HardwareKeyProvider;
use local_ipc::{Listener, Stream};
use vault_core::{ItemSummary, Vault};

/// 拡張に項目を出す元。単独の Vault と分散 Vault のどちらでもよい。
pub trait ItemSource {
    fn is_unlocked(&self) -> bool;
    /// 一覧。開けなければ None。
    fn list(&self) -> Option<Vec<ItemSummary>>;
    /// 1 項目のパスワード。開けなければ None。
    fn password(&self, id: &str) -> Option<String>;
    /// 1 項目の、確認コード（2FA）の設定（秘密鍵か otpauth の URI）。なければ None。
    fn totp(&self, _id: &str) -> Option<String> {
        None
    }
}

impl<P: HardwareKeyProvider> ItemSource for Vault<P> {
    fn is_unlocked(&self) -> bool {
        Vault::is_unlocked(self)
    }

    fn list(&self) -> Option<Vec<ItemSummary>> {
        Vault::list(self).ok()
    }

    fn password(&self, id: &str) -> Option<String> {
        self.reveal(id).ok().map(|s| s.password.clone())
    }

    fn totp(&self, id: &str) -> Option<String> {
        self.reveal(id).ok().map(|s| s.totp.clone()).filter(|t| !t.is_empty())
    }
}

/// 要求をどう扱うかの判定結果。
pub enum Plan {
    /// そのまま返してよい応答（状態、一覧、各種の拒否）。
    Respond(Response),
    /// 認証情報を渡す要求。渡す前に利用者の確認が必要。
    Confirm { item: ItemSummary, origin: String },
}

/// 1 つの要求を判定する。認証情報はここでは取り出さない。`vault` は開いていなければ None。
pub fn plan(
    vault: Option<&dyn ItemSource>,
    vault_exists: bool,
    allowed_callers: &[String],
    envelope: &Envelope,
) -> Plan {
    let error = |code| Plan::Respond(Response::error(code));
    if !allowed_callers.contains(&envelope.caller) {
        return error(ErrorCode::NotAllowed);
    }
    let unlocked = vault.filter(|v| v.is_unlocked());
    let (id, origin) = match &envelope.request {
        Request::Status => return Plan::Respond(Response::Status { exists: vault_exists, unlocked: unlocked.is_some() }),
        Request::Query { origin } => (None, origin),
        Request::Fill { id, origin } => (Some(id), origin),
        // パスキーは `passkey_bridge` が扱う。ここには来ない。
        Request::PasskeyCreate { .. } | Request::PasskeyGet { .. } => return error(ErrorCode::BadRequest),
        // Vault の作成はアプリが直接扱う。ここには来ない。
        Request::CreateVault => return error(ErrorCode::BadRequest),
        // エージェントの依頼は `agent` が扱う。ここには来ない。
        Request::AgentFill { .. } | Request::AgentSignUp { .. } | Request::AgentTwoFactor { .. } | Request::AgentPasskey { .. } | Request::AgentWait | Request::AgentResult { .. } => {
            return error(ErrorCode::BadRequest);
        }
    };
    // 正規化して変わる値や、対象外のページ（https 以外など）は受け付けない。
    if web_origin(origin).as_deref() != Some(origin.as_str()) {
        return error(ErrorCode::UnsupportedPage);
    }
    let Some(vault) = unlocked else {
        return error(if vault_exists { ErrorCode::Locked } else { ErrorCode::NoVault });
    };
    let matching: Vec<ItemSummary> = match vault.list() {
        Some(items) => items.into_iter().filter(|i| web_origin(&i.url).as_deref() == Some(origin.as_str())).collect(),
        None => return error(ErrorCode::Unavailable),
    };
    let Some(id) = id else {
        let items = matching
            .into_iter()
            .map(|i| MatchedItem {
                brand: crate::site_icons::brand(&i.url).map(|b| browser_protocol::BrandMark { path: b.path, fg: b.fg, bg: b.bg }),
                icon: crate::site_icons::data_url(&i.icon),
                id: i.id.clone(),
                title: i.title.clone(),
                username: i.username.clone(),
            })
            .collect();
        return Plan::Respond(Response::Items { items });
    };
    // 別のサイトの項目の id を指定されても、存在しないのと同じ応答にする。
    match matching.into_iter().find(|i| &i.id == id) {
        Some(item) => Plan::Confirm { item, origin: origin.clone() },
        None => error(ErrorCode::NotFound),
    }
}

/// 利用者が許可した後に認証情報を取り出す。
///
/// 確認を待つ間に状態が変わっているかもしれないので、もう一度判定からやり直す。
/// 施錠された、項目が消えた、項目の内容（題名・ユーザー名・URL）が変わった場合は渡さない。
pub fn reveal_confirmed(
    vault: Option<&dyn ItemSource>,
    vault_exists: bool,
    allowed_callers: &[String],
    envelope: &Envelope,
    confirmed: &ItemSummary,
) -> Response {
    match plan(vault, vault_exists, allowed_callers, envelope) {
        Plan::Respond(response) => response,
        Plan::Confirm { item, .. } => {
            let unchanged = (&item.id, &item.title, &item.username, &item.url)
                == (&confirmed.id, &confirmed.title, &confirmed.username, &confirmed.url);
            match vault.filter(|_| unchanged).and_then(|v| v.password(&item.id)) {
                Some(password) => Response::Credentials { username: item.username, password },
                None => Response::error(ErrorCode::NotFound),
            }
        }
    }
}

fn serve_connection(stream: Stream, handler: &(dyn Fn(Envelope) -> Response + Send + Sync)) -> Result<(), FrameError> {
    stream.set_read_timeout(Some(Duration::from_secs(10)))?;
    stream.set_write_timeout(Some(Duration::from_secs(10)))?;
    let mut writer = stream.try_clone()?;
    let peer = stream.try_clone()?;
    // 拡張を名乗る相手は、本物のブラウザが起動した中継プログラムかを確かめる（接続ごとに 1 回）。
    let genuine = std::cell::OnceCell::new();
    let mut reader = BufReader::new(stream);
    loop {
        let line = match read_line_message(&mut reader) {
            Ok(line) => line,
            Err(FrameError::Closed) => return Ok(()),
            Err(e) => {
                let _ = write_line_message(&mut writer, &Response::error(ErrorCode::BadRequest));
                return Err(e);
            }
        };
        let response = match serde_json::from_slice::<Envelope>(&line) {
            Ok(envelope) if envelope.caller.starts_with("chrome-extension:") && !*genuine.get_or_init(|| peer.is_browser_host()) => {
                eprintln!("browser bridge: refused a program posing as the browser extension");
                Response::error(ErrorCode::NotAllowed)
            }
            Ok(envelope) => handler(envelope),
            Err(_) => Response::error(ErrorCode::BadRequest),
        };
        write_line_message(&mut writer, &response)?;
        writer.flush()?;
    }
}

/// ソケットを作って待ち受ける。接続ごとにスレッドを 1 つ使う。
pub fn listen(path: &Path, handler: impl Fn(Envelope) -> Response + Send + Sync + 'static) -> std::io::Result<()> {
    let listener = Listener::bind(path)?;
    let handler: Arc<dyn Fn(Envelope) -> Response + Send + Sync> = Arc::new(handler);
    std::thread::spawn(move || {
        for stream in listener.incoming() {
            // 受け付けに失敗し続けるとき（開けるファイルの数の上限など）に、空回りしない。
            let Ok(stream) = stream else {
                std::thread::sleep(std::time::Duration::from_millis(100));
                continue;
            };
            let handler = Arc::clone(&handler);
            std::thread::spawn(move || {
                let _ = serve_connection(stream, handler.as_ref());
            });
        }
    });
    Ok(())
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use browser_protocol::{extension_origin, DEV_EXTENSION_ID};
    use hardware_security::SecureEnclave;
    use rand_core::OsRng;
    use std::io::BufRead;
    use std::path::PathBuf;
    use std::sync::Mutex;
    use hardware_security::KeyProtection;
    use vault_core::ItemInput;

    fn temp_dir(name: &str) -> PathBuf {
        // ソケットのパスには長さの上限があるので短い場所に作る。
        let dir = PathBuf::from(format!("/tmp/nh-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn vault(dir: &Path) -> Option<(Vault<SecureEnclave>, String, String)> {
        let Ok(se) = SecureEnclave::new() else {
            eprintln!("Secure Enclave is not available here; skipping");
            return None;
        };
        let (mut vault, _) = Vault::create(&dir.join("vault.db"), se, KeyProtection::DeviceOnly, &mut OsRng).unwrap();
        let mut add = |title: &str, url: &str, password: &str| {
            let input = ItemInput {
                title: title.into(),
                username: format!("{title}-user"),
                url: url.into(),
                password: password.into(),
                notes: String::new(),
                totp: String::new(),
            };
            vault.add(&input, &mut OsRng).unwrap()
        };
        let github = add("github", "https://github.com/login", "github-password");
        let bank = add("bank", "bank.example", "bank-password");
        add("github-work", "https://github.com", "work-password");
        add("no-url", "", "x");
        Some((vault, github, bank))
    }

    fn allowed() -> Vec<String> {
        vec![extension_origin(DEV_EXTENSION_ID)]
    }

    /// 利用者が必ず許可したものとして最後まで処理する。照合と拒否の判定を確かめるためのもの。
    fn handle(
        vault: Option<&Vault<SecureEnclave>>,
        vault_exists: bool,
        allowed_callers: &[String],
        envelope: &Envelope,
    ) -> Response {
        let vault = vault.map(|v| v as &dyn ItemSource);
        match plan(vault, vault_exists, allowed_callers, envelope) {
            Plan::Respond(response) => response,
            Plan::Confirm { item, .. } => reveal_confirmed(vault, vault_exists, allowed_callers, envelope, &item),
        }
    }

    #[test]
    fn credentials_are_withheld_until_confirmed_and_rechecked_afterwards() {
        let dir = temp_dir("confirm");
        let Some((mut vault, github, _)) = vault(&dir) else { return };
        let envelope = Envelope {
            caller: allowed()[0].clone(),
            request: Request::Fill { id: github.clone(), origin: "https://github.com".into() },
        };
        // 判定の段階では認証情報は出てこない。確認の対象だけが返る。
        let Plan::Confirm { item, origin } = plan(Some(&vault), true, &allowed(), &envelope) else {
            panic!("a fill request must require confirmation")
        };
        assert_eq!((item.id.as_str(), origin.as_str()), (github.as_str(), "https://github.com"));

        // 確認を待つ間に項目が書き換えられたら渡さない
        let moved = ItemInput {
            title: "github".into(),
            username: "attacker".into(),
            url: "https://github.com/login".into(),
            password: "github-password".into(),
            notes: String::new(),
            totp: String::new(),
        };
        vault.update(&github, &moved, &mut OsRng).unwrap();
        assert_eq!(
            reveal_confirmed(Some(&vault), true, &allowed(), &envelope, &item),
            Response::error(ErrorCode::NotFound)
        );
        // 確認を待つ間に施錠されたら渡さない
        let Plan::Confirm { item, .. } = plan(Some(&vault), true, &allowed(), &envelope) else { panic!() };
        vault.lock();
        assert_eq!(
            reveal_confirmed(Some(&vault), true, &allowed(), &envelope, &item),
            Response::error(ErrorCode::Locked)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    fn ask(vault: &Vault<SecureEnclave>, request: Request) -> Response {
        handle(Some(vault), true, &allowed(), &Envelope { caller: allowed()[0].clone(), request })
    }

    #[test]
    fn only_exact_origin_matches_are_offered() {
        let dir = temp_dir("match");
        let Some((vault, github, bank)) = vault(&dir) else { return };

        let Response::Items { items } = ask(&vault, Request::Query { origin: "https://github.com".into() }) else {
            panic!("expected items")
        };
        let titles: Vec<_> = items.iter().map(|i| i.title.as_str()).collect();
        assert_eq!(titles, ["github", "github-work"]);

        for other in ["https://github.com.evil.example", "https://login.github.com", "https://github.com:8443"] {
            assert_eq!(ask(&vault, Request::Query { origin: other.into() }), Response::Items { items: vec![] });
        }

        assert_eq!(
            ask(&vault, Request::Fill { id: github.clone(), origin: "https://github.com".into() }),
            Response::Credentials { username: "github-user".into(), password: "github-password".into() }
        );
        // フィッシングサイトが本物の項目の id を指定しても返さない
        assert_eq!(
            ask(&vault, Request::Fill { id: github, origin: "https://github.com.evil.example".into() }),
            Response::error(ErrorCode::NotFound)
        );
        // スキームなしで登録した URL は https として照合する
        assert!(matches!(
            ask(&vault, Request::Fill { id: bank.clone(), origin: "https://bank.example".into() }),
            Response::Credentials { .. }
        ));
        assert_eq!(
            ask(&vault, Request::Fill { id: bank, origin: "https://github.com".into() }),
            Response::error(ErrorCode::NotFound)
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn unsupported_pages_and_unnormalized_origins_are_refused() {
        let dir = temp_dir("pages");
        let Some((vault, github, _)) = vault(&dir) else { return };
        for origin in ["http://github.com", "https://github.com/", "https://GITHUB.com", "chrome://settings", "null", ""] {
            assert_eq!(
                ask(&vault, Request::Query { origin: origin.into() }),
                Response::error(ErrorCode::UnsupportedPage),
                "{origin}"
            );
            assert_eq!(
                ask(&vault, Request::Fill { id: github.clone(), origin: origin.into() }),
                Response::error(ErrorCode::UnsupportedPage),
                "{origin}"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn locked_vault_and_unknown_callers_get_nothing() {
        let dir = temp_dir("locked");
        let Some((mut vault, github, _)) = vault(&dir) else { return };
        let query = Request::Query { origin: "https://github.com".into() };
        let fill = Request::Fill { id: github, origin: "https://github.com".into() };

        // 許可していない拡張（別の拡張がホストを呼んだ場合）
        for request in [Request::Status, query.clone(), fill.clone()] {
            let envelope = Envelope { caller: "chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa/".into(), request };
            assert_eq!(handle(Some(&vault), true, &allowed(), &envelope), Response::error(ErrorCode::NotAllowed));
        }

        assert_eq!(ask(&vault, Request::Status), Response::Status { exists: true, unlocked: true });
        vault.lock();
        assert_eq!(ask(&vault, Request::Status), Response::Status { exists: true, unlocked: false });
        assert_eq!(ask(&vault, query.clone()), Response::error(ErrorCode::Locked));
        assert_eq!(ask(&vault, fill.clone()), Response::error(ErrorCode::Locked));

        let none: Option<&Vault<SecureEnclave>> = None;
        let envelope = Envelope { caller: allowed()[0].clone(), request: query };
        assert_eq!(handle(none, false, &allowed(), &envelope), Response::error(ErrorCode::NoVault));
        assert_eq!(handle(none, true, &allowed(), &envelope), Response::error(ErrorCode::Locked));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn socket_round_trip() {
        let dir = temp_dir("sock");
        let Some((vault, github, _)) = vault(&dir) else { return };
        let vault = Mutex::new(vault);
        let path = dir.join("bridge.sock");
        listen(&path, move |envelope| handle(Some(&*vault.lock().unwrap()), true, &allowed(), &envelope)).unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }

        let stream = Stream::connect(&path).unwrap();
        let mut writer = stream.try_clone().unwrap();
        let mut reader = BufReader::new(stream);
        let mut exchange = |line: &str| -> Response {
            writer.write_all(line.as_bytes()).unwrap();
            writer.write_all(b"\n").unwrap();
            let mut reply = String::new();
            reader.read_line(&mut reply).unwrap();
            serde_json::from_str(&reply).unwrap()
        };
        let caller = allowed()[0].clone();
        let fill = format!(
            r#"{{"caller":"{caller}","request":{{"type":"fill","id":"{github}","origin":"https://github.com"}}}}"#
        );
        assert!(matches!(exchange(&fill), Response::Credentials { .. }));
        // 壊れた要求や未知の要求は拒否し、接続は続けて使える
        assert_eq!(exchange("not json"), Response::error(ErrorCode::BadRequest));
        assert_eq!(
            exchange(&format!(r#"{{"caller":"{caller}","request":{{"type":"export_all"}}}}"#)),
            Response::error(ErrorCode::BadRequest)
        );
        assert_eq!(
            exchange(&format!(r#"{{"caller":"{caller}","request":{{"type":"status"}}}}"#)),
            Response::Status { exists: true, unlocked: true }
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// 細工した JSON で、アプリごと落ちないこと（serde_json 1.0.156 以前の不具合。RUSTSEC-2026-0650）。
    /// Tauri が有効にする機能（raw_value）と組み合わさったときだけ起きるので、このクレートで確かめる。
    #[test]
    fn crafted_json_does_not_overflow_the_stack() {
        let mut nested = "1".to_string();
        for _ in 0..200 {
            let text = format!("{}{nested}{}", "[".repeat(120), "]".repeat(120)).replace('\\', "\\u005c").replace('"', "\\u0022");
            nested = format!(r#"{{"$serde_json::private::RawValue":"{text}"}}"#);
        }
        std::thread::Builder::new()
            .stack_size(2 << 20)
            .spawn(move || {
                let _ = serde_json::from_str::<serde_json::Value>(&nested);
                let _ = serde_json::from_str::<Envelope>(&nested);
            })
            .unwrap()
            .join()
            .unwrap();
    }
}
