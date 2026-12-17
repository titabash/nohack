//! ブラウザでのパスキー（WebAuthn）の作成とログイン。
//!
//! 拡張はページの `navigator.credentials` の呼び出しをここへ中継する。判断はすべてここで行い、
//! 拡張とページの言い分は信用しない:
//!
//! - オリジンは拡張がブラウザの報告から取った値。`web_origin` で正規化して一致を確かめる。
//! - サイトの識別子（rp_id）はページの申告。オリジンのホストと同じか、その親ドメインで、
//!   かつ公開サフィックス（`co.uk` や `github.io` など）そのものでないときだけ受け付ける。
//! - clientDataJSON はここで作る。ページが作ったものは使わない。
//! - 作成・署名の前に、必ず利用者に確認する（`approval`）。
//! - 扱えないとき（施錠中、該当するパスキーがない、拒否された）は、拡張がブラウザ標準の動作に任せる。

use browser_protocol::{b64url_decode, b64url_encode, client_data_json, web_origin, ClientDataKind, ErrorCode, Request, Response};
use hardware_security::HardwareKeyProvider;
use rand_core::OsRng;
use sha2::{Digest, Sha256};
use vault_core::Vault;

/// 検証を終えた要求。
pub struct Parsed {
    pub origin: String,
    pub rp_id: String,
    pub challenge: String,
    pub kind: Kind,
}

pub enum Kind {
    Create { user_name: String, user_display: String, user_handle: Vec<u8>, exclude: Vec<Vec<u8>> },
    Get { allow: Vec<Vec<u8>> },
}

/// 確認画面に出す内容と、確認した相手（署名に使うパスキー）。
pub struct Described {
    pub title: String,
    pub username: String,
    pub credential_id: Option<Vec<u8>>,
}

/// ページが申告したサイトの識別子を、オリジンと照らして確かめる。正しければ小文字にしたものを返す。
pub fn check_rp(origin: &str, rp_id: &str) -> Option<String> {
    let origin = web_origin(origin).filter(|o| o == origin)?;
    let url = url::Url::parse(&origin).ok()?;
    let url::Host::Domain(host) = url.host()? else { return None };
    let rp = rp_id.trim().to_lowercase();
    if rp.is_empty() || rp.starts_with('.') || rp.ends_with('.') {
        return None;
    }
    let related = host == rp || host.ends_with(&format!(".{rp}"));
    // 自分の端末の開発用だけは、公開サフィックスの判定から外す。
    let local = rp == "localhost" && host == "localhost";
    let public_suffix = psl::suffix_str(&rp) == Some(rp.as_str());
    (related && (local || !public_suffix)).then_some(rp)
}

fn decode_all(values: &[String]) -> Option<Vec<Vec<u8>>> {
    values.iter().map(|v| b64url_decode(v)).collect()
}

pub fn parse(request: &Request) -> Result<Parsed, ErrorCode> {
    let bad = ErrorCode::BadRequest;
    match request {
        Request::PasskeyCreate { origin, rp_id, challenge, user_name, user_display, user_handle, exclude } => {
            let rp_id = check_rp(origin, rp_id).ok_or(bad)?;
            b64url_decode(challenge).ok_or(bad)?;
            let user_handle = b64url_decode(user_handle).filter(|h| !h.is_empty() && h.len() <= 64).ok_or(bad)?;
            if user_name.chars().count() > 256 || user_display.chars().count() > 256 || exclude.len() > 64 {
                return Err(bad);
            }
            Ok(Parsed {
                origin: origin.clone(),
                rp_id,
                challenge: challenge.clone(),
                kind: Kind::Create {
                    user_name: user_name.clone(),
                    user_display: user_display.clone(),
                    user_handle,
                    exclude: decode_all(exclude).ok_or(bad)?,
                },
            })
        }
        Request::PasskeyGet { origin, rp_id, challenge, allow } => {
            let rp_id = check_rp(origin, rp_id).ok_or(bad)?;
            b64url_decode(challenge).ok_or(bad)?;
            if allow.len() > 64 {
                return Err(bad);
            }
            Ok(Parsed { origin: origin.clone(), rp_id, challenge: challenge.clone(), kind: Kind::Get { allow: decode_all(allow).ok_or(bad)? } })
        }
        _ => Err(bad),
    }
}

/// 確認画面に出す内容を決める。ここでは何も変えない。
pub fn describe<P: HardwareKeyProvider>(vault: &Vault<P>, parsed: &Parsed) -> Result<Described, ErrorCode> {
    let all = vault.passkeys().map_err(|_| ErrorCode::Unavailable)?;
    match &parsed.kind {
        Kind::Create { user_name, exclude, .. } => {
            if all.iter().any(|(_, p)| p.rp_id == parsed.rp_id && exclude.contains(&p.credential_id)) {
                return Err(ErrorCode::Excluded);
            }
            Ok(Described { title: parsed.rp_id.clone(), username: user_name.clone(), credential_id: None })
        }
        Kind::Get { allow } => {
            // 当てはまるものが複数あるときは、いちばん新しいものを使う。
            let chosen = all
                .into_iter()
                .map(|(_, p)| p)
                .filter(|p| p.rp_id == parsed.rp_id && (allow.is_empty() || allow.contains(&p.credential_id)))
                .max_by_key(|p| p.created_at)
                .ok_or(ErrorCode::NotFound)?;
            Ok(Described { title: parsed.rp_id.clone(), username: chosen.user_name.clone(), credential_id: Some(chosen.credential_id.clone()) })
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

/// 利用者が許可した後に、作成または署名をする。確認を待つ間に状態が変わっていないか、もう一度確かめる。
pub fn finish<P: HardwareKeyProvider>(vault: &mut Vault<P>, parsed: &Parsed, described: &Described) -> Response {
    let fail = |code| Response::error(code);
    // 確認した内容と今の状態が違う（パスキーが消えた、追加されたなど）なら、やり直しにする。
    match describe(vault, parsed) {
        Ok(now_described) if now_described.credential_id == described.credential_id => {}
        Ok(_) => return fail(ErrorCode::NotFound),
        Err(code) => return fail(code),
    }
    let kind = match &parsed.kind {
        Kind::Create { .. } => ClientDataKind::Create,
        Kind::Get { .. } => ClientDataKind::Get,
    };
    let Some(client_data) = client_data_json(kind, &parsed.challenge, &parsed.origin) else { return fail(ErrorCode::BadRequest) };
    let hash: [u8; 32] = Sha256::digest(client_data.as_bytes()).into();
    let client_data_json = b64url_encode(client_data.as_bytes());
    match &parsed.kind {
        Kind::Create { user_name, user_display, user_handle, .. } => {
            match vault.create_passkey(&parsed.rp_id, user_name, user_display, user_handle, &hash, now(), &mut OsRng) {
                Ok(r) => Response::PasskeyCreated {
                    credential_id: b64url_encode(&r.credential_id),
                    client_data_json,
                    attestation_object: b64url_encode(&r.attestation_object),
                },
                Err(_) => fail(ErrorCode::Unavailable),
            }
        }
        Kind::Get { .. } => {
            let Some(credential_id) = &described.credential_id else { return fail(ErrorCode::NotFound) };
            match vault.sign_passkey(&parsed.rp_id, credential_id, &hash) {
                Ok(a) => Response::PasskeyAsserted {
                    credential_id: b64url_encode(&a.credential_id),
                    user_handle: b64url_encode(&a.user_handle),
                    client_data_json,
                    authenticator_data: b64url_encode(&a.authenticator_data),
                    signature: b64url_encode(&a.signature),
                },
                Err(_) => fail(ErrorCode::NotFound),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rp_id_must_belong_to_the_origin() {
        let ok = |origin: &str, rp: &str| check_rp(origin, rp);
        assert_eq!(ok("https://example.com", "example.com").as_deref(), Some("example.com"));
        assert_eq!(ok("https://login.example.com", "example.com").as_deref(), Some("example.com"));
        assert_eq!(ok("https://login.example.com", "Login.Example.com").as_deref(), Some("login.example.com"));
        assert_eq!(ok("https://example.com:8443", "example.com").as_deref(), Some("example.com"));
        assert_eq!(ok("http://localhost:3000", "localhost").as_deref(), Some("localhost"));
        for (origin, rp) in [
            ("https://example.com", "login.example.com"),   // 子ドメインは名乗れない
            ("https://evil.example", "example.com"),        // 無関係なドメイン
            ("https://notexample.com", "example.com"),      // 末尾が同じだけ
            ("https://example.com.evil.example", "example.com"),
            ("https://evil.co.uk", "co.uk"),                // 公開サフィックス
            ("https://evil.github.io", "github.io"),        // 公開サフィックス（私的な領域）
            ("https://evil.com", "com"),
            ("https://example.com", ""),
            ("https://example.com", ".example.com"),
            ("https://example.com", "example.com."),
            ("https://127.0.0.1", "127.0.0.1"),             // IP アドレスは使えない
            ("http://example.com", "example.com"),          // https 以外
            ("https://Example.com", "example.com"),         // 正規化されていないオリジン
            ("http://localhost", "com"),
        ] {
            assert_eq!(ok(origin, rp), None, "{origin} {rp}");
        }
    }

    /// attestationObject の authData から、公開鍵（COSE）を取り出して SEC1 形式にする。
    #[cfg(target_os = "macos")]
    fn public_key_of(attestation: &[u8]) -> Vec<u8> {
        use ciborium::Value;
        let value: Value = ciborium::from_reader(attestation).unwrap();
        let auth = value.as_map().unwrap().iter().find(|(k, _)| k.as_text() == Some("authData")).unwrap().1.as_bytes().unwrap().clone();
        let cred_len = u16::from_be_bytes([auth[53], auth[54]]) as usize;
        let cose: Value = ciborium::from_reader(&auth[55 + cred_len..]).unwrap();
        let get = |label: i64| cose.as_map().unwrap().iter().find(|(k, _)| k.as_integer() == Some(label.into())).unwrap().1.as_bytes().unwrap().clone();
        let mut sec1 = vec![4u8];
        sec1.extend(get(-2));
        sec1.extend(get(-3));
        sec1
    }

    fn create(origin: &str, rp: &str) -> Request {
        Request::PasskeyCreate {
            origin: origin.into(),
            rp_id: rp.into(),
            challenge: "Zm9vYmFy".into(),
            user_name: "alice".into(),
            user_display: "Alice".into(),
            user_handle: "dTE".into(),
            exclude: vec![],
        }
    }

    #[test]
    fn requests_are_validated() {
        assert!(parse(&create("https://example.com", "example.com")).is_ok());
        assert!(matches!(parse(&create("https://example.com", "evil.example")), Err(ErrorCode::BadRequest)));
        let mut bad_challenge = create("https://example.com", "example.com");
        if let Request::PasskeyCreate { challenge, .. } = &mut bad_challenge {
            *challenge = "a\"b".into();
        }
        assert!(matches!(parse(&bad_challenge), Err(ErrorCode::BadRequest)));
        let mut empty_handle = create("https://example.com", "example.com");
        if let Request::PasskeyCreate { user_handle, .. } = &mut empty_handle {
            *user_handle = String::new();
        }
        assert!(matches!(parse(&empty_handle), Err(ErrorCode::BadRequest)));
        assert!(matches!(parse(&Request::Status), Err(ErrorCode::BadRequest)));
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn create_then_sign_in_with_a_vault() {
        use hardware_security::{KeyProtection, SecureEnclave};
        use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
        let Ok(se) = SecureEnclave::new() else {
            eprintln!("Secure Enclave is not available here; skipping");
            return;
        };
        let dir = std::path::PathBuf::from(format!("/tmp/nh-pk-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let (mut vault, _) = Vault::create(&dir.join("vault.db"), se, KeyProtection::DeviceOnly, &mut OsRng).unwrap();

        // 作る
        let parsed = parse(&create("https://login.example.com", "example.com")).unwrap();
        let described = describe(&vault, &parsed).unwrap();
        assert_eq!((described.title.as_str(), described.username.as_str()), ("example.com", "alice"));
        let Response::PasskeyCreated { credential_id, client_data_json, attestation_object } = finish(&mut vault, &parsed, &described) else {
            panic!("expected a created passkey");
        };
        let client_data = String::from_utf8(b64url_decode(&client_data_json).unwrap()).unwrap();
        assert_eq!(client_data, r#"{"type":"webauthn.create","challenge":"Zm9vYmFy","origin":"https://login.example.com","crossOrigin":false}"#);
        assert!(!b64url_decode(&attestation_object).unwrap().is_empty());

        // 同じ資格情報を除外に指定すると、作らない
        let mut again = create("https://login.example.com", "example.com");
        if let Request::PasskeyCreate { exclude, .. } = &mut again {
            exclude.push(credential_id.clone());
        }
        assert!(matches!(describe(&vault, &parse(&again).unwrap()), Err(ErrorCode::Excluded)));

        // ログイン
        let get = Request::PasskeyGet {
            origin: "https://login.example.com".into(),
            rp_id: "example.com".into(),
            challenge: "YWJj".into(),
            allow: vec![credential_id.clone()],
        };
        let parsed = parse(&get).unwrap();
        let described = describe(&vault, &parsed).unwrap();
        assert_eq!(described.username, "alice");
        let Response::PasskeyAsserted { authenticator_data, signature, client_data_json, user_handle, .. } = finish(&mut vault, &parsed, &described) else {
            panic!("expected an assertion");
        };
        assert_eq!(b64url_decode(&user_handle).unwrap(), b"u1");

        // サイトの検証と同じ手順で、署名を確かめる（公開鍵は attestation の authData から取り出す）
        let public_key = public_key_of(&b64url_decode(&attestation_object).unwrap());
        let mut message = b64url_decode(&authenticator_data).unwrap();
        message.extend_from_slice(&Sha256::digest(b64url_decode(&client_data_json).unwrap()));
        let verifier = VerifyingKey::from_sec1_bytes(&public_key).unwrap();
        assert!(verifier.verify(&message, &Signature::from_der(&b64url_decode(&signature).unwrap()).unwrap()).is_ok());

        // 持っていない資格情報や、別のサイトでは署名しない
        let other = Request::PasskeyGet {
            origin: "https://evil.example".into(),
            rp_id: "evil.example".into(),
            challenge: "YWJj".into(),
            allow: vec![],
        };
        assert!(matches!(describe(&vault, &parse(&other).unwrap()), Err(ErrorCode::NotFound)));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
