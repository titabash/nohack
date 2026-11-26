//! Google の代わりをする小さな模擬サーバーを立てて、サインインと読み書きを確かめる。

use std::collections::BTreeMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::{Arc, Mutex};

use recovery_engine::placement::{collect, place, Tier};

use super::*;

#[derive(Default)]
struct Fake {
    files: BTreeMap<String, (String, Vec<u8>)>,
    next_id: u32,
    revoked: bool,
    /// サインインの URL に入っていた code_challenge。
    challenge: Option<String>,
    refreshes: u32,
}

fn respond(stream: &mut TcpStream, status: u16, body: &[u8]) {
    let head = format!("HTTP/1.1 {status} X\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len());
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(body);
}

fn handle(stream: &mut TcpStream, fake: &Mutex<Fake>) {
    let mut raw = Vec::new();
    let mut buf = [0u8; 4096];
    let (head_end, content_length) = loop {
        let n = stream.read(&mut buf).unwrap_or(0);
        if n == 0 {
            return;
        }
        raw.extend_from_slice(&buf[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&raw[..pos]).to_lowercase();
            let len = head
                .lines()
                .find_map(|l| l.strip_prefix("content-length:").map(|v| v.trim().parse::<usize>().unwrap_or(0)))
                .unwrap_or(0);
            break (pos + 4, len);
        }
    };
    while raw.len() < head_end + content_length {
        let n = stream.read(&mut buf).unwrap_or(0);
        if n == 0 {
            break;
        }
        raw.extend_from_slice(&buf[..n]);
    }
    let head = String::from_utf8_lossy(&raw[..head_end]).into_owned();
    let body = raw[head_end..].to_vec();
    let mut first = head.lines().next().unwrap_or("").split_whitespace();
    let (method, target) = (first.next().unwrap_or(""), first.next().unwrap_or(""));
    let url = url::Url::parse(&format!("http://fake{target}")).unwrap();
    let query: BTreeMap<String, String> = url.query_pairs().into_owned().collect();
    let authorized = head.lines().any(|l| l.to_lowercase().starts_with("authorization: bearer access-"));
    let mut fake = fake.lock().unwrap();

    if url.path() == "/token" {
        let form: BTreeMap<String, String> = url::form_urlencoded::parse(&body).into_owned().collect();
        let ok = form.get("client_id").map(String::as_str) == Some("client-1")
            && form.get("client_secret").map(String::as_str) == Some("secret-1");
        let reply = match form.get("grant_type").map(String::as_str) {
            Some("authorization_code") => {
                // PKCE: サインインを始めた本人しか知らない値と照合する。
                let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                (ok && form.get("code").map(String::as_str) == Some("good-code") && Some(challenge) == fake.challenge)
                    .then(|| serde_json::json!({ "refresh_token": "refresh-1", "access_token": "access-0", "expires_in": 3600 }))
            }
            Some("refresh_token") => {
                fake.refreshes += 1;
                (ok && !fake.revoked && form.get("refresh_token").map(String::as_str) == Some("refresh-1"))
                    .then(|| serde_json::json!({ "access_token": format!("access-{}", fake.refreshes), "expires_in": 3600 }))
            }
            _ => None,
        };
        return match reply {
            Some(json) => respond(stream, 200, json.to_string().as_bytes()),
            None => respond(stream, 400, br#"{"error":"invalid_grant"}"#),
        };
    }
    if !authorized {
        return respond(stream, 401, b"{}");
    }
    let id = url.path().rsplit('/').next().unwrap_or("").to_owned();
    match (method, url.path()) {
        ("GET", "/drive/files") => {
            // アプリ専用の領域だけを見ていること
            if query.get("spaces").map(String::as_str) != Some("appDataFolder") {
                return respond(stream, 403, b"{}");
            }
            let q = query.get("q").cloned().unwrap_or_default();
            let files: Vec<_> = fake
                .files
                .iter()
                .filter(|(_, (name, _))| q == format!("name = '{name}' and trashed = false"))
                .map(|(id, _)| serde_json::json!({ "id": id }))
                .collect();
            respond(stream, 200, serde_json::json!({ "files": files }).to_string().as_bytes())
        }
        ("POST", "/drive/files") => {
            let meta: serde_json::Value = serde_json::from_slice(&body).unwrap_or_default();
            if meta["parents"] != serde_json::json!(["appDataFolder"]) {
                return respond(stream, 403, b"{}");
            }
            fake.next_id += 1;
            let id = format!("file-{}", fake.next_id);
            fake.files.insert(id.clone(), (meta["name"].as_str().unwrap_or("").to_owned(), Vec::new()));
            respond(stream, 200, serde_json::json!({ "id": id }).to_string().as_bytes())
        }
        ("PATCH", path) if path.starts_with("/upload/files/") => match fake.files.get_mut(&id) {
            Some(file) => {
                file.1 = body;
                respond(stream, 200, b"{}")
            }
            None => respond(stream, 404, b"{}"),
        },
        ("GET", path) if path.starts_with("/drive/files/") => match fake.files.get(&id) {
            Some((_, content)) => respond(stream, 200, content),
            None => respond(stream, 404, b"{}"),
        },
        ("DELETE", path) if path.starts_with("/drive/files/") => {
            fake.files.remove(&id);
            respond(stream, 204, b"")
        }
        _ => respond(stream, 404, b"{}"),
    }
}

fn fake_google() -> (Endpoints, Arc<Mutex<Fake>>) {
    let listener = TcpListener::bind(("127.0.0.1", 0)).unwrap();
    let base = format!("http://127.0.0.1:{}", listener.local_addr().unwrap().port());
    let fake = Arc::new(Mutex::new(Fake::default()));
    let shared = Arc::clone(&fake);
    std::thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            handle(&mut stream, &shared);
        }
    });
    let endpoints = Endpoints {
        authorize: format!("{base}/authorize"),
        token: format!("{base}/token"),
        drive: format!("{base}/drive"),
        upload: format!("{base}/upload"),
    };
    (endpoints, fake)
}

fn client() -> OAuthClient {
    OAuthClient { client_id: "client-1".into(), client_secret: "secret-1".into() }
}

fn connected(endpoints: &Endpoints) -> AppData {
    AppData::new(client(), endpoints.clone(), Zeroizing::new("refresh-1".into()))
}

/// ブラウザの代わりに、サインインの結果を受け口へ届ける。
fn browser_returns(redirect_uri: &str, query: &str) {
    let port: u16 = redirect_uri.rsplit(':').next().unwrap().parse().unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    write!(stream, "GET /?{query} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").unwrap();
    let mut reply = String::new();
    let _ = stream.read_to_string(&mut reply);
}

#[test]
fn sign_in_asks_only_for_app_data_and_survives_a_forged_callback() {
    let (endpoints, fake) = fake_google();
    let sign_in = SignIn::start(&client(), &endpoints).unwrap();
    let url = url::Url::parse(&sign_in.url).unwrap();
    let param = |name: &str| url.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned()).unwrap();
    assert_eq!(param("scope"), "https://www.googleapis.com/auth/drive.appdata");
    assert_eq!(param("code_challenge_method"), "S256");
    assert!(param("redirect_uri").starts_with("http://127.0.0.1:"));
    fake.lock().unwrap().challenge = Some(param("code_challenge"));

    let (redirect, state) = (param("redirect_uri"), param("state"));
    let browser = std::thread::spawn(move || {
        // 別のページが受け口を叩いて、攻撃者のコードを押し込もうとする（state を知らない）
        browser_returns(&redirect, "code=attacker-code&state=guessed");
        browser_returns(&redirect, &format!("code=good-code&state={state}"));
    });
    let refresh = sign_in.finish(Duration::from_secs(10)).unwrap();
    browser.join().unwrap();
    assert_eq!(refresh.as_str(), "refresh-1");
}

#[test]
fn sign_in_fails_when_the_user_declines_or_never_returns() {
    let (endpoints, _) = fake_google();
    let sign_in = SignIn::start(&client(), &endpoints).unwrap();
    assert_eq!(sign_in.finish(Duration::from_millis(300)).err(), Some(GoogleError::SignIn));

    let sign_in = SignIn::start(&client(), &endpoints).unwrap();
    let url = url::Url::parse(&sign_in.url).unwrap();
    let param = |name: &str| url.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned()).unwrap();
    let (redirect, state) = (param("redirect_uri"), param("state"));
    let browser = std::thread::spawn(move || browser_returns(&redirect, &format!("error=access_denied&state={state}")));
    assert_eq!(sign_in.finish(Duration::from_secs(10)).err(), Some(GoogleError::SignIn));
    browser.join().unwrap();
}

#[test]
fn values_round_trip_in_the_app_data_folder() {
    let (endpoints, fake) = fake_google();
    let app = connected(&endpoints);
    assert_eq!(app.get("a").unwrap(), None);
    app.put("a", b"one").unwrap();
    app.put("a", b"two").unwrap();
    app.put("b", b"other").unwrap();
    assert_eq!(app.get("a").unwrap().as_deref().map(Vec::as_slice), Some(b"two".as_slice()));
    assert_eq!(fake.lock().unwrap().files.len(), 2, "replacing does not create a second file");
    app.remove("a").unwrap();
    app.remove("a").unwrap();
    assert_eq!(app.get("a").unwrap(), None);
    // アクセストークンは使い回し、操作のたびに取り直さない
    assert_eq!(fake.lock().unwrap().refreshes, 1);
}

#[test]
fn a_revoked_connection_is_reported_as_unavailable_not_as_empty() {
    let (endpoints, fake) = fake_google();
    fake.lock().unwrap().revoked = true;
    let app = connected(&endpoints);
    assert_eq!(app.get("a"), Err(GoogleError::Reconnect));
    let store = GoogleShareStore::connected(app);
    assert_eq!(store.put("abc", 0, "share"), Err(StoreError::Unavailable));
    assert_eq!(store.get("abc", 0), Err(StoreError::Unavailable));
    assert_eq!(GoogleShareStore::not_connected().put("abc", 0, "x"), Err(StoreError::Unavailable));
    assert!(!GoogleShareStore::not_connected().is_available());
    assert!(store.put("../x", 0, "share").is_err());
}

/// 端末と、Apple の代わりの置き場所。
struct Memory(&'static str, Mutex<BTreeMap<(String, u8), String>>);

impl ShareStore for Memory {
    fn label(&self) -> &str {
        self.0
    }
    fn is_available(&self) -> bool {
        true
    }
    fn put(&self, vault_id: &str, slot: u8, share: &str) -> Result<(), StoreError> {
        self.1.lock().unwrap().insert((vault_id.to_owned(), slot), share.to_owned());
        Ok(())
    }
    fn get(&self, vault_id: &str, slot: u8) -> Result<Option<Zeroizing<String>>, StoreError> {
        Ok(self.1.lock().unwrap().get(&(vault_id.to_owned(), slot)).cloned().map(Zeroizing::new))
    }
    fn remove(&self, vault_id: &str, slot: u8) -> Result<(), StoreError> {
        self.1.lock().unwrap().remove(&(vault_id.to_owned(), slot));
        Ok(())
    }
}

#[test]
fn with_apple_and_google_the_tier_is_two_clouds_and_google_holds_one_share() {
    let (endpoints, fake) = fake_google();
    let google = GoogleShareStore::connected(connected(&endpoints));
    let (device, apple) = (Memory("device", Mutex::default()), Memory("apple", Mutex::default()));
    let shares = ["share-1", "share-2", "share-3"].iter().map(|s| Zeroizing::new(s.to_string())).collect();
    let placed = place("abc123", shares, &device, &[&apple, &google]);
    assert_eq!(placed.tier, Tier::TwoClouds);
    assert!(placed.manual.is_empty());
    assert_eq!(placed.stored_in, ["device", "apple", "Google アカウント"]);
    // Google に渡るのは 1 個だけ
    let files = fake.lock().unwrap().files.clone();
    assert_eq!(files.len(), 1);
    assert_eq!(files.values().next().unwrap().1, b"share-3");
    assert_eq!(collect("abc123", &[&google]).iter().map(|s| s.as_str()).collect::<Vec<_>>(), ["share-3"]);
    assert!(collect("other", &[&google]).is_empty());
}
