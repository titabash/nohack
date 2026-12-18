//! Google の代わりをする小さな模擬サーバーを立てて、読み書きを確かめる。
//! サインインの仕組みそのものは cloud-oauth のテストで確かめている。

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use cloud_oauth::fake::{serve, Reply};
use recovery_engine::placement::{collect, place, Tier};

use super::*;

#[derive(Default)]
struct Fake {
    files: BTreeMap<String, (String, Vec<u8>)>,
    next_id: u32,
    revoked: bool,
    refreshes: u32,
    /// 中身の書き込みに、この状態コードで失敗する。
    upload_fails: Option<u16>,
    /// 削除に失敗する。
    delete_fails: bool,
}

fn fake_google() -> (Endpoints, Arc<Mutex<Fake>>) {
    let fake = Arc::new(Mutex::new(Fake::default()));
    let shared = Arc::clone(&fake);
    let base = serve(move |request| {
        let mut fake = shared.lock().unwrap();
        if request.path == "/token" {
            let form = request.form();
            let ok = form.get("client_id").map(String::as_str) == Some("client-1")
                && form.get("client_secret").map(String::as_str) == Some("secret-1")
                && form.get("grant_type").map(String::as_str) == Some("refresh_token")
                && form.get("refresh_token").map(String::as_str) == Some("refresh-1")
                && !fake.revoked;
            if !ok {
                return Reply::json(400, serde_json::json!({ "error": "invalid_grant" }));
            }
            fake.refreshes += 1;
            return Reply::json(200, serde_json::json!({ "access_token": format!("access-{}", fake.refreshes), "expires_in": 3600 }));
        }
        if !request.bearer().is_some_and(|t| t.starts_with("access-")) {
            return Reply::new(401, "{}");
        }
        let id = request.path.rsplit('/').next().unwrap_or("").to_owned();
        match (request.method.as_str(), request.path.as_str()) {
            ("GET", "/drive/files") => {
                // アプリ専用の領域だけを見ていること
                if request.query.get("spaces").map(String::as_str) != Some("appDataFolder") {
                    return Reply::new(403, "{}");
                }
                let q = request.query.get("q").cloned().unwrap_or_default();
                let files: Vec<_> = fake
                    .files
                    .iter()
                    .filter(|(_, (name, _))| q == format!("name = '{name}' and trashed = false"))
                    .map(|(id, _)| serde_json::json!({ "id": id }))
                    .collect();
                Reply::json(200, serde_json::json!({ "files": files }))
            }
            ("POST", "/drive/files") => {
                let meta: serde_json::Value = serde_json::from_slice(&request.body).unwrap_or_default();
                if meta["parents"] != serde_json::json!(["appDataFolder"]) {
                    return Reply::new(403, "{}");
                }
                fake.next_id += 1;
                let id = format!("file-{}", fake.next_id);
                fake.files.insert(id.clone(), (meta["name"].as_str().unwrap_or("").to_owned(), Vec::new()));
                Reply::json(200, serde_json::json!({ "id": id }))
            }
            ("PATCH", path) if path.starts_with("/upload/files/") && fake.upload_fails.is_some() => {
                Reply::new(fake.upload_fails.unwrap_or(500), "{}")
            }
            ("DELETE", path) if path.starts_with("/drive/files/") && fake.delete_fails => Reply::new(500, "{}"),
            ("PATCH", path) if path.starts_with("/upload/files/") => match fake.files.get_mut(&id) {
                Some(file) => {
                    file.1 = request.body.clone();
                    Reply::new(200, "{}")
                }
                None => Reply::new(404, "{}"),
            },
            ("GET", path) if path.starts_with("/drive/files/") => match fake.files.get(&id) {
                Some((_, content)) => Reply::new(200, content.clone()),
                None => Reply::new(404, "{}"),
            },
            ("DELETE", path) if path.starts_with("/drive/files/") => {
                fake.files.remove(&id);
                Reply::new(204, "")
            }
            _ => Reply::new(404, "{}"),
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
    OAuthClient { client_id: "client-1".into(), client_secret: Some("secret-1".into()) }
}

fn connected(endpoints: &Endpoints) -> AppData {
    AppData::new(tokens(client(), endpoints, Zeroizing::new("refresh-1".into())), endpoints)
}

#[test]
fn sign_in_asks_only_for_app_data_and_for_a_lasting_connection() {
    let sign_in = sign_in(&client(), &Endpoints::default()).unwrap();
    assert!(sign_in.url.starts_with("https://accounts.google.com/o/oauth2/v2/auth?"));
    let url = url::Url::parse(&sign_in.url).unwrap();
    let param = |name: &str| url.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned()).unwrap();
    assert_eq!(param("scope"), "https://www.googleapis.com/auth/drive.appdata");
    assert_eq!(param("access_type"), "offline");
    assert_eq!(param("code_challenge_method"), "S256");
    assert!(param("redirect_uri").starts_with("http://127.0.0.1:"));
    // クライアントの秘密は URL には載らない（トークンの取得時にだけ送る）
    assert!(!sign_in.url.contains("secret-1"));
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
    assert_eq!(app.get("a"), Err(OAuthError::Reconnect));
    let store = GoogleShareStore::connected(app);
    assert_eq!(store.put("abc", 0, "share"), Err(StoreError::Unavailable));
    assert_eq!(store.get("abc", 0), Err(StoreError::Unavailable));
    assert_eq!(GoogleShareStore::not_connected().put("abc", 0, "x"), Err(StoreError::Unavailable));
    assert!(!GoogleShareStore::not_connected().is_available());
    assert!(store.put("../x", 0, "share").is_err());
}

#[test]
fn a_failed_upload_leaves_no_empty_value_behind() {
    let (endpoints, fake) = fake_google();
    let app = connected(&endpoints);
    let store = |app| GoogleShareStore::connected(app);

    // 新しい名前: ファイルを作った後で中身の書き込みに失敗したら、作ったファイルを消す。
    fake.lock().unwrap().upload_fails = Some(500);
    assert_eq!(app.put("a", b"one"), Err(OAuthError::Api(500)));
    assert!(fake.lock().unwrap().files.is_empty(), "the file created for the failed upload is removed");

    // 片付けにも失敗して空のファイルが残っても、値があるようには見せない。
    fake.lock().unwrap().delete_fails = true;
    assert_eq!(app.put("nohack-recovery-abc-0", b"share"), Err(OAuthError::Api(500)));
    assert_eq!(fake.lock().unwrap().files.len(), 1);
    assert_eq!(app.get("nohack-recovery-abc-0").unwrap(), None);
    let store = store(app);
    assert_eq!(store.get("abc", 0), Ok(None));
    assert!(collect("abc", &[&store]).is_empty());

    // 既にある値の置き換えに失敗したときは、前の値をそのまま残す。
    let app = connected(&endpoints);
    *fake.lock().unwrap() = Fake::default();
    app.put("b", b"old").unwrap();
    fake.lock().unwrap().upload_fails = Some(503);
    assert_eq!(app.put("b", b"new"), Err(OAuthError::Api(503)));
    assert_eq!(app.get("b").unwrap().as_deref().map(Vec::as_slice), Some(b"old".as_slice()));

    // 直った後は、残っていた空のファイルに書き込める。
    let mut fake = fake.lock().unwrap();
    fake.upload_fails = None;
    fake.files.insert("file-9".into(), ("c".into(), Vec::new()));
    drop(fake);
    assert_eq!(app.get("c").unwrap(), None);
    app.put("c", b"value").unwrap();
    assert_eq!(app.get("c").unwrap().as_deref().map(Vec::as_slice), Some(b"value".as_slice()));
}

/// 端末と、Apple の代わりの置き場所。
struct Memory(&'static str, Provider, Mutex<BTreeMap<(String, u8), String>>);

impl ShareStore for Memory {
    fn label(&self) -> &str {
        self.0
    }
    fn provider(&self) -> Provider {
        self.1
    }
    fn is_available(&self) -> bool {
        true
    }
    fn put(&self, vault_id: &str, slot: u8, share: &str) -> Result<(), StoreError> {
        self.2.lock().unwrap().insert((vault_id.to_owned(), slot), share.to_owned());
        Ok(())
    }
    fn get(&self, vault_id: &str, slot: u8) -> Result<Option<Zeroizing<String>>, StoreError> {
        Ok(self.2.lock().unwrap().get(&(vault_id.to_owned(), slot)).cloned().map(Zeroizing::new))
    }
    fn remove(&self, vault_id: &str, slot: u8) -> Result<(), StoreError> {
        self.2.lock().unwrap().remove(&(vault_id.to_owned(), slot));
        Ok(())
    }
}

#[test]
fn google_alone_holds_one_share_and_the_user_keeps_one() {
    // iCloud キーチェーンのない端末で、Google だけを接続した場合。
    let (endpoints, fake) = fake_google();
    let google = GoogleShareStore::connected(connected(&endpoints));
    assert!(!google.is_end_to_end_encrypted());
    let device = Memory("device", Provider::Device, Mutex::default());
    let shares = ["share-1", "share-2", "share-3"].iter().map(|s| Zeroizing::new(s.to_string())).collect();
    let placed = place("abc123", shares, &device, &[&google]);
    // Google から中身が読めるので、2 個は預けない。「クラウド 1 つで復旧できる」とも名乗らない。
    assert_eq!(placed.tier, Tier::Manual);
    assert_eq!(placed.stored_in, ["device", "Google アカウント"]);
    assert_eq!(placed.manual.iter().map(|s| s.as_str()).collect::<Vec<_>>(), ["share-3"]);
    assert_eq!(placed.limited, ["Google アカウント"]);
    let files = fake.lock().unwrap().files.clone();
    assert_eq!(files.len(), 1);
    assert_eq!(files.values().next().unwrap().1, b"share-2");
}

#[test]
fn with_apple_and_google_the_tier_is_two_clouds_and_google_holds_one_share() {
    let (endpoints, fake) = fake_google();
    let google = GoogleShareStore::connected(connected(&endpoints));
    let device = Memory("device", Provider::Device, Mutex::default());
    let apple = Memory("apple", Provider::Apple, Mutex::default());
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
