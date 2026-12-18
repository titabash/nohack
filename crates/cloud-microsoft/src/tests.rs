//! Microsoft の代わりをする模擬サーバーを立てて、サインインと読み書きを確かめる。

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};

use cloud_oauth::fake::{serve, Reply};
use recovery_engine::placement::{collect, place, Tier};

use super::*;

#[derive(Default)]
struct Fake {
    files: BTreeMap<String, Vec<u8>>,
    refresh: String,
    issued: u32,
    revoked: bool,
    /// 次の操作で、アクセストークンが失効していたことにする。
    expire_next: bool,
    /// 取り替えの要求に秘密が入っていた回数（公開クライアントなので 0 のはず）。
    secrets_sent: u32,
}

const PREFIX: &str = "/graph/me/drive/special/approot:/";

fn fake_microsoft() -> (Endpoints, Arc<Mutex<Fake>>) {
    let fake = Arc::new(Mutex::new(Fake { refresh: "refresh-1".into(), ..Fake::default() }));
    let shared = Arc::clone(&fake);
    let base = serve(move |request| {
        let mut fake = shared.lock().unwrap();
        if request.path == "/token" {
            let form = request.form();
            fake.secrets_sent += u32::from(form.contains_key("client_secret"));
            let valid = form.get("client_id").map(String::as_str) == Some("public-client")
                && form.get("grant_type").map(String::as_str) == Some("refresh_token")
                && form.get("scope").map(String::as_str) == Some("Files.ReadWrite.AppFolder offline_access")
                && form.get("refresh_token") == Some(&fake.refresh)
                && !fake.revoked;
            if !valid {
                return Reply::json(400, serde_json::json!({ "error": "invalid_grant" }));
            }
            // Microsoft は取り替えのたびに新しい更新用のトークンを出す
            fake.issued += 1;
            fake.refresh = format!("refresh-{}", fake.issued + 1);
            return Reply::json(
                200,
                serde_json::json!({ "access_token": format!("access-{}", fake.issued), "refresh_token": fake.refresh, "expires_in": 3600 }),
            );
        }
        if let Some(name) = request.path.strip_prefix("/download/") {
            // 転送先は、認証なしで読める一時的な URL
            return match fake.files.get(name) {
                Some(content) => Reply::new(200, content.clone()),
                None => Reply::new(404, "{}"),
            };
        }
        let current = format!("access-{}", fake.issued);
        if request.bearer() != Some(current.as_str()) || std::mem::take(&mut fake.expire_next) {
            return Reply::new(401, "{}");
        }
        // アプリ フォルダーの外は見せない
        let Some(rest) = request.path.strip_prefix(PREFIX) else { return Reply::new(403, "{}") };
        match (request.method.as_str(), rest.strip_suffix(":/content")) {
            ("PUT", Some(name)) => {
                if request.query.get("@microsoft.graph.conflictBehavior").map(String::as_str) != Some("replace") {
                    return Reply::new(409, "{}");
                }
                fake.files.insert(name.to_owned(), request.body.clone());
                Reply::json(201, serde_json::json!({ "id": name }))
            }
            ("GET", Some(name)) if fake.files.contains_key(name) => {
                Reply::new(302, "").header("Location", &format!("/download/{name}"))
            }
            ("DELETE", None) if fake.files.remove(rest).is_some() => Reply::new(204, ""),
            _ => Reply::json(404, serde_json::json!({ "error": { "code": "itemNotFound" } })),
        }
    });
    let endpoints =
        Endpoints { authorize: format!("{base}/authorize"), token: format!("{base}/token"), graph: format!("{base}/graph") };
    (endpoints, fake)
}

fn folder(endpoints: &Endpoints, saved: &Arc<Mutex<Vec<String>>>) -> AppFolder {
    let sink = Arc::clone(saved);
    let tokens = tokens("public-client", endpoints, Zeroizing::new("refresh-1".into()))
        .on_rotate(move |token| sink.lock().unwrap().push(token.to_owned()));
    AppFolder::new(tokens, endpoints)
}

#[test]
fn sign_in_is_a_public_client_asking_only_for_the_app_folder() {
    let sign_in = sign_in("public-client", &Endpoints::default()).unwrap();
    let url = url::Url::parse(&sign_in.url).unwrap();
    assert!(sign_in.url.starts_with("https://login.microsoftonline.com/common/oauth2/v2.0/authorize?"));
    let param = |name: &str| url.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned()).unwrap();
    assert_eq!(param("scope"), "Files.ReadWrite.AppFolder offline_access");
    assert_eq!(param("code_challenge_method"), "S256");
    assert!(param("redirect_uri").starts_with("http://localhost:"));
    assert!(!sign_in.url.contains("client_secret"));
}

#[test]
fn values_round_trip_in_the_app_folder_and_rotated_tokens_are_saved() {
    let (endpoints, fake) = fake_microsoft();
    let saved = Arc::new(Mutex::new(Vec::new()));
    let app = folder(&endpoints, &saved);
    assert_eq!(app.get("a").unwrap(), None);
    app.put("a", b"one").unwrap();
    app.put("a", b"two").unwrap();
    app.put("b", b"other").unwrap();
    assert_eq!(app.get("a").unwrap().as_deref().map(Vec::as_slice), Some(b"two".as_slice()));
    assert_eq!(fake.lock().unwrap().files.len(), 2);
    app.remove("a").unwrap();
    app.remove("a").unwrap();
    assert_eq!(app.get("a").unwrap(), None);
    // アクセストークンは使い回す。取り替えたときに出た新しい更新用のトークンは保存に回る
    assert_eq!(fake.lock().unwrap().issued, 1);
    assert_eq!(*saved.lock().unwrap(), ["refresh-2"]);
    assert_eq!(fake.lock().unwrap().secrets_sent, 0);
}

#[test]
fn an_access_token_that_expired_early_is_replaced_once() {
    let (endpoints, fake) = fake_microsoft();
    let saved = Arc::new(Mutex::new(Vec::new()));
    let app = folder(&endpoints, &saved);
    app.put("a", b"one").unwrap();
    fake.lock().unwrap().expire_next = true;
    assert_eq!(app.get("a").unwrap().as_deref().map(Vec::as_slice), Some(b"one".as_slice()));
    assert_eq!(fake.lock().unwrap().issued, 2);
    // 2 回目の取り替えには、1 回目で受け取った新しい更新用のトークンを使っている
    assert_eq!(*saved.lock().unwrap(), ["refresh-2", "refresh-3"]);
}

#[test]
fn a_revoked_connection_is_reported_as_unavailable_not_as_empty() {
    let (endpoints, fake) = fake_microsoft();
    fake.lock().unwrap().revoked = true;
    let store = MicrosoftShareStore::connected(folder(&endpoints, &Arc::default()));
    assert_eq!(store.put("abc", 0, "share"), Err(StoreError::Unavailable));
    assert_eq!(store.get("abc", 0), Err(StoreError::Unavailable));
    assert!(!MicrosoftShareStore::not_connected().is_available());
    assert_eq!(MicrosoftShareStore::not_connected().get("abc", 0), Err(StoreError::Unavailable));
    assert!(store.put("../x", 0, "share").is_err());
}

/// 端末と、Google の代わりの置き場所。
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
fn microsoft_alone_holds_one_share_and_the_user_keeps_one() {
    // Windows で、Microsoft アカウントだけを接続した場合。
    let (endpoints, fake) = fake_microsoft();
    let microsoft = MicrosoftShareStore::connected(folder(&endpoints, &Arc::default()));
    assert!(!microsoft.is_end_to_end_encrypted());
    let device = Memory("device", Provider::Device, Mutex::default());
    let shares = ["share-1", "share-2", "share-3"].iter().map(|s| Zeroizing::new(s.to_string())).collect();
    let placed = place("abc123", shares, &device, &[&microsoft]);
    // Microsoft から中身が読めるので、2 個は預けない。「クラウド 1 つで復旧できる」とも名乗らない。
    assert_eq!(placed.tier, Tier::Manual);
    assert_eq!(placed.stored_in, ["device", "Microsoft アカウント"]);
    assert_eq!(placed.manual.iter().map(|s| s.as_str()).collect::<Vec<_>>(), ["share-3"]);
    assert_eq!(placed.limited, ["Microsoft アカウント"]);
    let files = fake.lock().unwrap().files.clone();
    assert_eq!(files.len(), 1);
    assert_eq!(files.values().next().unwrap(), b"share-2");
}

#[test]
fn with_google_and_microsoft_the_tier_is_two_clouds_and_microsoft_holds_one_share() {
    // Windows や Android で、Apple がない場合の組み合わせ
    let (endpoints, fake) = fake_microsoft();
    let microsoft = MicrosoftShareStore::connected(folder(&endpoints, &Arc::default()));
    let device = Memory("device", Provider::Device, Mutex::default());
    let google = Memory("google", Provider::Google, Mutex::default());
    let shares = ["share-1", "share-2", "share-3"].iter().map(|s| Zeroizing::new(s.to_string())).collect();
    let placed = place("abc123", shares, &device, &[&google, &microsoft]);
    assert_eq!(placed.tier, Tier::TwoClouds);
    assert!(placed.manual.is_empty());
    assert_eq!(placed.stored_in, ["device", "google", "Microsoft アカウント"]);
    let files = fake.lock().unwrap().files.clone();
    assert_eq!(files.len(), 1);
    assert_eq!(files.values().next().unwrap(), b"share-3");
    assert_eq!(collect("abc123", &[&microsoft]).iter().map(|s| s.as_str()).collect::<Vec<_>>(), ["share-3"]);
}
