//! 利用者の Google アカウントを、復旧断片の置き場所として使う。
//!
//! Google ドライブの「アプリ専用の領域（appDataFolder）」に、断片を小さなファイルとして置く。
//! 求める権限はこの領域だけで、利用者の他のファイルは見えない。運営元のサーバーは経由しない。
//!
//! この領域の中身は Google から読める（端末間で暗号化される保存先ではない）。そのため、
//! ここに置くのは断片 1 個だけにする。断片 1 個では何も復元できない。
//!
//! サインインは、ブラウザを開いて行う OAuth 2.0（PKCE つき、この端末上の一時的な受け口に
//! 結果を戻す方式。[`cloud_oauth`] を参照）。アプリが利用者の Google のパスワードに触れることはない。
//!
//! Google のデスクトップ向けクライアントは、秘密ではない「クライアントの秘密」を送る方式。
//! Android と iOS では、秘密を持たない各 OS 向けのクライアントを使う（README を参照）。
//!
//! 注意: 通信は同期（待つ）型で行う。非同期ランタイムのスレッドの中から呼ばないこと。
//!
//! 未監査。

#![forbid(unsafe_code)]

use recovery_engine::placement::{Provider, ShareStore, StoreError};
use serde::Deserialize;
use zeroize::Zeroizing;

pub use cloud_oauth::{OAuthClient, OAuthError, SignIn, Tokens};

/// 以前の名前。
pub type GoogleError = OAuthError;

/// 求める権限。アプリ専用の領域だけ。
const SCOPE: &str = "https://www.googleapis.com/auth/drive.appdata";

/// 接続先。既定は Google。テストでは模擬サーバーに差し替える。
#[derive(Clone, Debug)]
pub struct Endpoints {
    pub authorize: String,
    pub token: String,
    pub drive: String,
    pub upload: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        Self {
            authorize: "https://accounts.google.com/o/oauth2/v2/auth".into(),
            token: "https://oauth2.googleapis.com/token".into(),
            drive: "https://www.googleapis.com/drive/v3".into(),
            upload: "https://www.googleapis.com/upload/drive/v3".into(),
        }
    }
}

impl Endpoints {
    pub fn authority(&self) -> cloud_oauth::Authority {
        cloud_oauth::Authority {
            authorize: self.authorize.clone(),
            token: self.token.clone(),
            scope: SCOPE.into(),
            // 更新用のトークンを確実に受け取るための指定。
            extra: vec![("access_type".into(), "offline".into()), ("prompt".into(), "consent".into())],
            redirect_host: "127.0.0.1".into(),
            scope_on_refresh: false,
        }
    }
}

/// サインインを始める。
pub fn sign_in(client: &OAuthClient, endpoints: &Endpoints) -> Result<SignIn, OAuthError> {
    SignIn::start(client, &endpoints.authority())
}

/// 接続済みの更新用トークンから、トークンの取り替え役を作る。
pub fn tokens(client: OAuthClient, endpoints: &Endpoints, refresh_token: Zeroizing<String>) -> Tokens {
    Tokens::new(client, endpoints.authority(), refresh_token)
}

/// アプリ専用の領域への読み書き。
pub struct AppData {
    tokens: Tokens,
    endpoints: Endpoints,
}

impl AppData {
    pub fn new(tokens: Tokens, endpoints: &Endpoints) -> Self {
        Self { tokens, endpoints: endpoints.clone() }
    }

    fn check(&self, response: reqwest::blocking::Response) -> Result<reqwest::blocking::Response, OAuthError> {
        let result = cloud_oauth::check(response);
        if result.as_ref().err() == Some(&OAuthError::Reconnect) {
            // アクセストークンが早めに失効した場合に備え、次の操作では取り直す。
            self.tokens.forget_access();
        }
        result
    }

    fn find(&self, http: &reqwest::blocking::Client, token: &str, name: &str) -> Result<Option<String>, OAuthError> {
        #[derive(Deserialize)]
        struct File {
            id: String,
        }
        #[derive(Deserialize)]
        struct List {
            #[serde(default)]
            files: Vec<File>,
        }
        let query = format!("name = '{name}' and trashed = false");
        let response = http
            .get(format!("{}/files", self.endpoints.drive))
            .bearer_auth(token)
            .query(&[("spaces", "appDataFolder"), ("q", query.as_str()), ("fields", "files(id)")])
            .send()
            .map_err(|_| OAuthError::Network)?;
        let list: List = self.check(response)?.json().map_err(|_| OAuthError::Api(200))?;
        Ok(list.files.into_iter().next().map(|f| f.id))
    }

    /// 名前を付けて値を置く。同じ名前があれば置き換える。
    pub fn put(&self, name: &str, value: &[u8]) -> Result<(), OAuthError> {
        let http = cloud_oauth::http()?;
        let token = self.tokens.access_token(&http)?;
        let mut created = false;
        let id = match self.find(&http, &token, name)? {
            Some(id) => id,
            None => {
                created = true;
                #[derive(Deserialize)]
                struct Created {
                    id: String,
                }
                let response = http
                    .post(format!("{}/files", self.endpoints.drive))
                    .bearer_auth(token.as_str())
                    .json(&serde_json::json!({ "name": name, "parents": ["appDataFolder"] }))
                    .send()
                    .map_err(|_| OAuthError::Network)?;
                self.check(response)?.json::<Created>().map_err(|_| OAuthError::Api(200))?.id
            }
        };
        let response = http
            .patch(format!("{}/files/{id}", self.endpoints.upload))
            .bearer_auth(token.as_str())
            .query(&[("uploadType", "media")])
            .header("Content-Type", "application/octet-stream")
            .body(value.to_vec())
            .send()
            .map_err(|_| OAuthError::Network)
            .and_then(|response| self.check(response));
        if response.is_err() && created {
            // 中身を書けなかった。いま作った空のファイルを残さない（残すと、空の値が
            // 「預けてある」ように見える）。消せなくても、空の値は `get` が「ない」と扱う。
            let _ = http.delete(format!("{}/files/{id}", self.endpoints.drive)).bearer_auth(token.as_str()).send();
        }
        response.map(|_| ())
    }

    pub fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, OAuthError> {
        let http = cloud_oauth::http()?;
        let token = self.tokens.access_token(&http)?;
        let Some(id) = self.find(&http, &token, name)? else { return Ok(None) };
        let response = http
            .get(format!("{}/files/{id}", self.endpoints.drive))
            .bearer_auth(token.as_str())
            .query(&[("alt", "media")])
            .send()
            .map_err(|_| OAuthError::Network)?;
        let bytes = self.check(response)?.bytes().map_err(|_| OAuthError::Network)?;
        // 空のファイルは、中身の書き込みに失敗した跡。値がないものとして扱う。
        Ok((!bytes.is_empty()).then(|| Zeroizing::new(bytes.to_vec())))
    }

    pub fn remove(&self, name: &str) -> Result<(), OAuthError> {
        let http = cloud_oauth::http()?;
        let token = self.tokens.access_token(&http)?;
        if let Some(id) = self.find(&http, &token, name)? {
            let response = http
                .delete(format!("{}/files/{id}", self.endpoints.drive))
                .bearer_auth(token.as_str())
                .send()
                .map_err(|_| OAuthError::Network)?;
            self.check(response)?;
        }
        Ok(())
    }
}

/// 復旧断片の置き場所としての Google アカウント。接続していなければ「使えない」になる。
pub struct GoogleShareStore {
    app_data: Option<AppData>,
}

impl GoogleShareStore {
    pub fn connected(app_data: AppData) -> Self {
        Self { app_data: Some(app_data) }
    }

    pub fn not_connected() -> Self {
        Self { app_data: None }
    }

    fn name(vault_id: &str, slot: u8) -> Result<String, StoreError> {
        // 検索の式に埋め込むので、想定した形の識別子だけを受け付ける。
        let safe = !vault_id.is_empty() && vault_id.len() <= 64 && vault_id.bytes().all(|b| b.is_ascii_alphanumeric());
        safe.then(|| format!("nohack-recovery-{vault_id}-{slot}")).ok_or_else(|| StoreError::Failed("invalid vault id".into()))
    }

    fn app_data(&self) -> Result<&AppData, StoreError> {
        self.app_data.as_ref().ok_or(StoreError::Unavailable)
    }
}

fn failed(e: OAuthError) -> StoreError {
    match e {
        OAuthError::Reconnect => StoreError::Unavailable,
        other => StoreError::Failed(other.to_string()),
    }
}

impl ShareStore for GoogleShareStore {
    fn label(&self) -> &str {
        "Google アカウント"
    }

    fn provider(&self) -> Provider {
        Provider::Google
    }

    fn is_available(&self) -> bool {
        self.app_data.is_some()
    }

    fn is_end_to_end_encrypted(&self) -> bool {
        // Google から中身が読める。ここには断片を 1 個しか置かせない。
        false
    }

    fn put(&self, vault_id: &str, slot: u8, share: &str) -> Result<(), StoreError> {
        self.app_data()?.put(&Self::name(vault_id, slot)?, share.as_bytes()).map_err(failed)
    }

    fn get(&self, vault_id: &str, slot: u8) -> Result<Option<Zeroizing<String>>, StoreError> {
        match self.app_data()?.get(&Self::name(vault_id, slot)?).map_err(failed)? {
            Some(bytes) => String::from_utf8(bytes.to_vec())
                .map(|s| Some(Zeroizing::new(s)))
                .map_err(|_| StoreError::Failed("corrupt item".into())),
            None => Ok(None),
        }
    }

    fn remove(&self, vault_id: &str, slot: u8) -> Result<(), StoreError> {
        self.app_data()?.remove(&Self::name(vault_id, slot)?).map_err(failed)
    }
}

#[cfg(test)]
mod tests;
