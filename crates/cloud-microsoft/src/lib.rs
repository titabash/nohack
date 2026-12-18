//! 利用者の Microsoft アカウントを、復旧断片の置き場所として使う。
//!
//! OneDrive の「アプリ専用のフォルダー（アプリ フォルダー）」に、断片を小さなファイルとして
//! 置く。求める権限はこのフォルダーだけ（`Files.ReadWrite.AppFolder`）で、利用者の他の
//! ファイルは見えない。運営元のサーバーは経由しない。
//!
//! このフォルダーの中身は Microsoft から読める（端末間で暗号化される保存先ではない）。
//! そのため、ここに置くのは断片 1 個だけにする。断片 1 個では何も復元できない。
//!
//! サインインは Microsoft ID プラットフォームの「公開クライアント」として行う。端末で動く
//! アプリ向けの方式で、クライアントの秘密を持たない（PKCE とループバックの受け口だけ）。
//! そのため、Windows・macOS・Android・iOS のどれでも同じ登録で使え、秘密の扱いに困らない。
//!
//! 注意: 通信は同期（待つ）型で行う。非同期ランタイムのスレッドの中から呼ばないこと。
//!
//! 未監査。

#![forbid(unsafe_code)]

use recovery_engine::placement::{Provider, ShareStore, StoreError};
use zeroize::Zeroizing;

pub use cloud_oauth::{OAuthClient, OAuthError, SignIn, Tokens};

/// 求める権限。アプリ フォルダーだけと、接続を保つための更新用トークン。
const SCOPE: &str = "Files.ReadWrite.AppFolder offline_access";

/// 接続先。既定は Microsoft。テストでは模擬サーバーに差し替える。
#[derive(Clone, Debug)]
pub struct Endpoints {
    pub authorize: String,
    pub token: String,
    pub graph: String,
}

impl Default for Endpoints {
    fn default() -> Self {
        // common: 個人の Microsoft アカウントと、職場・学校のアカウントの両方を受け付ける。
        Self {
            authorize: "https://login.microsoftonline.com/common/oauth2/v2.0/authorize".into(),
            token: "https://login.microsoftonline.com/common/oauth2/v2.0/token".into(),
            graph: "https://graph.microsoft.com/v1.0".into(),
        }
    }
}

impl Endpoints {
    pub fn authority(&self) -> cloud_oauth::Authority {
        cloud_oauth::Authority {
            authorize: self.authorize.clone(),
            token: self.token.clone(),
            scope: SCOPE.into(),
            // 複数のアカウントを持つ人が、使うアカウントを選べるようにする。
            extra: vec![("prompt".into(), "select_account".into())],
            // Microsoft の登録画面では、端末向けの受け口として http://localhost を登録する
            // （ポートは問われない）。
            redirect_host: "localhost".into(),
            scope_on_refresh: true,
        }
    }
}

/// サインインを始める。秘密なしのクライアントとして扱う。
pub fn sign_in(client_id: &str, endpoints: &Endpoints) -> Result<SignIn, OAuthError> {
    SignIn::start(&OAuthClient { client_id: client_id.into(), client_secret: None }, &endpoints.authority())
}

/// 接続済みの更新用トークンから、トークンの取り替え役を作る。
pub fn tokens(client_id: &str, endpoints: &Endpoints, refresh_token: Zeroizing<String>) -> Tokens {
    Tokens::new(OAuthClient { client_id: client_id.into(), client_secret: None }, endpoints.authority(), refresh_token)
}

/// アプリ フォルダーへの読み書き。
pub struct AppFolder {
    tokens: Tokens,
    graph: String,
}

impl AppFolder {
    pub fn new(tokens: Tokens, endpoints: &Endpoints) -> Self {
        Self { tokens, graph: endpoints.graph.clone() }
    }

    fn item(&self, name: &str) -> String {
        format!("{}/me/drive/special/approot:/{name}", self.graph)
    }

    /// 要求を送る。アクセストークンが途中で失効していたら、1 回だけ取り直して送り直す。
    fn send(
        &self,
        build: impl Fn(&reqwest::blocking::Client, &str) -> reqwest::blocking::RequestBuilder,
    ) -> Result<reqwest::blocking::Response, OAuthError> {
        let http = cloud_oauth::http()?;
        for attempt in 0..2 {
            let token = self.tokens.access_token(&http)?;
            let response = build(&http, &token).send().map_err(|_| OAuthError::Network)?;
            if response.status().as_u16() == 401 && attempt == 0 {
                self.tokens.forget_access();
                continue;
            }
            return Ok(response);
        }
        Err(OAuthError::Reconnect)
    }

    /// 名前を付けて値を置く。同じ名前があれば置き換える。
    pub fn put(&self, name: &str, value: &[u8]) -> Result<(), OAuthError> {
        let url = format!("{}:/content", self.item(name));
        let response = self.send(|http, token| {
            http.put(&url)
                .bearer_auth(token)
                .query(&[("@microsoft.graph.conflictBehavior", "replace")])
                .header("Content-Type", "application/octet-stream")
                .body(value.to_vec())
        })?;
        cloud_oauth::check(response).map(|_| ())
    }

    pub fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, OAuthError> {
        // 中身は、一時的なダウンロード用の URL へ転送されて返る。転送先には認証の情報を
        // 送らない（HTTP クライアントが別のホストへの転送では外す）。
        let url = format!("{}:/content", self.item(name));
        let response = self.send(|http, token| http.get(&url).bearer_auth(token))?;
        if response.status().as_u16() == 404 {
            return Ok(None);
        }
        let bytes = cloud_oauth::check(response)?.bytes().map_err(|_| OAuthError::Network)?;
        Ok(Some(Zeroizing::new(bytes.to_vec())))
    }

    pub fn remove(&self, name: &str) -> Result<(), OAuthError> {
        let url = self.item(name);
        let response = self.send(|http, token| http.delete(&url).bearer_auth(token))?;
        if response.status().as_u16() == 404 {
            return Ok(());
        }
        cloud_oauth::check(response).map(|_| ())
    }
}

/// 復旧断片の置き場所としての Microsoft アカウント。接続していなければ「使えない」になる。
pub struct MicrosoftShareStore {
    folder: Option<AppFolder>,
}

impl MicrosoftShareStore {
    pub fn connected(folder: AppFolder) -> Self {
        Self { folder: Some(folder) }
    }

    pub fn not_connected() -> Self {
        Self { folder: None }
    }

    fn name(vault_id: &str, slot: u8) -> Result<String, StoreError> {
        // URL のパスに埋め込むので、想定した形の識別子だけを受け付ける。
        let safe = !vault_id.is_empty() && vault_id.len() <= 64 && vault_id.bytes().all(|b| b.is_ascii_alphanumeric());
        safe.then(|| format!("nohack-recovery-{vault_id}-{slot}")).ok_or_else(|| StoreError::Failed("invalid vault id".into()))
    }

    fn folder(&self) -> Result<&AppFolder, StoreError> {
        self.folder.as_ref().ok_or(StoreError::Unavailable)
    }
}

fn failed(e: OAuthError) -> StoreError {
    match e {
        OAuthError::Reconnect => StoreError::Unavailable,
        other => StoreError::Failed(other.to_string()),
    }
}

impl ShareStore for MicrosoftShareStore {
    fn label(&self) -> &str {
        "Microsoft アカウント"
    }

    fn provider(&self) -> Provider {
        Provider::Microsoft
    }

    fn is_available(&self) -> bool {
        self.folder.is_some()
    }

    fn is_end_to_end_encrypted(&self) -> bool {
        // Microsoft から中身が読める。ここには断片を 1 個しか置かせない。
        false
    }

    fn put(&self, vault_id: &str, slot: u8, share: &str) -> Result<(), StoreError> {
        self.folder()?.put(&Self::name(vault_id, slot)?, share.as_bytes()).map_err(failed)
    }

    fn get(&self, vault_id: &str, slot: u8) -> Result<Option<Zeroizing<String>>, StoreError> {
        match self.folder()?.get(&Self::name(vault_id, slot)?).map_err(failed)? {
            Some(bytes) => String::from_utf8(bytes.to_vec())
                .map(|s| Some(Zeroizing::new(s)))
                .map_err(|_| StoreError::Failed("corrupt item".into())),
            None => Ok(None),
        }
    }

    fn remove(&self, vault_id: &str, slot: u8) -> Result<(), StoreError> {
        self.folder()?.remove(&Self::name(vault_id, slot)?).map_err(failed)
    }
}

#[cfg(test)]
mod tests;
