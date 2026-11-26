//! 利用者の Google アカウントを、復旧断片の置き場所として使う。
//!
//! Google ドライブの「アプリ専用の領域（appDataFolder）」に、断片を小さなファイルとして置く。
//! 求める権限はこの領域だけで、利用者の他のファイルは見えない。運営元のサーバーは経由しない。
//!
//! この領域の中身は Google から読める（端末間で暗号化される保存先ではない）。そのため、
//! ここに置くのは断片 1 個だけにする。断片 1 個では何も復元できない。
//!
//! サインインは、ブラウザを開いて行う OAuth 2.0（PKCE つき、この Mac 上の一時的な受け口に
//! 結果を戻す方式）。アプリが利用者の Google のパスワードに触れることはない。
//!
//! 注意: 通信は同期（待つ）型で行う。非同期ランタイムのスレッドの中から呼ばないこと。
//!
//! 未監査。

#![forbid(unsafe_code)]

use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand_core::{OsRng, RngCore};
use recovery_engine::placement::{ShareStore, StoreError};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

/// 求める権限。アプリ専用の領域だけ。
const SCOPE: &str = "https://www.googleapis.com/auth/drive.appdata";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GoogleError {
    #[error("sign-in was cancelled or timed out")]
    SignIn,
    /// 接続が取り消された、または期限切れ。もう一度サインインが必要。
    #[error("the Google connection is no longer valid")]
    Reconnect,
    #[error("could not reach Google")]
    Network,
    #[error("Google returned an unexpected response ({0})")]
    Api(u16),
}

/// Google Cloud で発行した OAuth クライアント。デスクトップアプリ用のクライアントでは、
/// `client_secret` は秘密として扱われない値だが、発行元（開発元）ごとのものなので
/// リポジトリには入れない。
#[derive(Clone, Debug)]
pub struct OAuthClient {
    pub client_id: String,
    pub client_secret: String,
}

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

fn http() -> Result<reqwest::blocking::Client, GoogleError> {
    // TLS の実装（ring）を既定として登録する。他で登録済みならそのまま使う。
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::blocking::Client::builder().timeout(Duration::from_secs(20)).build().map_err(|_| GoogleError::Network)
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

/// 進行中のサインイン。ブラウザで `url` を開いてもらい、[`SignIn::finish`] で結果を待つ。
pub struct SignIn {
    pub url: String,
    listener: TcpListener,
    redirect_uri: String,
    state: String,
    verifier: Zeroizing<String>,
    client: OAuthClient,
    endpoints: Endpoints,
}

impl SignIn {
    /// サインインを始める。この Mac 上に、結果を受け取る一時的な受け口を開く。
    pub fn start(client: &OAuthClient, endpoints: &Endpoints) -> Result<Self, GoogleError> {
        // 127.0.0.1 だけで待ち受ける。ポートは OS に選ばせる。
        let listener = TcpListener::bind(("127.0.0.1", 0)).map_err(|_| GoogleError::SignIn)?;
        let port = listener.local_addr().map_err(|_| GoogleError::SignIn)?.port();
        let redirect_uri = format!("http://127.0.0.1:{port}");
        let state = random_token();
        let verifier = Zeroizing::new(random_token());
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut url = url::Url::parse(&endpoints.authorize).map_err(|_| GoogleError::SignIn)?;
        url.query_pairs_mut()
            .append_pair("client_id", &client.client_id)
            .append_pair("redirect_uri", &redirect_uri)
            .append_pair("response_type", "code")
            .append_pair("scope", SCOPE)
            .append_pair("code_challenge", &challenge)
            .append_pair("code_challenge_method", "S256")
            .append_pair("state", &state)
            // 更新用のトークンを確実に受け取るための指定。
            .append_pair("access_type", "offline")
            .append_pair("prompt", "consent");
        Ok(Self { url: url.into(), listener, redirect_uri, state, verifier, client: client.clone(), endpoints: endpoints.clone() })
    }

    /// ブラウザからの戻りを待ち、更新用のトークンを受け取る。
    pub fn finish(self, timeout: Duration) -> Result<Zeroizing<String>, GoogleError> {
        let code = self.wait_for_code(timeout)?;
        let response = http()?
            .post(&self.endpoints.token)
            .form(&[
                ("client_id", self.client.client_id.as_str()),
                ("client_secret", self.client.client_secret.as_str()),
                ("code", code.as_str()),
                ("code_verifier", self.verifier.as_str()),
                ("grant_type", "authorization_code"),
                ("redirect_uri", self.redirect_uri.as_str()),
            ])
            .send()
            .map_err(|_| GoogleError::Network)?;
        if !response.status().is_success() {
            return Err(GoogleError::SignIn);
        }
        #[derive(Deserialize)]
        struct Tokens {
            refresh_token: Option<String>,
        }
        let tokens: Tokens = response.json().map_err(|_| GoogleError::SignIn)?;
        tokens.refresh_token.map(Zeroizing::new).ok_or(GoogleError::SignIn)
    }

    fn wait_for_code(&self, timeout: Duration) -> Result<Zeroizing<String>, GoogleError> {
        self.listener.set_nonblocking(true).map_err(|_| GoogleError::SignIn)?;
        let deadline = Instant::now() + timeout;
        loop {
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    stream.set_nonblocking(false).ok();
                    stream.set_read_timeout(Some(Duration::from_secs(5))).ok();
                    let mut line = String::new();
                    BufReader::new(&stream).read_line(&mut line).ok();
                    // "GET /?code=...&state=... HTTP/1.1"
                    let target = line.split_whitespace().nth(1).unwrap_or("");
                    let query = url::Url::parse(&format!("http://127.0.0.1{target}")).ok();
                    let param = |name: &str| {
                        query.as_ref()?.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned())
                    };
                    // 別のページやプログラムが受け口を叩いても、state が合わなければ無視して待ち続ける。
                    let matches = param("state").as_deref() == Some(self.state.as_str());
                    let code = param("code").filter(|_| matches);
                    let body = if code.is_some() {
                        "NoHack を Google アカウントに接続しました。このタブを閉じて、NoHack に戻ってください。"
                    } else {
                        "接続できませんでした。NoHack からやり直してください。"
                    };
                    let _ = write!(
                        stream,
                        "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    if let Some(code) = code {
                        return Ok(Zeroizing::new(code));
                    }
                    if matches {
                        // 利用者が同意画面で拒否した（error=access_denied など）。
                        return Err(GoogleError::SignIn);
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    if Instant::now() >= deadline {
                        return Err(GoogleError::SignIn);
                    }
                    std::thread::sleep(Duration::from_millis(100));
                }
                Err(_) => return Err(GoogleError::SignIn),
            }
        }
    }
}

/// アプリ専用の領域への読み書き。
pub struct AppData {
    client: OAuthClient,
    endpoints: Endpoints,
    refresh_token: Zeroizing<String>,
    /// 取得済みのアクセストークンと、その期限。
    access: Mutex<Option<(Zeroizing<String>, Instant)>>,
}

impl AppData {
    pub fn new(client: OAuthClient, endpoints: Endpoints, refresh_token: Zeroizing<String>) -> Self {
        Self { client, endpoints, refresh_token, access: Mutex::new(None) }
    }

    fn access_token(&self, http: &reqwest::blocking::Client) -> Result<Zeroizing<String>, GoogleError> {
        let mut cached = self.access.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((token, expires)) = cached.as_ref() {
            if Instant::now() < *expires {
                return Ok(token.clone());
            }
        }
        let response = http
            .post(&self.endpoints.token)
            .form(&[
                ("client_id", self.client.client_id.as_str()),
                ("client_secret", self.client.client_secret.as_str()),
                ("refresh_token", self.refresh_token.as_str()),
                ("grant_type", "refresh_token"),
            ])
            .send()
            .map_err(|_| GoogleError::Network)?;
        // 更新用のトークンが取り消された、期限が切れた場合は 400 / 401 が返る。
        if matches!(response.status().as_u16(), 400 | 401) {
            return Err(GoogleError::Reconnect);
        }
        if !response.status().is_success() {
            return Err(GoogleError::Api(response.status().as_u16()));
        }
        #[derive(Deserialize)]
        struct Access {
            access_token: String,
            expires_in: Option<u64>,
        }
        let access: Access = response.json().map_err(|_| GoogleError::Api(200))?;
        let token = Zeroizing::new(access.access_token);
        // 期限の少し前に取り直す。
        let lifetime = Duration::from_secs(access.expires_in.unwrap_or(300).saturating_sub(60));
        *cached = Some((token.clone(), Instant::now() + lifetime));
        Ok(token)
    }

    fn check(response: reqwest::blocking::Response) -> Result<reqwest::blocking::Response, GoogleError> {
        match response.status().as_u16() {
            200..=299 => Ok(response),
            401 => Err(GoogleError::Reconnect),
            other => Err(GoogleError::Api(other)),
        }
    }

    fn find(&self, http: &reqwest::blocking::Client, token: &str, name: &str) -> Result<Option<String>, GoogleError> {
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
            .map_err(|_| GoogleError::Network)?;
        let list: List = Self::check(response)?.json().map_err(|_| GoogleError::Api(200))?;
        Ok(list.files.into_iter().next().map(|f| f.id))
    }

    /// 名前を付けて値を置く。同じ名前があれば置き換える。
    pub fn put(&self, name: &str, value: &[u8]) -> Result<(), GoogleError> {
        let http = http()?;
        let token = self.access_token(&http)?;
        let id = match self.find(&http, &token, name)? {
            Some(id) => id,
            None => {
                #[derive(Deserialize)]
                struct Created {
                    id: String,
                }
                let response = http
                    .post(format!("{}/files", self.endpoints.drive))
                    .bearer_auth(token.as_str())
                    .json(&serde_json::json!({ "name": name, "parents": ["appDataFolder"] }))
                    .send()
                    .map_err(|_| GoogleError::Network)?;
                Self::check(response)?.json::<Created>().map_err(|_| GoogleError::Api(200))?.id
            }
        };
        let response = http
            .patch(format!("{}/files/{id}", self.endpoints.upload))
            .bearer_auth(token.as_str())
            .query(&[("uploadType", "media")])
            .header("Content-Type", "application/octet-stream")
            .body(value.to_vec())
            .send()
            .map_err(|_| GoogleError::Network)?;
        Self::check(response).map(|_| ())
    }

    pub fn get(&self, name: &str) -> Result<Option<Zeroizing<Vec<u8>>>, GoogleError> {
        let http = http()?;
        let token = self.access_token(&http)?;
        let Some(id) = self.find(&http, &token, name)? else { return Ok(None) };
        let response = http
            .get(format!("{}/files/{id}", self.endpoints.drive))
            .bearer_auth(token.as_str())
            .query(&[("alt", "media")])
            .send()
            .map_err(|_| GoogleError::Network)?;
        let bytes = Self::check(response)?.bytes().map_err(|_| GoogleError::Network)?;
        Ok(Some(Zeroizing::new(bytes.to_vec())))
    }

    pub fn remove(&self, name: &str) -> Result<(), GoogleError> {
        let http = http()?;
        let token = self.access_token(&http)?;
        if let Some(id) = self.find(&http, &token, name)? {
            let response = http
                .delete(format!("{}/files/{id}", self.endpoints.drive))
                .bearer_auth(token.as_str())
                .send()
                .map_err(|_| GoogleError::Network)?;
            Self::check(response)?;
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

fn failed(e: GoogleError) -> StoreError {
    match e {
        GoogleError::Reconnect => StoreError::Unavailable,
        other => StoreError::Failed(other.to_string()),
    }
}

impl ShareStore for GoogleShareStore {
    fn label(&self) -> &str {
        "Google アカウント"
    }

    fn is_available(&self) -> bool {
        self.app_data.is_some()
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
