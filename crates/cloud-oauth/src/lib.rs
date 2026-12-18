//! 利用者のクラウドのアカウント（Google、Microsoft など）に接続するための、共通のサインイン処理。
//!
//! 方式は、端末で動くアプリ向けの OAuth 2.0（RFC 8252）。
//!
//! - 利用者の既定のブラウザでサインインしてもらう。アプリはパスワードに触れない。
//! - 結果は、この端末の上だけで開く一時的な受け口（ループバック）で受け取る。
//! - PKCE（S256）と state で、横取りや押し込みを防ぐ。
//! - 受け取るのは更新用のトークンだけ。操作のたびに、短い期限のアクセストークンへ取り替える。
//!
//! 端末で動くアプリは秘密を保てないので、クライアントの秘密は「秘密ではない値」として扱う。
//! 提供元が秘密なしのクライアント（公開クライアント）を用意している場合は、秘密を送らない。
//!
//! 注意: 通信は同期（待つ）型で行う。非同期ランタイムのスレッドの中から呼ばないこと。
//!
//! 未監査。

#![forbid(unsafe_code)]

use std::io::{Read, Write};
use std::net::{Ipv6Addr, TcpListener, TcpStream};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use base64::Engine;
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OAuthError {
    #[error("sign-in was cancelled or timed out")]
    SignIn,
    /// 接続が取り消された、または期限切れ。もう一度サインインが必要。
    #[error("the connection is no longer valid")]
    Reconnect,
    #[error("could not reach the provider")]
    Network,
    #[error("the provider returned an unexpected response ({0})")]
    Api(u16),
}

/// 提供元で発行した OAuth クライアント。
///
/// `client_secret` は、Google のデスクトップ向けクライアントのように秘密を必ず送る方式でだけ
/// 使う。端末のアプリに入れた値は取り出せるので、秘密としては扱わない。発行元（開発元）ごとの
/// 値なので、リポジトリには入れない。
#[derive(Clone, Debug)]
pub struct OAuthClient {
    pub client_id: String,
    pub client_secret: Option<String>,
}

/// サインインの相手先。
#[derive(Clone, Debug)]
pub struct Authority {
    pub authorize: String,
    pub token: String,
    /// 求める権限。空白区切り。
    pub scope: String,
    /// サインインの URL に足す、提供元ごとの指定。
    pub extra: Vec<(String, String)>,
    /// 受け口の URL に書くホスト名。`127.0.0.1` か `localhost`（提供元が登録を受け付ける方）。
    /// どちらでも、待ち受けるのはこの端末の上だけ。
    pub redirect_host: String,
    /// トークンを取り替えるときにも権限を送る（Microsoft の方式）。
    pub scope_on_refresh: bool,
}

pub fn http() -> Result<reqwest::blocking::Client, OAuthError> {
    // TLS の実装（ring）を既定として登録する。他で登録済みならそのまま使う。
    let _ = rustls::crypto::ring::default_provider().install_default();
    reqwest::blocking::Client::builder().timeout(Duration::from_secs(20)).build().map_err(|_| OAuthError::Network)
}

/// 応答の状態を見て、失敗を分類する。401 は「接続し直しが必要」。
pub fn check(response: reqwest::blocking::Response) -> Result<reqwest::blocking::Response, OAuthError> {
    match response.status().as_u16() {
        200..=299 => Ok(response),
        401 => Err(OAuthError::Reconnect),
        other => Err(OAuthError::Api(other)),
    }
}

fn random_token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    URL_SAFE_NO_PAD.encode(bytes)
}

fn token_form<'a>(client: &'a OAuthClient, mut form: Vec<(&'a str, &'a str)>) -> Vec<(&'a str, &'a str)> {
    form.push(("client_id", client.client_id.as_str()));
    if let Some(secret) = &client.client_secret {
        form.push(("client_secret", secret.as_str()));
    }
    form
}

/// 進行中のサインイン。ブラウザで `url` を開いてもらい、[`SignIn::finish`] で結果を待つ。
pub struct SignIn {
    pub url: String,
    listeners: Vec<TcpListener>,
    redirect_uri: String,
    state: String,
    verifier: Zeroizing<String>,
    client: OAuthClient,
    authority: Authority,
}

impl SignIn {
    /// サインインを始める。この端末の上に、結果を受け取る一時的な受け口を開く。
    pub fn start(client: &OAuthClient, authority: &Authority) -> Result<Self, OAuthError> {
        // この端末の上だけで待ち受ける。ポートは OS に選ばせる。`localhost` は IPv6 に
        // 向くことがあるので、同じポートで [::1] にも開いておく（開けなければ IPv4 だけ）。
        let v4 = TcpListener::bind(("127.0.0.1", 0)).map_err(|_| OAuthError::SignIn)?;
        let port = v4.local_addr().map_err(|_| OAuthError::SignIn)?.port();
        let mut listeners = vec![v4];
        if authority.redirect_host == "localhost" {
            if let Ok(v6) = TcpListener::bind((Ipv6Addr::LOCALHOST, port)) {
                listeners.push(v6);
            }
        }
        let redirect_uri = format!("http://{}:{port}", authority.redirect_host);
        let state = random_token();
        let verifier = Zeroizing::new(random_token());
        let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
        let mut url = url::Url::parse(&authority.authorize).map_err(|_| OAuthError::SignIn)?;
        {
            let mut query = url.query_pairs_mut();
            query
                .append_pair("client_id", &client.client_id)
                .append_pair("redirect_uri", &redirect_uri)
                .append_pair("response_type", "code")
                .append_pair("scope", &authority.scope)
                .append_pair("code_challenge", &challenge)
                .append_pair("code_challenge_method", "S256")
                .append_pair("state", &state);
            for (name, value) in &authority.extra {
                query.append_pair(name, value);
            }
        }
        Ok(Self {
            url: url.into(),
            listeners,
            redirect_uri,
            state,
            verifier,
            client: client.clone(),
            authority: authority.clone(),
        })
    }

    /// ブラウザからの戻りを待ち、更新用のトークンを受け取る。
    pub fn finish(self, timeout: Duration) -> Result<Zeroizing<String>, OAuthError> {
        let code = self.wait_for_code(timeout)?;
        let form = token_form(
            &self.client,
            vec![
                ("code", code.as_str()),
                ("code_verifier", self.verifier.as_str()),
                ("grant_type", "authorization_code"),
                ("redirect_uri", self.redirect_uri.as_str()),
            ],
        );
        let response = http()?.post(&self.authority.token).form(&form).send().map_err(|_| OAuthError::Network)?;
        if !response.status().is_success() {
            return Err(OAuthError::SignIn);
        }
        #[derive(Deserialize)]
        struct Issued {
            refresh_token: Option<String>,
        }
        let issued: Issued = response.json().map_err(|_| OAuthError::SignIn)?;
        issued.refresh_token.map(Zeroizing::new).ok_or(OAuthError::SignIn)
    }

    fn wait_for_code(&self, timeout: Duration) -> Result<Zeroizing<String>, OAuthError> {
        for listener in &self.listeners {
            listener.set_nonblocking(true).map_err(|_| OAuthError::SignIn)?;
        }
        let deadline = Instant::now() + timeout;
        loop {
            // 期限は毎回確かめる。受け口を叩き続けるプログラムがいても、待ち時間は延びない。
            if Instant::now() >= deadline {
                return Err(OAuthError::SignIn);
            }
            let mut idle = true;
            for listener in &self.listeners {
                match listener.accept() {
                    Ok((stream, _)) => {
                        idle = false;
                        if let Some(result) = self.answer(stream, deadline) {
                            return result;
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                    Err(_) => return Err(OAuthError::SignIn),
                }
            }
            if idle {
                std::thread::sleep(Duration::from_millis(100));
            }
        }
    }

    /// 受け口に来た 1 件に答える。サインインの結果なら `Some`、無関係なら `None`（待ち続ける）。
    fn answer(&self, mut stream: TcpStream, deadline: Instant) -> Option<Result<Zeroizing<String>, OAuthError>> {
        // 要求を送ってこない、少しずつしか送らない、大きすぎる接続は、返事をせずに切って待ち続ける。
        let line = read_request_line(&stream, deadline.min(Instant::now() + REQUEST_TIME))?;
        // "GET /?code=...&state=... HTTP/1.1"
        let target = line.split_whitespace().nth(1).unwrap_or("");
        let query = url::Url::parse(&format!("http://127.0.0.1{target}")).ok();
        let param =
            |name: &str| query.as_ref()?.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned());
        // 別のページやプログラムが受け口を叩いても、state が合わなければ無視して待ち続ける。
        let matches = param("state").as_deref() == Some(self.state.as_str());
        let code = param("code").filter(|_| matches);
        let body = if code.is_some() {
            "NoHack をアカウントに接続しました。このタブを閉じて、NoHack に戻ってください。"
        } else {
            "接続できませんでした。NoHack からやり直してください。"
        };
        let _ = write!(
            stream,
            "HTTP/1.1 200 OK\r\nContent-Type: text/plain; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        );
        match code {
            Some(code) => Some(Ok(Zeroizing::new(code))),
            // 利用者が同意画面で拒否した（error=access_denied など）。
            None if matches => Some(Err(OAuthError::SignIn)),
            None => None,
        }
    }
}

/// 受け口で読む要求の大きさの上限。サインインの結果は 1 行目に収まり、これよりずっと小さい。
const MAX_REQUEST: usize = 8192;
/// 1 件の接続が要求の 1 行目を送り終えるまでに待つ時間。
const REQUEST_TIME: Duration = Duration::from_secs(5);

/// 要求の 1 行目を読む。`until` までに届かない場合と、[`MAX_REQUEST`] を超える場合は `None`。
///
/// 時間の上限は 1 回の読み込みごとではなく接続全体に掛ける。そうしないと、少しずつ送り続ける
/// 接続が、受け口をいつまでも占有できる。
fn read_request_line(mut stream: &TcpStream, until: Instant) -> Option<String> {
    stream.set_nonblocking(false).ok()?;
    let mut raw = Vec::new();
    let mut buf = [0u8; 1024];
    while !raw.contains(&b'\n') {
        let left = until.checked_duration_since(Instant::now()).filter(|d| !d.is_zero())?;
        stream.set_read_timeout(Some(left)).ok()?;
        match stream.read(&mut buf) {
            // 相手が送り終えて閉じた。届いた分で判断する。
            Ok(0) => break,
            Ok(n) => raw.extend_from_slice(&buf[..n]),
            Err(_) => return None,
        }
        if raw.len() > MAX_REQUEST {
            return None;
        }
    }
    let line = raw.split(|b| *b == b'\n').next().unwrap_or_default();
    Some(String::from_utf8_lossy(line).into_owned())
}

type Rotation = Box<dyn Fn(&str) + Send + Sync>;

/// 更新用のトークンを持ち、必要なときにアクセストークンへ取り替える。
///
/// 提供元が取り替えのたびに新しい更新用のトークンを出す場合（Microsoft など）は、新しい方を
/// 使い続け、`on_rotate` で保存し直してもらう。
pub struct Tokens {
    client: OAuthClient,
    authority: Authority,
    refresh: Mutex<Zeroizing<String>>,
    /// 取得済みのアクセストークンと、その期限。
    access: Mutex<Option<(Zeroizing<String>, Instant)>>,
    on_rotate: Option<Rotation>,
}

impl Tokens {
    pub fn new(client: OAuthClient, authority: Authority, refresh_token: Zeroizing<String>) -> Self {
        Self { client, authority, refresh: Mutex::new(refresh_token), access: Mutex::new(None), on_rotate: None }
    }

    /// 更新用のトークンが新しくなったときに呼ぶ処理（保存し直す）を登録する。
    pub fn on_rotate(mut self, f: impl Fn(&str) + Send + Sync + 'static) -> Self {
        self.on_rotate = Some(Box::new(f));
        self
    }

    pub fn access_token(&self, http: &reqwest::blocking::Client) -> Result<Zeroizing<String>, OAuthError> {
        let mut cached = self.access.lock().unwrap_or_else(|e| e.into_inner());
        if let Some((token, expires)) = cached.as_ref() {
            if Instant::now() < *expires {
                return Ok(token.clone());
            }
        }
        let mut refresh = self.refresh.lock().unwrap_or_else(|e| e.into_inner());
        let mut form = vec![("refresh_token", refresh.as_str()), ("grant_type", "refresh_token")];
        if self.authority.scope_on_refresh {
            form.push(("scope", self.authority.scope.as_str()));
        }
        let response = http
            .post(&self.authority.token)
            .form(&token_form(&self.client, form))
            .send()
            .map_err(|_| OAuthError::Network)?;
        // 更新用のトークンが取り消された、期限が切れた場合は 400 / 401 が返る。
        if matches!(response.status().as_u16(), 400 | 401) {
            return Err(OAuthError::Reconnect);
        }
        if !response.status().is_success() {
            return Err(OAuthError::Api(response.status().as_u16()));
        }
        #[derive(Deserialize)]
        struct Access {
            access_token: String,
            expires_in: Option<u64>,
            refresh_token: Option<String>,
        }
        let access: Access = response.json().map_err(|_| OAuthError::Api(200))?;
        if let Some(rotated) = access.refresh_token.filter(|r| r.as_str() != refresh.as_str()) {
            if let Some(save) = &self.on_rotate {
                save(&rotated);
            }
            *refresh = Zeroizing::new(rotated);
        }
        let token = Zeroizing::new(access.access_token);
        // 期限の少し前に取り直す。
        let lifetime = Duration::from_secs(access.expires_in.unwrap_or(300).saturating_sub(60));
        *cached = Some((token.clone(), Instant::now() + lifetime));
        Ok(token)
    }

    /// 次の操作でアクセストークンを取り直させる（401 を受けたときなど）。
    pub fn forget_access(&self) {
        *self.access.lock().unwrap_or_else(|e| e.into_inner()) = None;
    }
}

/// テストのための、ブラウザの代わり。サインインの結果を受け口へ届ける。
#[doc(hidden)]
pub fn browser_returns(redirect_uri: &str, query: &str) {
    let port: u16 = redirect_uri.rsplit(':').next().and_then(|p| p.parse().ok()).expect("redirect port");
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect to loopback");
    let _ = write!(stream, "GET /?{query} HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n");
    let mut reply = String::new();
    let _ = stream.read_to_string(&mut reply);
}

#[cfg(any(test, feature = "fake-server"))]
#[doc(hidden)]
pub mod fake;

#[cfg(test)]
mod tests;
