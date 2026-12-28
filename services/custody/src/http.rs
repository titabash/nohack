//! HTTP の入口（axum）。

use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::body::Bytes;
use axum::extract::{DefaultBodyLimit, State};
use axum::http::{header, HeaderMap, HeaderValue, StatusCode};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine as _;
use custody_protocol::{check_code, decode, encode, Refusal, Reply, SignedRequest, MAX_BACKUP_BYTES};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use webauthn_rs::prelude::{PublicKeyCredential, RegisterPublicKeyCredential};

use crate::Custody;

type App = State<Arc<Custody>>;

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

struct Failure(Refusal);

impl From<Refusal> for Failure {
    fn from(refusal: Refusal) -> Self {
        Self(refusal)
    }
}

fn status_of(refusal: Refusal) -> StatusCode {
    match refusal {
        Refusal::Malformed => StatusCode::BAD_REQUEST,
        Refusal::Unauthorized => StatusCode::UNAUTHORIZED,
        Refusal::NotFound => StatusCode::NOT_FOUND,
        Refusal::StaleEpoch => StatusCode::CONFLICT,
        Refusal::Closed => StatusCode::GONE,
        Refusal::TooMany => StatusCode::TOO_MANY_REQUESTS,
        Refusal::Internal => StatusCode::INTERNAL_SERVER_ERROR,
    }
}

impl IntoResponse for Failure {
    fn into_response(self) -> Response {
        (status_of(self.0), Json(json!({ "error": self.0 }))).into_response()
    }
}

/// 要求の処理は同期（待つ）型なので、非同期のスレッドを塞がないように別のスレッドで行う。
async fn run<T: Send + 'static>(app: Arc<Custody>, f: impl FnOnce(&Custody) -> Result<T, Refusal> + Send + 'static) -> Result<T, Failure> {
    tokio::task::spawn_blocking(move || f(&app)).await.map_err(|_| Failure(Refusal::Internal))?.map_err(Failure)
}

/// アプリからの署名つきの要求（CBOR）。
async fn signed(State(app): App, body: Bytes) -> Response {
    let result: Result<Reply, Refusal> = match decode::<SignedRequest>(&body) {
        Some(request) => run(app, move |c| c.handle(&request, now())).await.map_err(|f| f.0),
        None => Err(Refusal::Malformed),
    };
    let status = result.as_ref().map_or_else(|e| status_of(*e), |_| StatusCode::OK);
    (status, [(header::CONTENT_TYPE, "application/cbor")], encode(&result)).into_response()
}

fn session(headers: &HeaderMap) -> Result<String, Failure> {
    let value = headers.get(header::AUTHORIZATION).and_then(|v| v.to_str().ok()).and_then(|v| v.strip_prefix("Bearer "));
    value.map(str::to_owned).ok_or(Failure(Refusal::Unauthorized))
}

#[derive(Deserialize)]
struct Link {
    link: String,
}

#[derive(Deserialize)]
struct Finish<T> {
    ceremony: String,
    credential: T,
}

#[derive(Deserialize)]
struct Recover {
    /// 復旧する端末の公開鍵（16 進）。
    key: String,
    /// 利用者が、端末の画面で見て打ち込んだ 6 桁。
    code: String,
}

#[derive(Deserialize)]
struct Cancel {
    request: String,
}

async fn register_start(State(app): App, headers: HeaderMap, Json(body): Json<Link>) -> Result<Response, Failure> {
    let session = session(&headers).ok();
    let (ceremony, options) = run(app, move |c| c.register_start(&body.link, session.as_deref(), now())).await?;
    Ok(Json(json!({ "ceremony": ceremony, "options": options })).into_response())
}

async fn register_finish(State(app): App, Json(body): Json<Finish<RegisterPublicKeyCredential>>) -> Result<Response, Failure> {
    let synced = run(app, move |c| c.register_finish(&body.ceremony, &body.credential, now())).await?;
    Ok(Json(json!({ "synced": synced })).into_response())
}

async fn sign_in_start(State(app): App) -> Result<Response, Failure> {
    let (ceremony, options) = run(app, |c| c.sign_in_start(now())).await?;
    Ok(Json(json!({ "ceremony": ceremony, "options": options })).into_response())
}

async fn sign_in_finish(State(app): App, Json(body): Json<Finish<PublicKeyCredential>>) -> Result<Response, Failure> {
    let session = run(app, move |c| c.sign_in_finish(&body.ceremony, &body.credential, now())).await?;
    Ok(Json(json!({ "session": session })).into_response())
}

async fn web_status(State(app): App, headers: HeaderMap) -> Result<Response, Failure> {
    let session = session(&headers)?;
    let status = run(app, move |c| c.web_status(&session, now())).await?;
    // 画面に要るものだけを返す（端末の鍵は出さない）。
    Ok(Json(json!({
        "deposited": status.epoch.is_some(),
        "passkeys": status.passkeys,
        "synced_passkey": status.synced_passkey,
        "devices": status.devices.len(),
        "pending": status.pending,
    }))
    .into_response())
}

async fn recover(State(app): App, headers: HeaderMap, Json(body): Json<Recover>) -> Result<Response, Failure> {
    let session = session(&headers)?;
    let key: [u8; 32] = hex::decode(&body.key).ok().and_then(|k| k.try_into().ok()).ok_or(Refusal::Malformed)?;
    if body.code.trim() != check_code(&key) {
        return Err(Failure(Refusal::Malformed));
    }
    let (account, pending) = run(app, move |c| c.request_recovery(&session, key, now())).await?;
    Ok(Json(json!({ "account": account, "request": pending })).into_response())
}

async fn cancel(State(app): App, headers: HeaderMap, Json(body): Json<Cancel>) -> Result<StatusCode, Failure> {
    let session = session(&headers)?;
    run(app, move |c| c.web_cancel(&session, &body.request, now())).await?;
    Ok(StatusCode::NO_CONTENT)
}

async fn erase(State(app): App, headers: HeaderMap) -> Result<StatusCode, Failure> {
    let session = session(&headers)?;
    run(app, move |c| c.web_erase(&session, now())).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// 配る Web の画面（ビルドしたもの）。起動時に全て読み込む。要求の住所をファイルの場所として使わない。
#[derive(Default)]
pub struct Site {
    files: BTreeMap<String, (&'static str, Bytes)>,
    /// `index.html` に直に書かれた起動用のスクリプトのハッシュ。これ以外の直書きは動かない。
    scripts: String,
}

impl Site {
    pub fn load(dir: &Path) -> std::io::Result<Self> {
        let mut site = Self::default();
        let mut folders = vec![(dir.to_owned(), String::new())];
        while let Some((folder, prefix)) = folders.pop() {
            for entry in std::fs::read_dir(folder)? {
                let entry = entry?;
                let name = format!("{prefix}/{}", entry.file_name().to_string_lossy());
                if entry.file_type()?.is_dir() {
                    folders.push((entry.path(), name));
                    continue;
                }
                let kind = match name.rsplit('.').next() {
                    Some("html") => "text/html; charset=utf-8",
                    Some("js") => "text/javascript; charset=utf-8",
                    Some("css") => "text/css; charset=utf-8",
                    Some("wasm") => "application/wasm",
                    _ => continue,
                };
                let bytes = std::fs::read(entry.path())?;
                if name == "/index.html" {
                    let page = String::from_utf8_lossy(&bytes);
                    for inline in page.split("<script type=\"module\">").skip(1).filter_map(|p| p.split("</script>").next()) {
                        let hash = base64::engine::general_purpose::STANDARD.encode(Sha256::digest(inline.as_bytes()));
                        site.scripts.push_str(&format!(" 'sha256-{hash}'"));
                    }
                }
                site.files.insert(if name == "/index.html" { "/".into() } else { name }, (kind, bytes.into()));
            }
        }
        Ok(site)
    }

    fn policy(&self) -> HeaderValue {
        let policy = format!(
            "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'{}; style-src 'self'; connect-src 'self'; img-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
            self.scripts
        );
        HeaderValue::from_str(&policy).expect("the policy is ASCII")
    }
}

async fn page(site: Arc<Site>, uri: axum::http::Uri) -> Response {
    match site.files.get(uri.path()) {
        Some((kind, bytes)) => ([(header::CONTENT_TYPE, *kind)], bytes.clone()).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// 全ての応答に付ける守り。ほかのサイトの部品を読み込ませず、枠の中にも出させない。
async fn guard(policy: HeaderValue, request: axum::extract::Request, next: Next) -> Response {
    let mut response = next.run(request).await;
    response.headers_mut().insert(header::CONTENT_SECURITY_POLICY, policy);
    for (name, value) in [
        ("strict-transport-security", "max-age=63072000; includeSubDomains"),
        ("x-content-type-options", "nosniff"),
        ("referrer-policy", "no-referrer"),
        ("cache-control", "no-store"),
    ] {
        response.headers_mut().insert(name, HeaderValue::from_static(value));
    }
    response
}

/// 受け付けを始める。止めるまで戻らない。
pub async fn serve(listener: tokio::net::TcpListener, router: Router) -> std::io::Result<()> {
    axum::serve(listener, router).await
}

pub fn router(custody: Arc<Custody>) -> Router {
    router_with(custody, Site::default())
}

pub fn router_with(custody: Arc<Custody>, site: Site) -> Router {
    let (policy, site) = (site.policy(), Arc::new(site));
    Router::new()
        .route("/v1/signed", post(signed).layer(DefaultBodyLimit::max(MAX_BACKUP_BYTES + 64 * 1024)))
        .route("/web/register/start", post(register_start))
        .route("/web/register/finish", post(register_finish))
        .route("/web/sign-in/start", post(sign_in_start))
        .route("/web/sign-in/finish", post(sign_in_finish))
        .route("/web/status", get(web_status))
        .route("/web/recover", post(recover))
        .route("/web/cancel", post(cancel))
        .route("/web/erase", post(erase))
        .route("/healthz", get(|| async { "ok" }))
        .layer(DefaultBodyLimit::max(64 * 1024))
        .fallback(get(move |uri: axum::http::Uri| page(Arc::clone(&site), uri)))
        .layer(middleware::from_fn(move |request, next| guard(policy.clone(), request, next)))
        .with_state(custody)
}
