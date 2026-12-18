//! 模擬の提供元を立てて、サインインとトークンの取り替えを確かめる。

use std::sync::{Arc, Mutex};

use crate::fake::{serve, Reply};

use super::*;

#[derive(Default)]
struct Seen {
    challenge: Option<String>,
    /// 取り替えの要求に入っていた内容。
    refresh_forms: Vec<std::collections::BTreeMap<String, String>>,
    /// 発行済みの更新用のトークン（取り替えるたびに新しくする場合）。
    current_refresh: String,
    rotate: bool,
    revoked: bool,
}

fn provider(secret: Option<&str>) -> (Authority, Arc<Mutex<Seen>>) {
    let seen = Arc::new(Mutex::new(Seen { current_refresh: "refresh-1".into(), ..Seen::default() }));
    let shared = Arc::clone(&seen);
    let secret = secret.map(str::to_owned);
    let base = serve(move |request| {
        let form = request.form();
        let mut seen = shared.lock().unwrap();
        // 秘密なしのクライアントは秘密を送らない。秘密ありなら一致すること。
        let client_ok = form.get("client_id").map(String::as_str) == Some("client-1")
            && form.get("client_secret") == secret.as_ref();
        let reply = match form.get("grant_type").map(String::as_str) {
            Some("authorization_code") => {
                let verifier = form.get("code_verifier").cloned().unwrap_or_default();
                let challenge = URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()));
                (client_ok && form.get("code").map(String::as_str) == Some("good-code") && Some(challenge) == seen.challenge)
                    .then(|| serde_json::json!({ "refresh_token": "refresh-1", "access_token": "a", "expires_in": 3600 }))
            }
            Some("refresh_token") => {
                seen.refresh_forms.push(form.clone());
                let valid = client_ok && !seen.revoked && form.get("refresh_token") == Some(&seen.current_refresh);
                valid.then(|| {
                    let n = seen.refresh_forms.len();
                    let mut reply = serde_json::json!({ "access_token": format!("access-{n}"), "expires_in": 3600 });
                    if seen.rotate {
                        seen.current_refresh = format!("refresh-{}", n + 1);
                        reply["refresh_token"] = seen.current_refresh.clone().into();
                    }
                    reply
                })
            }
            _ => None,
        };
        match reply {
            Some(json) => Reply::json(200, json),
            None => Reply::json(400, serde_json::json!({ "error": "invalid_grant" })),
        }
    });
    let authority = Authority {
        authorize: format!("{base}/authorize"),
        token: format!("{base}/token"),
        scope: "files.app offline".into(),
        extra: vec![("prompt".into(), "consent".into())],
        redirect_host: "127.0.0.1".into(),
        scope_on_refresh: false,
    };
    (authority, seen)
}

fn client(secret: Option<&str>) -> OAuthClient {
    OAuthClient { client_id: "client-1".into(), client_secret: secret.map(str::to_owned) }
}

fn params(url: &str) -> impl Fn(&str) -> String {
    let url = url::Url::parse(url).unwrap();
    move |name| url.query_pairs().find(|(k, _)| k == name).map(|(_, v)| v.into_owned()).unwrap_or_default()
}

fn sign_in(secret: Option<&str>, redirect_host: &str) {
    let (mut authority, seen) = provider(secret);
    authority.redirect_host = redirect_host.into();
    let sign_in = SignIn::start(&client(secret), &authority).unwrap();
    let param = params(&sign_in.url);
    assert_eq!(param("scope"), "files.app offline");
    assert_eq!(param("code_challenge_method"), "S256");
    assert_eq!(param("prompt"), "consent");
    assert!(param("redirect_uri").starts_with(&format!("http://{redirect_host}:")));
    seen.lock().unwrap().challenge = Some(param("code_challenge"));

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
fn sign_in_with_a_desktop_client_and_survive_a_forged_callback() {
    sign_in(Some("secret-1"), "127.0.0.1");
}

#[test]
fn sign_in_with_a_public_client_sends_no_secret() {
    sign_in(None, "localhost");
}

#[test]
fn sign_in_fails_when_the_user_declines_or_never_returns() {
    let (authority, _) = provider(None);
    let sign_in = SignIn::start(&client(None), &authority).unwrap();
    assert_eq!(sign_in.finish(Duration::from_millis(300)).err(), Some(OAuthError::SignIn));

    let sign_in = SignIn::start(&client(None), &authority).unwrap();
    let param = params(&sign_in.url);
    let (redirect, state) = (param("redirect_uri"), param("state"));
    let browser = std::thread::spawn(move || browser_returns(&redirect, &format!("error=access_denied&state={state}")));
    assert_eq!(sign_in.finish(Duration::from_secs(10)).err(), Some(OAuthError::SignIn));
    browser.join().unwrap();
}

/// 受け口につないで、`pace` ごとに 1 バイトずつ、切られるまで（長くても `limit` まで）送り続ける。
fn drip(redirect: &str, pace: Duration, limit: Duration) -> std::thread::JoinHandle<()> {
    let port: u16 = redirect.rsplit(':').next().unwrap().parse().unwrap();
    let mut stream = TcpStream::connect(("127.0.0.1", port)).unwrap();
    std::thread::spawn(move || {
        let started = Instant::now();
        while started.elapsed() < limit && stream.write_all(b"G").is_ok() {
            std::thread::sleep(pace);
        }
    })
}

#[test]
fn a_stalling_or_oversized_connection_does_not_block_the_real_redirect() {
    let (authority, seen) = provider(None);
    let sign_in = SignIn::start(&client(None), &authority).unwrap();
    let param = params(&sign_in.url);
    seen.lock().unwrap().challenge = Some(param("code_challenge"));
    let (redirect, state) = (param("redirect_uri"), param("state"));

    // この端末の別のプログラムが、先に受け口へつなぐ: 1 つは改行を送らずに少しずつ送り続け、
    // もう 1 つは改行のない大きな要求を送る。
    let slow = drip(&redirect, Duration::from_millis(50), Duration::from_secs(30));
    let port: u16 = redirect.rsplit(':').next().unwrap().parse().unwrap();
    let mut big = TcpStream::connect(("127.0.0.1", port)).unwrap();
    let flood = std::thread::spawn(move || {
        let _ = big.write_all(&vec![b'a'; 256 * 1024]);
        big
    });
    let browser = std::thread::spawn(move || browser_returns(&redirect, &format!("code=good-code&state={state}")));

    let started = Instant::now();
    let refresh = sign_in.finish(Duration::from_secs(25)).unwrap();
    assert_eq!(refresh.as_str(), "refresh-1");
    // 居座る接続は決めた時間で切る。相手が送るのをやめるまで付き合わない。
    assert!(started.elapsed() < REQUEST_TIME + Duration::from_secs(5), "took {:?}", started.elapsed());
    browser.join().unwrap();
    drop(flood.join().unwrap());
    slow.join().unwrap();
}

#[test]
fn the_deadline_holds_while_a_connection_keeps_trickling() {
    let (authority, _) = provider(None);
    let sign_in = SignIn::start(&client(None), &authority).unwrap();
    let redirect = params(&sign_in.url)("redirect_uri");
    let slow = drip(&redirect, Duration::from_millis(50), Duration::from_secs(4));
    let started = Instant::now();
    assert_eq!(sign_in.finish(Duration::from_millis(500)).err(), Some(OAuthError::SignIn));
    assert!(started.elapsed() < Duration::from_secs(2), "took {:?}", started.elapsed());
    slow.join().unwrap();
}

#[test]
fn access_tokens_are_reused_until_they_expire() {
    let (authority, seen) = provider(Some("secret-1"));
    let tokens = Tokens::new(client(Some("secret-1")), authority, Zeroizing::new("refresh-1".into()));
    let http = http().unwrap();
    assert_eq!(tokens.access_token(&http).unwrap().as_str(), "access-1");
    assert_eq!(tokens.access_token(&http).unwrap().as_str(), "access-1");
    assert_eq!(seen.lock().unwrap().refresh_forms.len(), 1);
    tokens.forget_access();
    assert_eq!(tokens.access_token(&http).unwrap().as_str(), "access-2");
    // この提供元では、取り替えのときに権限を送らない
    assert!(seen.lock().unwrap().refresh_forms.iter().all(|f| !f.contains_key("scope")));
}

#[test]
fn a_rotated_refresh_token_is_used_and_handed_back_for_saving() {
    let (mut authority, seen) = provider(None);
    authority.scope_on_refresh = true;
    seen.lock().unwrap().rotate = true;
    let saved = Arc::new(Mutex::new(Vec::<String>::new()));
    let sink = Arc::clone(&saved);
    let tokens = Tokens::new(client(None), authority, Zeroizing::new("refresh-1".into()))
        .on_rotate(move |token| sink.lock().unwrap().push(token.to_owned()));
    let http = http().unwrap();
    tokens.access_token(&http).unwrap();
    tokens.forget_access();
    // 2 回目は新しい更新用のトークンで取り替える（古い方は受け付けない）
    tokens.access_token(&http).unwrap();
    assert_eq!(*saved.lock().unwrap(), ["refresh-2", "refresh-3"]);
    let forms = &seen.lock().unwrap().refresh_forms;
    assert_eq!(forms[1]["refresh_token"], "refresh-2");
    assert_eq!(forms[0]["scope"], "files.app offline");
}

#[test]
fn a_revoked_connection_asks_to_reconnect() {
    let (authority, seen) = provider(None);
    seen.lock().unwrap().revoked = true;
    let tokens = Tokens::new(client(None), authority, Zeroizing::new("refresh-1".into()));
    assert_eq!(tokens.access_token(&http().unwrap()).err(), Some(OAuthError::Reconnect));
}
