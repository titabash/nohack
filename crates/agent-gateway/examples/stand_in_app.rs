//! 確認用の、デスクトップアプリの代役。
//!
//! 本物のアプリと同じ窓口の部品を、仮の Vault（引数で渡した項目）につないで、ソケットで待ち受ける。
//! 本物のアプリは解錠に Touch ID が要るので、画面の前に人がいない検証ではこれを使う。
//!
//!   NOHACK_DATA_DIR=/tmp/x cargo run -p agent-gateway --example stand_in_app -- allow 'Shop|me|http://localhost:8000|s3cret'
//!
//! 最初の引数は、承認の答え（allow / deny）。項目は「題名|ユーザー名|URL|パスワード|確認コードの秘密鍵（省略可）」。
//! パスキーは、メモリの中にだけ作る（サイトの識別子は、ページのホスト名と同じものだけを受け付ける簡易版）。

use std::io::{BufReader, Write};
use local_ipc::Listener;
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use agent_gateway::{Gateway, Host, Item, NewLogin, Record, VaultState};
use browser_protocol::{
    b64url_decode, b64url_encode, client_data_json, extension_origin, read_line_message, socket_path, write_line_message, ClientDataKind,
    Envelope, ErrorCode, Request, Response, DEV_EXTENSION_ID,
};
use passkey::Passkey;
use sha2::{Digest, Sha256};

#[derive(Clone)]
struct Secret {
    password: String,
    totp: Option<String>,
}

struct StandIn {
    allow: bool,
    items: Mutex<Vec<(Item, Secret)>>,
    passkeys: Mutex<Vec<Passkey>>,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl StandIn {
    fn find(&self, item: &Item) -> Option<Secret> {
        self.items.lock().unwrap().iter().find(|(i, _)| i == item).map(|(_, s)| s.clone())
    }

    fn passkey_inner(&self, agent: &str, request: &Request) -> Result<Response, ErrorCode> {
        let (kind, origin, rp_id, challenge) = match request {
            Request::PasskeyCreate { origin, rp_id, challenge, .. } => (ClientDataKind::Create, origin, rp_id, challenge),
            Request::PasskeyGet { origin, rp_id, challenge, .. } => (ClientDataKind::Get, origin, rp_id, challenge),
            _ => return Err(ErrorCode::BadRequest),
        };
        // 簡易版: サイトの識別子は、ページのホスト名そのものだけ。
        let host = origin.split("://").nth(1).and_then(|rest| rest.split(':').next()).unwrap_or("");
        if host != rp_id {
            return Err(ErrorCode::BadRequest);
        }
        let client_data = client_data_json(kind, challenge, origin).ok_or(ErrorCode::BadRequest)?;
        let hash: [u8; 32] = Sha256::digest(client_data.as_bytes()).into();
        let client_data_json = b64url_encode(client_data.as_bytes());
        let mut passkeys = self.passkeys.lock().unwrap();
        let asked = |what: &str, ok: bool| eprintln!("approval asked: agent={agent} origin={origin} {what} -> {}", if ok { "allow" } else { "deny" });
        match request {
            Request::PasskeyCreate { user_name, user_display, user_handle, .. } => {
                asked("passkey_create", self.allow);
                if !self.allow {
                    return Err(ErrorCode::Denied);
                }
                let handle = b64url_decode(user_handle).ok_or(ErrorCode::BadRequest)?;
                let (passkey, registration) =
                    Passkey::create(rp_id, user_name, user_display, &handle, &hash, now(), &mut rand_core::OsRng).map_err(|_| ErrorCode::Unavailable)?;
                passkeys.push(passkey);
                Ok(Response::PasskeyCreated {
                    credential_id: b64url_encode(&registration.credential_id),
                    client_data_json,
                    attestation_object: b64url_encode(&registration.attestation_object),
                })
            }
            _ => {
                let passkey = passkeys.iter().rev().find(|p| &p.rp_id == rp_id).ok_or(ErrorCode::NotFound)?;
                asked("passkey_get", self.allow);
                if !self.allow {
                    return Err(ErrorCode::Denied);
                }
                let assertion = passkey.assert(&hash).map_err(|_| ErrorCode::Unavailable)?;
                Ok(Response::PasskeyAsserted {
                    credential_id: b64url_encode(&assertion.credential_id),
                    user_handle: b64url_encode(&assertion.user_handle),
                    client_data_json,
                    authenticator_data: b64url_encode(&assertion.authenticator_data),
                    signature: b64url_encode(&assertion.signature),
                })
            }
        }
    }
}

impl Host for StandIn {
    fn state(&self) -> VaultState {
        VaultState::Unlocked
    }
    fn items(&self) -> Option<Vec<Item>> {
        Some(self.items.lock().unwrap().iter().map(|(i, _)| i.clone()).collect())
    }
    fn approve(&self, agent: &str, purpose: &str, origin: &str, item: &Item) -> agent_gateway::Answer {
        eprintln!("approval asked: agent={agent} purpose={purpose:?} origin={origin} item={} -> {}", item.title, if self.allow { "allow" } else { "deny" });
        if self.allow { agent_gateway::Answer::Allowed } else { agent_gateway::Answer::Denied }
    }
    fn password(&self, item: &Item) -> Option<String> {
        self.find(item).map(|s| s.password)
    }
    fn code(&self, item: &Item) -> Option<String> {
        let totp = totp::Totp::parse(self.find(item)?.totp.as_deref()?).ok()?;
        Some(totp.at(now()).code)
    }
    fn approve_sign_up(&self, agent: &str, purpose: &str, origin: &str, login: &NewLogin, _id: Option<&str>) -> agent_gateway::Answer {
        eprintln!("approval asked: agent={agent} purpose={purpose:?} origin={origin} new={} -> {}", login.username, if self.allow { "allow" } else { "deny" });
        if self.allow { agent_gateway::Answer::Allowed } else { agent_gateway::Answer::Denied }
    }
    fn save_login(&self, login: &NewLogin, id: Option<&str>) -> Option<String> {
        let mut items = self.items.lock().unwrap();
        let id = id.map_or_else(|| format!("new-{}", items.len() + 1), str::to_owned);
        items.retain(|(i, _)| i.id != id);
        let item = Item { id: id.clone(), title: login.title.clone(), username: login.username.clone(), url: login.url.clone(), has_totp: false };
        items.push((item, Secret { password: login.password.to_string(), totp: None }));
        eprintln!("saved: {id}");
        Some(id)
    }
    fn discard_login(&self, id: &str) {
        self.items.lock().unwrap().retain(|(i, _)| i.id != id);
    }
    fn approve_two_factor(&self, agent: &str, purpose: &str, origin: &str, item: &Item) -> agent_gateway::Answer {
        eprintln!("approval asked: agent={agent} purpose={purpose:?} origin={origin} 2fa for={} -> {}", item.username, if self.allow { "allow" } else { "deny" });
        if self.allow { agent_gateway::Answer::Allowed } else { agent_gateway::Answer::Denied }
    }
    fn save_two_factor(&self, item: &Item, setup: &str) -> bool {
        let mut items = self.items.lock().unwrap();
        let Some((item, secret)) = items.iter_mut().find(|(i, _)| i.id == item.id) else { return false };
        item.has_totp = true;
        secret.totp = Some(setup.to_owned());
        eprintln!("saved 2fa: {}", item.id);
        true
    }
    fn passkey(&self, agent: &str, purpose: &str, request: &Request) -> Response {
        eprintln!("passkey asked: agent={agent} purpose={purpose:?}");
        self.passkey_inner(agent, request).unwrap_or_else(Response::error)
    }
    fn record(&self, record: &Record) {
        eprintln!("record: {}", serde_json::to_string(record).unwrap_or_default());
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let allow = args.next().as_deref() == Some("allow");
    let items = args
        .enumerate()
        .filter_map(|(n, spec)| {
            let mut parts = spec.splitn(5, '|').map(str::to_owned);
            let (title, username, url, password) = (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
            let totp = parts.next().filter(|t| !t.is_empty());
            let item = Item { id: (n + 1).to_string(), title, username, url, has_totp: totp.is_some() };
            Some((item, Secret { password, totp }))
        })
        .collect();
    let host: Arc<dyn Host> = Arc::new(StandIn { allow, items: Mutex::new(items), passkeys: Mutex::default() });
    let extension = extension_origin(DEV_EXTENSION_ID);
    let gateway = Arc::new(Gateway::new(vec![extension.clone()]));
    let path = socket_path().expect("NOHACK_DATA_DIR or HOME");
    let listener = Listener::bind(&path).expect("bind");
    eprintln!("stand-in app listening on {}", path.display());
    for stream in listener.incoming().flatten() {
        let (host, gateway, extension) = (Arc::clone(&host), Arc::clone(&gateway), extension.clone());
        std::thread::spawn(move || {
            let Ok(mut writer) = stream.try_clone() else { return };
            let mut reader = BufReader::new(stream);
            while let Ok(line) = read_line_message(&mut reader) {
                if std::env::var_os("NOHACK_STANDIN_TRACE").is_some() {
                    // 依頼の種類だけを出す。中身は出さない。
                    let kind = serde_json::from_slice::<serde_json::Value>(&line).ok().map(|v| format!("{} {}", v["caller"], v["request"]["type"]));
                    eprintln!("request: {}", kind.unwrap_or_else(|| "unreadable".into()));
                }
                let response = match serde_json::from_slice::<Envelope>(&line) {
                    Ok(envelope) => gateway.handle(&host, &envelope).unwrap_or_else(|| match envelope.request {
                        Request::Status if envelope.caller == extension => Response::Status { exists: true, unlocked: true },
                        // 拡張が中継した、ページのパスキーの依頼。
                        Request::PasskeyCreate { .. } | Request::PasskeyGet { .. } if envelope.caller == extension => {
                            host.passkey("(extension)", "", &envelope.request)
                        }
                        _ => Response::error(ErrorCode::BadRequest),
                    }),
                    Err(_) => Response::error(ErrorCode::BadRequest),
                };
                if write_line_message(&mut writer, &response).is_err() || writer.flush().is_err() {
                    return;
                }
            }
        });
    }
}
