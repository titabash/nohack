//! 確認用の、デスクトップアプリの代役。
//!
//! 本物のアプリと同じ窓口の部品を、仮の Vault（引数で渡した項目）につないで、ソケットで待ち受ける。
//! 本物のアプリは解錠に Touch ID が要るので、画面の前に人がいない検証ではこれを使う。
//!
//!   NOHACK_DATA_DIR=/tmp/x cargo run -p agent-gateway --example stand_in_app -- allow 'Shop|me|http://localhost:8000|s3cret'
//!
//! 最初の引数は、承認の答え（allow / deny）。項目は「題名|ユーザー名|URL|パスワード」。

use std::io::{BufReader, Write};
use std::os::unix::net::UnixListener;
use std::sync::Arc;

use agent_gateway::{Gateway, Host, Item, Record, VaultState};
use browser_protocol::{
    extension_origin, read_line_message, socket_path, write_line_message, Envelope, ErrorCode, Request, Response, DEV_EXTENSION_ID,
};

struct StandIn {
    allow: bool,
    items: Vec<(Item, String)>,
}

impl Host for StandIn {
    fn state(&self) -> VaultState {
        VaultState::Unlocked
    }
    fn items(&self) -> Option<Vec<Item>> {
        Some(self.items.iter().map(|(i, _)| i.clone()).collect())
    }
    fn approve(&self, agent: &str, origin: &str, item: &Item) -> bool {
        eprintln!("approval asked: agent={agent} origin={origin} item={} -> {}", item.title, if self.allow { "allow" } else { "deny" });
        self.allow
    }
    fn password(&self, item: &Item) -> Option<String> {
        self.items.iter().find(|(i, _)| i == item).map(|(_, p)| p.clone())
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
            let mut parts = spec.splitn(4, '|').map(str::to_owned);
            let item = Item { id: (n + 1).to_string(), title: parts.next()?, username: parts.next()?, url: parts.next()? };
            Some((item, parts.next()?))
        })
        .collect();
    let host = Arc::new(StandIn { allow, items });
    let extension = extension_origin(DEV_EXTENSION_ID);
    let gateway = Arc::new(Gateway::new(vec![extension.clone()]));
    let path = socket_path().expect("NOHACK_DATA_DIR or HOME");
    let _ = std::fs::remove_file(&path);
    let listener = UnixListener::bind(&path).expect("bind");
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
                    Ok(envelope) => gateway.handle(host.as_ref(), &envelope).unwrap_or_else(|| match envelope.request {
                        Request::Status if envelope.caller == extension => Response::Status { exists: true, unlocked: true },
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
