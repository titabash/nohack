//! 起動の設定は環境変数で渡す:
//!
//! - `NOHACK_MAILBOX_DB` — データベースのファイル。復旧断片を預かるサーバー（`custody`）とは、別の場所と権限に置く
//! - `NOHACK_MAILBOX_LISTEN` — 待ち受ける住所（既定は `127.0.0.1:8788`。TLS は前段に任せる）

use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

use mailbox::{now, router, Mailroom};

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::var("NOHACK_MAILBOX_DB").map_err(|_| "NOHACK_MAILBOX_DB is not set")?;
    let room = Arc::new(Mailroom::open(Some(&PathBuf::from(path)))?);
    let listen = std::env::var("NOHACK_MAILBOX_LISTEN").unwrap_or_else(|_| "127.0.0.1:8788".into());
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    eprintln!("listening on {listen}");
    let sweeper = Arc::clone(&room);
    std::thread::spawn(move || loop {
        if sweeper.sweep(now()).is_err() {
            eprintln!("could not remove unused mailboxes");
        }
        std::thread::sleep(Duration::from_secs(24 * 60 * 60));
    });
    let stop = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    axum::serve(listener, router(room)).with_graceful_shutdown(stop).await?;
    Ok(())
}
