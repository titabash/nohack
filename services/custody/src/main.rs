//! 起動の設定は環境変数で渡す:
//!
//! - `NOHACK_CUSTODY_ORIGIN` — 公開の住所（`https://…`。手元での確認だけ `http://localhost:…`）
//! - `NOHACK_CUSTODY_DB` — データベースのファイル
//! - `NOHACK_CUSTODY_KEY_FILE` — 保管用の鍵（64 桁の 16 進）を書いたファイル。データベースとは別の場所に置く
//! - `NOHACK_CUSTODY_WEB` — Web の画面のフォルダ（`services/custody/web` で `trunk build --release` した `dist`）
//! - `NOHACK_CUSTODY_LISTEN` — 待ち受ける住所（既定は `127.0.0.1:8787`。TLS は前段に任せる）

use std::path::PathBuf;
use std::sync::Arc;

use custody::http::{router_with, Site};
use custody::Custody;

fn setting(name: &str) -> Result<String, String> {
    std::env::var(name).map_err(|_| format!("{name} is not set"))
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let key = std::fs::read_to_string(setting("NOHACK_CUSTODY_KEY_FILE")?)?;
    let key: [u8; 32] = hex::decode(key.trim())?.try_into().map_err(|_| "the storage key must be 32 bytes")?;
    let custody = Custody::open(Some(&PathBuf::from(setting("NOHACK_CUSTODY_DB")?)), &setting("NOHACK_CUSTODY_ORIGIN")?, key)?;
    let site = Site::load(&PathBuf::from(setting("NOHACK_CUSTODY_WEB")?))?;
    let listen = std::env::var("NOHACK_CUSTODY_LISTEN").unwrap_or_else(|_| "127.0.0.1:8787".into());
    let listener = tokio::net::TcpListener::bind(&listen).await?;
    eprintln!("listening on {listen}");
    let stop = async {
        let _ = tokio::signal::ctrl_c().await;
    };
    axum::serve(listener, router_with(Arc::new(custody), site)).with_graceful_shutdown(stop).await?;
    Ok(())
}
