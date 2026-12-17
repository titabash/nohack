//! OS ごとに違う呼び名と文言。

/// この種類の端末の呼び名。
#[cfg(target_os = "macos")]
pub const DEVICE: &str = "Mac";
#[cfg(not(target_os = "macos"))]
pub const DEVICE: &str = "PC";

/// 鍵を守る仕組みの呼び名。
#[cfg(target_os = "macos")]
pub const KEY_STORE: &str = "Secure Enclave";
#[cfg(not(target_os = "macos"))]
pub const KEY_STORE: &str = "TPM";

/// 鍵を守る仕組みが使えないときの文言。
pub fn key_store_unavailable() -> String {
    #[cfg(target_os = "macos")]
    return format!("この {DEVICE} では {KEY_STORE} を使えません。ソフトウェアの鍵には切り替えません。");
    #[cfg(not(target_os = "macos"))]
    return format!("この {DEVICE} では {KEY_STORE} を使えません。TPM 2.0 が有効か確かめてください。ソフトウェアの鍵には切り替えません。");
}

/// 鍵の操作に失敗したときの文言。
pub fn key_store_failed(unavailable: bool) -> String {
    // Windows では、本人確認つきの鍵を作るのに Windows Hello が要る。
    if unavailable && cfg!(windows) {
        return "Windows Hello が設定されていません。Windows の設定の「サインイン オプション」で PIN を設定してから、もう一度お試しください。".into();
    }
    format!("{KEY_STORE} の操作に失敗しました。")
}
