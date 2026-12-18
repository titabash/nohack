//! OS ごとに違う呼び名と文言。

use i18n::tr;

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
    return tr!(
        "この {DEVICE} では {KEY_STORE} を使えません。ソフトウェアの鍵には切り替えません。",
        "The {KEY_STORE} isn't available on this {DEVICE}. NoHack won't fall back to software keys.",
        DEVICE = DEVICE,
        KEY_STORE = KEY_STORE
    );
    #[cfg(not(target_os = "macos"))]
    return tr!(
        "この {DEVICE} では {KEY_STORE} を使えません。TPM 2.0 が有効か確かめてください。ソフトウェアの鍵には切り替えません。",
        "The {KEY_STORE} isn't available on this {DEVICE}. Make sure TPM 2.0 is turned on. NoHack won't fall back to software keys.",
        DEVICE = DEVICE,
        KEY_STORE = KEY_STORE
    );
}

/// 鍵の操作に失敗したときの文言。
pub fn key_store_failed(unavailable: bool) -> String {
    // Windows では、本人確認つきの鍵を作るのに Windows Hello が要る。
    if unavailable && cfg!(windows) {
        return tr!(
            "Windows Hello が設定されていません。Windows の設定の「サインイン オプション」で PIN を設定してから、もう一度お試しください。",
            "Windows Hello isn't set up. Set a PIN in Settings > Accounts > Sign-in options, then try again."
        )
        .into();
    }
    tr!("{KEY_STORE} の操作に失敗しました。", "The {KEY_STORE} operation failed.", KEY_STORE = KEY_STORE)
}
