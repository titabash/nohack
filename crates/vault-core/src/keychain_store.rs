//! 復旧断片を利用者の iCloud キーチェーンに預ける置き場所（macOS）。
//!
//! データ保護キーチェーンの「同期する項目」として保存する。iCloud キーチェーンが有効なら、
//! 利用者の他の Apple 端末にも同期され、新しい端末でも取り出せる。iCloud キーチェーンは
//! 端末間で暗号化されていて、Apple にも中身は見えない。運営元のサーバーは経由しない。
//!
//! 注意: iCloud キーチェーンが有効かどうかは、ここからは確かめられない。無効な場合、断片は
//! この端末にだけ残り、端末を失うと一緒に失われる。利用者に設定の確認を促すこと。
//!
//! 署名とプロビジョニングプロファイルで権限を与えられたアプリでだけ使える。
//! 権限のない開発ビルドやテストでは「使えない」になり、何も読み書きしない。

use hardware_security::keychain;
use recovery_engine::placement::{Provider, ShareStore, StoreError};
use zeroize::Zeroizing;

const SERVICE: &str = "com.moontechnica.nohack.recovery";

pub struct KeychainShareStore {
    synchronizable: bool,
}

impl KeychainShareStore {
    /// iCloud キーチェーンで同期される置き場所。
    pub fn icloud() -> Self {
        Self { synchronizable: true }
    }

    /// この端末だけに残る置き場所（動作確認用）。
    pub fn local_only() -> Self {
        Self { synchronizable: false }
    }

    fn account(vault_id: &str, slot: u8) -> String {
        format!("{vault_id}:{slot}")
    }
}

fn failed(e: keychain::KeychainError) -> StoreError {
    match e {
        keychain::KeychainError::NotEntitled => StoreError::Unavailable,
        other => StoreError::Failed(other.to_string()),
    }
}

impl ShareStore for KeychainShareStore {
    fn label(&self) -> &str {
        if self.synchronizable {
            "iCloud キーチェーン"
        } else {
            "この端末のキーチェーン"
        }
    }

    fn provider(&self) -> Provider {
        // 同期しない場合は、この端末の中にあるだけ。
        if self.synchronizable {
            Provider::Apple
        } else {
            Provider::Device
        }
    }

    fn is_available(&self) -> bool {
        keychain::is_entitled()
    }

    fn is_end_to_end_encrypted(&self) -> bool {
        // iCloud キーチェーンは端末間で暗号化され、Apple にも中身は見えない。断片を 2 個預けてよい。
        self.synchronizable
    }

    fn put(&self, vault_id: &str, slot: u8, share: &str) -> Result<(), StoreError> {
        keychain::put(SERVICE, &Self::account(vault_id, slot), self.synchronizable, share.as_bytes()).map_err(failed)
    }

    fn get(&self, vault_id: &str, slot: u8) -> Result<Option<Zeroizing<String>>, StoreError> {
        match keychain::get(SERVICE, &Self::account(vault_id, slot), self.synchronizable).map_err(failed)? {
            Some(bytes) => String::from_utf8(bytes.to_vec())
                .map(|s| Some(Zeroizing::new(s)))
                .map_err(|_| StoreError::Failed("corrupt item".into())),
            None => Ok(None),
        }
    }

    fn remove(&self, vault_id: &str, slot: u8) -> Result<(), StoreError> {
        keychain::delete(SERVICE, &Self::account(vault_id, slot), self.synchronizable).map_err(failed)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use recovery_engine::placement::{place, Tier};

    /// 2 個預けてよいのは、端末間で暗号化される iCloud キーチェーンだけ（キーチェーンには触れない確認）。
    #[test]
    fn only_icloud_keychain_counts_as_end_to_end_encrypted() {
        assert!(KeychainShareStore::icloud().is_end_to_end_encrypted());
        assert!(!KeychainShareStore::local_only().is_end_to_end_encrypted());
    }

    /// 署名していないテストでは「使えない」になり、手動の段階に落ちる（断片を失わない）。
    #[test]
    fn unentitled_builds_fall_back_to_manual() {
        let icloud = KeychainShareStore::icloud();
        if icloud.is_available() {
            eprintln!("this test binary is entitled; skipping");
            return;
        }
        struct Device;
        impl ShareStore for Device {
            fn label(&self) -> &str {
                "device"
            }
            fn provider(&self) -> Provider {
                Provider::Device
            }
            fn is_available(&self) -> bool {
                true
            }
            fn put(&self, _: &str, _: u8, _: &str) -> Result<(), StoreError> {
                Ok(())
            }
            fn get(&self, _: &str, _: u8) -> Result<Option<Zeroizing<String>>, StoreError> {
                Ok(None)
            }
            fn remove(&self, _: &str, _: u8) -> Result<(), StoreError> {
                Ok(())
            }
        }
        let shares = ["a", "b", "c"].iter().map(|s| Zeroizing::new(s.to_string())).collect();
        let placed = place("v", shares, &Device, &[&icloud]);
        assert_eq!(placed.tier, Tier::Manual);
        assert_eq!(placed.manual.len(), 2);
        assert_eq!(icloud.put("v", 0, "x"), Err(StoreError::Unavailable));
    }
}
