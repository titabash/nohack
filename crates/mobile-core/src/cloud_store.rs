//! Android の「OS のクラウド」の置き場所（Google の Block Store）。
//!
//! Block Store は Google Play 開発者サービスの API で、アプリごとの小さなデータを、利用者の Google
//! アカウントのバックアップに載せる（OAuth の登録は要らない）。Java の API なので、操作は Kotlin 側の
//! 実装（[`PlatformCloudStore`]）に頼む。
//!
//! 守りの前提（Kotlin 側が確かめて答える）:
//! - 端末に画面ロックがあるとき（Android 9 以降）だけ、バックアップは端末間で暗号化され、Google にも
//!   読めない（`isEndToEndEncryptionAvailable`）。そのときだけ、復旧断片を 2 個預ける。
//! - 画面ロックがないときは、Google から中身が見えるクラウドとして扱い、1 個しか預けない
//!   （`recovery_engine::placement` の決まり）。
//!
//! Block Store の上限は、1 件 4 KB・1 アプリ 16 件。復旧断片は 1 個 100 文字ほどなので収まる。
//! 暗号化済みのバックアップ（Vault のデータ）は大きすぎて置けない。
//!
//! 未監査。実機の Block Store での確認はまだ。

use std::sync::Arc;
#[cfg(target_os = "android")]
use std::sync::OnceLock;

use recovery_engine::placement::{Provider, ShareStore, StoreError};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum CloudStoreError {
    /// いまは使えない（Google Play 開発者サービスがない、など）。
    #[error("cloud store is unavailable")]
    Unavailable,
    #[error("cloud store operation failed")]
    Failed,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for CloudStoreError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed
    }
}

/// OS のクラウドの置き場所の操作。Kotlin 側が Block Store で実装する。
/// どれも通信や他のプロセスとのやり取りで待つことがあるので、メインスレッドの外から呼ぶこと。
#[uniffi::export(with_foreign)]
pub trait PlatformCloudStore: Send + Sync {
    /// いま読み書きできるか。
    fn is_available(&self) -> Result<bool, CloudStoreError>;
    /// 預けた中身が端末間で暗号化され、提供元（Google）にも読めないか。画面ロックがあるときだけ真。
    fn is_end_to_end_encrypted(&self) -> Result<bool, CloudStoreError>;
    fn put(&self, key: String, value: Vec<u8>) -> Result<(), CloudStoreError>;
    fn get(&self, key: String) -> Result<Option<Vec<u8>>, CloudStoreError>;
    fn remove(&self, key: String) -> Result<(), CloudStoreError>;
}

#[cfg(target_os = "android")]
static STORE: OnceLock<Arc<dyn PlatformCloudStore>> = OnceLock::new();

/// アプリの起動時に一度だけ呼ぶ。2 度目以降は無視する（差し替えさせない）。
#[cfg(target_os = "android")]
#[uniffi::export]
pub fn install_cloud_store(store: Arc<dyn PlatformCloudStore>) {
    let _ = STORE.set(store);
}

/// 登録済みの置き場所。まだ登録されていなければ None。
#[cfg(target_os = "android")]
pub(crate) fn installed() -> Option<BlockStoreShareStore> {
    STORE.get().cloned().map(BlockStoreShareStore)
}

/// Block Store を、復旧断片の置き場所として使う。
pub struct BlockStoreShareStore(pub(crate) Arc<dyn PlatformCloudStore>);

impl BlockStoreShareStore {
    fn key(vault_id: &str, slot: u8) -> String {
        format!("nohack.recovery.{vault_id}.{slot}")
    }
}

fn failed(e: CloudStoreError) -> StoreError {
    match e {
        CloudStoreError::Unavailable => StoreError::Unavailable,
        CloudStoreError::Failed => StoreError::Failed("block store".into()),
    }
}

impl ShareStore for BlockStoreShareStore {
    fn label(&self) -> &str {
        i18n::tr!("Google アカウントのバックアップ", "Google account backup")
    }

    fn provider(&self) -> Provider {
        Provider::Google
    }

    fn is_available(&self) -> bool {
        self.0.is_available().unwrap_or(false)
    }

    fn is_end_to_end_encrypted(&self) -> bool {
        // 分からないときは「暗号化されない」として扱う（断片を 1 個しか置かない側に倒す）。
        self.0.is_end_to_end_encrypted().unwrap_or(false)
    }

    fn put(&self, vault_id: &str, slot: u8, share: &str) -> Result<(), StoreError> {
        self.0.put(Self::key(vault_id, slot), share.as_bytes().to_vec()).map_err(failed)
    }

    fn get(&self, vault_id: &str, slot: u8) -> Result<Option<Zeroizing<String>>, StoreError> {
        let Some(mut bytes) = self.0.get(Self::key(vault_id, slot)).map_err(failed)? else { return Ok(None) };
        let text = std::str::from_utf8(&bytes).map(|s| Zeroizing::new(s.to_owned()));
        bytes.zeroize();
        text.map(Some).map_err(|_| StoreError::Failed("corrupt item".into()))
    }

    fn remove(&self, vault_id: &str, slot: u8) -> Result<(), StoreError> {
        self.0.remove(Self::key(vault_id, slot)).map_err(failed)
    }
}

/// テスト用の Block Store（メモリの中）。
#[cfg(test)]
pub(crate) mod fake {
    use super::*;
    use std::collections::BTreeMap;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Mutex;

    pub(crate) struct FakeCloud {
        pub available: AtomicBool,
        /// 画面ロックがある（端末間で暗号化される）。
        pub screen_lock: AtomicBool,
        pub items: Mutex<BTreeMap<String, Vec<u8>>>,
    }

    impl FakeCloud {
        pub fn new(screen_lock: bool) -> Arc<Self> {
            Arc::new(Self { available: AtomicBool::new(true), screen_lock: AtomicBool::new(screen_lock), items: Mutex::default() })
        }
        pub fn len(&self) -> usize {
            self.items.lock().unwrap().len()
        }
        pub fn holds(&self, text: &str) -> bool {
            self.items.lock().unwrap().values().any(|v| v == text.as_bytes())
        }
    }

    impl PlatformCloudStore for FakeCloud {
        fn is_available(&self) -> Result<bool, CloudStoreError> {
            Ok(self.available.load(Ordering::SeqCst))
        }
        fn is_end_to_end_encrypted(&self) -> Result<bool, CloudStoreError> {
            Ok(self.screen_lock.load(Ordering::SeqCst))
        }
        fn put(&self, key: String, value: Vec<u8>) -> Result<(), CloudStoreError> {
            if !self.available.load(Ordering::SeqCst) {
                return Err(CloudStoreError::Unavailable);
            }
            self.items.lock().unwrap().insert(key, value);
            Ok(())
        }
        fn get(&self, key: String) -> Result<Option<Vec<u8>>, CloudStoreError> {
            if !self.available.load(Ordering::SeqCst) {
                return Err(CloudStoreError::Unavailable);
            }
            Ok(self.items.lock().unwrap().get(&key).cloned())
        }
        fn remove(&self, key: String) -> Result<(), CloudStoreError> {
            if !self.available.load(Ordering::SeqCst) {
                return Err(CloudStoreError::Unavailable);
            }
            self.items.lock().unwrap().remove(&key);
            Ok(())
        }
    }
}
