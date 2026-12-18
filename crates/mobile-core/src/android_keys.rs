//! Android の鍵の守り。
//!
//! 鍵は Android Keystore（端末の安全な領域）で作り、取り出せない。Keystore は Java の API なので、
//! 操作は Kotlin 側の実装（[`PlatformKeys`]）に頼む。Rust に渡るのは、鍵の別名（参照）と、
//! 公開鍵・署名・鍵合意の結果だけ。本人確認つきの鍵は、指紋・顔・画面ロックの確認の直後にしか
//! 使えない（Keystore が強制する）。ソフトウェアの鍵には切り替えない。
//!
//! 未監査。

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};

use hardware_security::{HardwareError, HardwareKeyProvider, KeyHandle, KeyProtection, KeyPurpose};
use zeroize::{Zeroize, Zeroizing};

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum KeyStoreError {
    /// 鍵ストアを使えない（画面ロックが未設定、など）。
    #[error("key store is unavailable")]
    Unavailable,
    /// 利用者が本人確認を取り消した、または失敗した。
    #[error("user verification was cancelled or failed")]
    Cancelled,
    #[error("key store operation failed")]
    Failed,
    /// 鍵が、もう使えない（画面ロックを外した・設定し直したなどで、鍵ストアが鍵を無効にした）。
    /// 待っても直らないので、復旧へ案内する。
    #[error("key was permanently invalidated")]
    Invalidated,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for KeyStoreError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Failed
    }
}

/// OS の鍵ストアの操作。Kotlin 側が Android Keystore で実装する。曲線は P-256。
#[uniffi::export(with_foreign)]
pub trait PlatformKeys: Send + Sync {
    /// 取り出せない鍵を作り、その参照（別名）を返す。
    fn generate(&self, signing: bool, user_verification: bool) -> Result<Vec<u8>, KeyStoreError>;
    /// 公開鍵（SEC1 非圧縮、65 バイト）。
    fn public_key(&self, handle: Vec<u8>) -> Result<Vec<u8>, KeyStoreError>;
    /// ECDSA-SHA256 署名（DER）。
    fn sign(&self, handle: Vec<u8>, message: Vec<u8>, reason: String) -> Result<Vec<u8>, KeyStoreError>;
    /// ECDH の共有値（32 バイト）。
    fn key_agreement(&self, handle: Vec<u8>, peer_public_key: Vec<u8>, reason: String) -> Result<Vec<u8>, KeyStoreError>;
}

static KEYS: OnceLock<Arc<dyn PlatformKeys>> = OnceLock::new();

/// アプリの起動時に一度だけ呼ぶ。2 度目以降は無視する（差し替えさせない）。
#[uniffi::export]
pub fn install_platform_keys(keys: Arc<dyn PlatformKeys>) {
    let _ = KEYS.set(keys);
}

pub struct AndroidKeys(Arc<dyn PlatformKeys>);

impl AndroidKeys {
    pub fn new() -> Result<Self, HardwareError> {
        KEYS.get().cloned().map(Self).ok_or(HardwareError::Unavailable)
    }
}

/// 直前の失敗が「鍵が無効になった」だったか。`HardwareError` には区別がないので、ここで覚えておき、
/// 画面に出す文言を選ぶときに使う。
static INVALIDATED: AtomicBool = AtomicBool::new(false);

/// 直前の失敗が「鍵が無効になった」だったかを返し、印を消す。
pub(crate) fn take_invalidated() -> bool {
    INVALIDATED.swap(false, Ordering::SeqCst)
}

fn hw(e: KeyStoreError) -> HardwareError {
    INVALIDATED.store(matches!(e, KeyStoreError::Invalidated), Ordering::SeqCst);
    match e {
        KeyStoreError::Invalidated => HardwareError::Operation,
        KeyStoreError::Unavailable => HardwareError::Unavailable,
        KeyStoreError::Cancelled => HardwareError::UserVerification,
        KeyStoreError::Failed => HardwareError::Operation,
    }
}

impl HardwareKeyProvider for AndroidKeys {
    fn generate(&self, purpose: KeyPurpose, protection: KeyProtection) -> Result<KeyHandle, HardwareError> {
        let handle = self
            .0
            .generate(purpose == KeyPurpose::Signing, protection == KeyProtection::UserVerification)
            .map_err(hw)?;
        Ok(KeyHandle::from_bytes(purpose, handle))
    }

    fn public_key(&self, key: &KeyHandle) -> Result<Vec<u8>, HardwareError> {
        let public = self.0.public_key(key.as_bytes().to_vec()).map_err(hw)?;
        if public.len() != 65 || public[0] != 4 {
            return Err(HardwareError::Operation);
        }
        Ok(public)
    }

    fn sign(&self, key: &KeyHandle, message: &[u8], reason: &str) -> Result<Vec<u8>, HardwareError> {
        if key.purpose() != KeyPurpose::Signing {
            return Err(HardwareError::WrongPurpose);
        }
        self.0.sign(key.as_bytes().to_vec(), message.to_vec(), reason.to_owned()).map_err(hw)
    }

    fn key_agreement(&self, key: &KeyHandle, peer_public_key: &[u8], reason: &str) -> Result<Zeroizing<[u8; 32]>, HardwareError> {
        if key.purpose() != KeyPurpose::KeyAgreement {
            return Err(HardwareError::WrongPurpose);
        }
        let mut shared =
            self.0.key_agreement(key.as_bytes().to_vec(), peer_public_key.to_vec(), reason.to_owned()).map_err(hw)?;
        let mut out = Zeroizing::new([0u8; 32]);
        let ok = shared.len() == 32;
        if ok {
            out.copy_from_slice(&shared);
        }
        shared.zeroize();
        if ok { Ok(out) } else { Err(HardwareError::Operation) }
    }
}
