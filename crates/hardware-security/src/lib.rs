//! ハードウェアに保護された端末鍵（設計書 §6）。
//!
//! 端末鍵は取り出せない鍵としてハードウェアの中で作り、署名と鍵合意だけを依頼する。
//! 対応しない機器でソフトウェア鍵に黙って切り替えることはしない。その場合は
//! [`HardwareError::Unavailable`] を返し、どうするかは呼び出し側が利用者に示す。
//!
//! いまあるのは macOS の Secure Enclave だけ。TPM 2.0、Android Keystore、iOS は未実装。
//!
//! Secure Enclave が扱えるのは P-256 の署名と ECDH で、Ristretto255 上の閾値演算は
//! 実行できない。閾値鍵の断片は Secure Enclave の鍵で包んで保存し、使うときに
//! 通常のメモリへ展開することになる（設計書 §6 の指摘どおり）。包む処理は [`sealing`]。
//!
//! 未監査の PoC。

#![deny(unsafe_op_in_unsafe_fn)]

use zeroize::Zeroizing;

pub mod sealing;

#[cfg(target_os = "macos")]
mod secure_enclave;
#[cfg(target_os = "macos")]
pub use secure_enclave::SecureEnclave;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum HardwareError {
    #[error("no supported hardware key store on this device")]
    Unavailable,
    #[error("hardware key operation failed")]
    Operation,
    #[error("key handle is for a different purpose")]
    WrongPurpose,
    #[error("invalid input")]
    InvalidInput,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyPurpose {
    /// 端末の署名鍵（構成の承認、同期イベントの署名）。
    Signing,
    /// 鍵合意鍵（鍵断片の保護、端末間の鍵配送）。
    KeyAgreement,
}

/// ハードウェア内の鍵への参照。秘密鍵の中身は含まない。
///
/// Secure Enclave の場合は、その端末の Secure Enclave だけが開けられる包まれた鍵データ。
/// 別の端末へ持ち出しても使えないが、同じ端末上では写しがあれば使える。
#[derive(Clone, PartialEq, Eq)]
pub struct KeyHandle {
    purpose: KeyPurpose,
    blob: Vec<u8>,
}

impl KeyHandle {
    pub fn purpose(&self) -> KeyPurpose {
        self.purpose
    }

    /// 保存用のバイト列。
    pub fn as_bytes(&self) -> &[u8] {
        &self.blob
    }

    pub fn from_bytes(purpose: KeyPurpose, blob: Vec<u8>) -> Self {
        Self { purpose, blob }
    }
}

impl std::fmt::Debug for KeyHandle {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "KeyHandle({:?}, {} bytes)", self.purpose, self.blob.len())
    }
}

/// OS ごとのハードウェア鍵操作の抽象。曲線は P-256。
pub trait HardwareKeyProvider {
    /// 取り出せない鍵をハードウェア内で作る。
    fn generate(&self, purpose: KeyPurpose) -> Result<KeyHandle, HardwareError>;

    /// 公開鍵（SEC1 非圧縮、65 バイト）。
    fn public_key(&self, key: &KeyHandle) -> Result<Vec<u8>, HardwareError>;

    /// ECDSA-SHA256 署名（DER）。
    fn sign(&self, key: &KeyHandle, message: &[u8]) -> Result<Vec<u8>, HardwareError>;

    /// ECDH の共有値。そのまま鍵に使わず KDF に通すこと。
    fn key_agreement(&self, key: &KeyHandle, peer_public_key: &[u8]) -> Result<Zeroizing<[u8; 32]>, HardwareError>;
}

/// この端末で使えるハードウェア鍵ストアを返す。なければ `Unavailable`。
#[cfg(target_os = "macos")]
pub fn platform_provider() -> Result<SecureEnclave, HardwareError> {
    SecureEnclave::new()
}
