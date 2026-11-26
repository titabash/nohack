//! 項目単位の暗号化と鍵導出。
//!
//! 設計書 §4: 各 Record に独立した 256bit DEK を割り当て、AEAD で暗号化する。
//! AAD に Vault ID・Record ID・バージョン・鍵世代・スキーマを結び付ける。
//!
//! 未監査の PoC。実際の認証情報に使わないこと。

#![forbid(unsafe_code)]

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use hkdf::Hkdf;
use rand_core::{CryptoRng, RngCore};
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

pub const KEY_LEN: usize = 32;
pub const NONCE_LEN: usize = 24;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    /// 鍵・AAD・暗号文のいずれかが一致しない。どれが違うかは区別しない。
    #[error("authenticated decryption failed")]
    Open,
    #[error("encryption failed")]
    Seal,
}

/// 長さ接頭辞付きの連結。可変長の項目を曖昧さなく 1 本のバイト列にする。
pub mod encoding {
    pub fn put(buf: &mut Vec<u8>, item: &[u8]) {
        buf.extend_from_slice(&(item.len() as u64).to_le_bytes());
        buf.extend_from_slice(item);
    }

    pub fn concat(items: &[&[u8]]) -> Vec<u8> {
        let mut buf = Vec::new();
        for item in items {
            put(&mut buf, item);
        }
        buf
    }
}

/// Record 1 件の暗号化鍵。Record ごとに乱数で作り、使い回さない。
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Dek([u8; KEY_LEN]);

impl Dek {
    pub fn generate(rng: &mut (impl RngCore + CryptoRng)) -> Self {
        let mut key = [0u8; KEY_LEN];
        rng.fill_bytes(&mut key);
        Self(key)
    }

    pub fn from_bytes(bytes: [u8; KEY_LEN]) -> Self {
        Self(bytes)
    }

    pub fn from_slice(bytes: &[u8]) -> Option<Self> {
        Some(Self(bytes.try_into().ok()?))
    }

    pub fn expose(&self) -> &[u8; KEY_LEN] {
        &self.0
    }
}

/// 暗号文を特定の Record の特定の版に結び付ける付加データ。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordAad {
    pub vault_id: String,
    pub record_id: String,
    pub version: u64,
    pub key_epoch: u64,
    pub schema: u32,
}

impl RecordAad {
    pub fn encode(&self) -> Vec<u8> {
        encoding::concat(&[
            b"nohack/record-aad/v1",
            self.vault_id.as_bytes(),
            self.record_id.as_bytes(),
            &self.version.to_le_bytes(),
            &self.key_epoch.to_le_bytes(),
            &self.schema.to_le_bytes(),
        ])
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sealed {
    pub nonce: [u8; NONCE_LEN],
    pub ciphertext: Vec<u8>,
}

/// XChaCha20-Poly1305 で暗号化する。Nonce は毎回乱数で作る。
pub fn seal(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Sealed, CryptoError> {
    let mut nonce = [0u8; NONCE_LEN];
    rng.fill_bytes(&mut nonce);
    let ciphertext = XChaCha20Poly1305::new(key.into())
        .encrypt(XNonce::from_slice(&nonce), Payload { msg: plaintext, aad })
        .map_err(|_| CryptoError::Seal)?;
    Ok(Sealed { nonce, ciphertext })
}

pub fn open(
    key: &[u8; KEY_LEN],
    aad: &[u8],
    sealed: &Sealed,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    XChaCha20Poly1305::new(key.into())
        .decrypt(
            XNonce::from_slice(&sealed.nonce),
            Payload { msg: &sealed.ciphertext, aad },
        )
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Open)
}

pub fn seal_record(
    dek: &Dek,
    aad: &RecordAad,
    plaintext: &[u8],
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Sealed, CryptoError> {
    seal(dek.expose(), &aad.encode(), plaintext, rng)
}

pub fn open_record(
    dek: &Dek,
    aad: &RecordAad,
    sealed: &Sealed,
) -> Result<Zeroizing<Vec<u8>>, CryptoError> {
    open(dek.expose(), &aad.encode(), sealed)
}

/// HKDF-SHA256 による用途分離付きの鍵導出。`label` は用途ごとに固定の文字列にする。
pub fn derive_key(ikm: &[u8], label: &str, context: &[u8]) -> Zeroizing<[u8; KEY_LEN]> {
    let info = encoding::concat(&[label.as_bytes(), context]);
    let mut okm = Zeroizing::new([0u8; KEY_LEN]);
    Hkdf::<Sha256>::new(None, ikm)
        .expand(&info, okm.as_mut())
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    okm
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    fn aad() -> RecordAad {
        RecordAad {
            vault_id: "vault-1".into(),
            record_id: "rec-1".into(),
            version: 1,
            key_epoch: 1,
            schema: 1,
        }
    }

    #[test]
    fn round_trip() {
        let dek = Dek::generate(&mut OsRng);
        let sealed = seal_record(&dek, &aad(), b"hunter2", &mut OsRng).unwrap();
        assert_eq!(&**open_record(&dek, &aad(), &sealed).unwrap(), b"hunter2");
    }

    #[test]
    fn every_aad_field_is_bound() {
        let dek = Dek::generate(&mut OsRng);
        let sealed = seal_record(&dek, &aad(), b"hunter2", &mut OsRng).unwrap();
        let variants = [
            RecordAad { vault_id: "vault-2".into(), ..aad() },
            RecordAad { record_id: "rec-2".into(), ..aad() },
            RecordAad { version: 2, ..aad() },
            RecordAad { key_epoch: 2, ..aad() },
            RecordAad { schema: 2, ..aad() },
        ];
        for other in variants {
            assert_eq!(open_record(&dek, &other, &sealed), Err(CryptoError::Open));
        }
    }

    #[test]
    fn field_boundaries_are_unambiguous() {
        let a = RecordAad { vault_id: "ab".into(), record_id: "c".into(), ..aad() };
        let b = RecordAad { vault_id: "a".into(), record_id: "bc".into(), ..aad() };
        assert_ne!(a.encode(), b.encode());
    }

    #[test]
    fn wrong_key_and_tampering_fail() {
        let dek = Dek::generate(&mut OsRng);
        let mut sealed = seal_record(&dek, &aad(), b"hunter2", &mut OsRng).unwrap();
        let other = Dek::generate(&mut OsRng);
        assert_eq!(open_record(&other, &aad(), &sealed), Err(CryptoError::Open));
        sealed.ciphertext[0] ^= 1;
        assert_eq!(open_record(&dek, &aad(), &sealed), Err(CryptoError::Open));
    }

    #[test]
    fn nonces_differ_between_calls() {
        let dek = Dek::generate(&mut OsRng);
        let a = seal_record(&dek, &aad(), b"x", &mut OsRng).unwrap();
        let b = seal_record(&dek, &aad(), b"x", &mut OsRng).unwrap();
        assert_ne!(a.nonce, b.nonce);
    }

    #[test]
    fn derived_keys_are_separated_by_label() {
        let a = derive_key(b"ikm", "nohack/a", b"ctx");
        let b = derive_key(b"ikm", "nohack/b", b"ctx");
        assert_ne!(*a, *b);
    }
}
