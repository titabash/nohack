//! ソフトウェアの鍵（**製品では使わない**）。シミュレーターと自動テストのためのもの。
//!
//! 鍵の中身が、そのまま鍵への参照（[`KeyHandle`]）に入る。ハードウェアが守っているわけでも、
//! 本人確認を強制するわけでもない。`protection` は無視する。

use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use rand_core::OsRng;
use zeroize::Zeroizing;

use crate::{HardwareError, HardwareKeyProvider, KeyHandle, KeyProtection, KeyPurpose};

#[derive(Default)]
pub struct InsecureSoftwareKeys;

fn secret(key: &KeyHandle) -> Result<SecretKey, HardwareError> {
    SecretKey::from_slice(key.as_bytes()).map_err(|_| HardwareError::InvalidInput)
}

impl HardwareKeyProvider for InsecureSoftwareKeys {
    fn generate(&self, purpose: KeyPurpose, _protection: KeyProtection) -> Result<KeyHandle, HardwareError> {
        let key = SecretKey::random(&mut OsRng);
        Ok(KeyHandle::from_bytes(purpose, key.to_bytes().to_vec()))
    }

    fn public_key(&self, key: &KeyHandle) -> Result<Vec<u8>, HardwareError> {
        Ok(secret(key)?.public_key().to_encoded_point(false).as_bytes().to_vec())
    }

    fn sign(&self, key: &KeyHandle, message: &[u8], _reason: &str) -> Result<Vec<u8>, HardwareError> {
        if key.purpose() != KeyPurpose::Signing {
            return Err(HardwareError::WrongPurpose);
        }
        let signature: Signature = SigningKey::from(secret(key)?).sign(message);
        Ok(signature.to_der().as_bytes().to_vec())
    }

    fn key_agreement(
        &self,
        key: &KeyHandle,
        peer_public_key: &[u8],
        _reason: &str,
    ) -> Result<Zeroizing<[u8; 32]>, HardwareError> {
        if key.purpose() != KeyPurpose::KeyAgreement {
            return Err(HardwareError::WrongPurpose);
        }
        let peer = PublicKey::from_sec1_bytes(peer_public_key).map_err(|_| HardwareError::InvalidInput)?;
        let shared = p256::ecdh::diffie_hellman(secret(key)?.to_nonzero_scalar(), peer.as_affine());
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(shared.raw_secret_bytes());
        Ok(out)
    }
}
