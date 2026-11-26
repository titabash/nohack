//! データをこの端末のハードウェア鍵宛てに封印する。
//!
//! 封印は公開鍵だけでできる。開くにはハードウェア内の鍵による鍵合意が必要なので、
//! 封印したデータを別の端末へ持ち出しても開けない。
//!
//! 方式は ECIES と同じ形: 使い捨ての P-256 鍵とハードウェア鍵の ECDH 共有値を
//! HKDF に通して鍵を作り、XChaCha20-Poly1305 で暗号化する。
//! `extra_secret`（パスフレーズから導いた値など）を鍵導出に混ぜられる。
//! こうすると、開くには「この端末」と「その秘密」の両方が必要になる。

use crypto_core::{derive_key, encoding, open, seal, Sealed, NONCE_LEN};
use p256::ecdh::EphemeralSecret;
use p256::{EncodedPoint, PublicKey};
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

use crate::{HardwareError, HardwareKeyProvider, KeyHandle, KeyPurpose};

const LABEL: &str = "nohack/device-seal/v1";
const PUBLIC_KEY_LEN: usize = 65;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceSealed {
    ephemeral_public: [u8; PUBLIC_KEY_LEN],
    sealed: Sealed,
}

impl DeviceSealed {
    pub fn to_bytes(&self) -> Vec<u8> {
        [&self.ephemeral_public[..], &self.sealed.nonce, &self.sealed.ciphertext].concat()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HardwareError> {
        if bytes.len() < PUBLIC_KEY_LEN + NONCE_LEN {
            return Err(HardwareError::InvalidInput);
        }
        let (public, rest) = bytes.split_at(PUBLIC_KEY_LEN);
        let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
        Ok(Self {
            ephemeral_public: public.try_into().expect("65 bytes"),
            sealed: Sealed { nonce: nonce.try_into().expect("24 bytes"), ciphertext: ciphertext.to_vec() },
        })
    }
}

fn kek(shared: &[u8], extra_secret: &[u8], ephemeral_public: &[u8], device_public: &[u8], aad: &[u8]) -> Zeroizing<[u8; 32]> {
    let ikm = Zeroizing::new(encoding::concat(&[shared, extra_secret]));
    derive_key(&ikm, LABEL, &encoding::concat(&[ephemeral_public, device_public, aad]))
}

/// `key`（鍵合意鍵）宛てに封印する。ハードウェア鍵の操作は公開鍵の取得だけ。
pub fn seal_to_device(
    provider: &impl HardwareKeyProvider,
    key: &KeyHandle,
    extra_secret: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<DeviceSealed, HardwareError> {
    if key.purpose() != KeyPurpose::KeyAgreement {
        return Err(HardwareError::WrongPurpose);
    }
    seal_to_public_key(&provider.public_key(key)?, extra_secret, aad, plaintext, rng)
}

/// 公開鍵（SEC1 非圧縮）だけを使って封印する。別の端末のハードウェア鍵宛てに送るときに使う。
/// 開けるのは、その公開鍵に対応するハードウェア鍵を持つ端末だけ。
pub fn seal_to_public_key(
    device_public_bytes: &[u8],
    extra_secret: &[u8],
    aad: &[u8],
    plaintext: &[u8],
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<DeviceSealed, HardwareError> {
    let device_public = PublicKey::from_sec1_bytes(device_public_bytes).map_err(|_| HardwareError::InvalidInput)?;
    let ephemeral = EphemeralSecret::random(rng);
    let ephemeral_public: [u8; PUBLIC_KEY_LEN] = EncodedPoint::from(ephemeral.public_key())
        .as_bytes()
        .try_into()
        .map_err(|_| HardwareError::Operation)?;
    let shared = ephemeral.diffie_hellman(&device_public);
    let key = kek(shared.raw_secret_bytes(), extra_secret, &ephemeral_public, device_public_bytes, aad);
    let sealed = seal(&key, aad, plaintext, rng).map_err(|_| HardwareError::Operation)?;
    Ok(DeviceSealed { ephemeral_public, sealed })
}

/// 封印を開く。端末が違う、`extra_secret` が違う、`aad` が違う、のどれでも同じ失敗になる。
/// 鍵が本人確認を求める場合はここで確認画面が出る。`reason` はその画面に出す説明。
pub fn open_on_device(
    provider: &impl HardwareKeyProvider,
    key: &KeyHandle,
    extra_secret: &[u8],
    aad: &[u8],
    sealed: &DeviceSealed,
    reason: &str,
) -> Result<Zeroizing<Vec<u8>>, HardwareError> {
    let device_public = provider.public_key(key)?;
    let shared = provider.key_agreement(key, &sealed.ephemeral_public, reason)?;
    let key = kek(shared.as_slice(), extra_secret, &sealed.ephemeral_public, &device_public, aad);
    open(&key, aad, &sealed.sealed).map_err(|_| HardwareError::Operation)
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use crate::{KeyProtection, SecureEnclave};
    use rand_core::OsRng;

    #[test]
    fn seal_and_open_need_device_secret_and_aad() {
        let Ok(se) = SecureEnclave::new() else {
            eprintln!("Secure Enclave is not available here; skipping");
            return;
        };
        let key = se.generate(KeyPurpose::KeyAgreement, KeyProtection::DeviceOnly).unwrap();
        let sealed = seal_to_device(&se, &key, b"from-passphrase", b"vault-1", b"vault key", &mut OsRng).unwrap();
        let restored = DeviceSealed::from_bytes(&sealed.to_bytes()).unwrap();
        assert_eq!(&**open_on_device(&se, &key, b"from-passphrase", b"vault-1", &restored, "test").unwrap(), b"vault key");

        assert!(open_on_device(&se, &key, b"wrong", b"vault-1", &sealed, "test").is_err());
        assert!(open_on_device(&se, &key, b"from-passphrase", b"vault-2", &sealed, "test").is_err());
        // 別のハードウェア鍵（別の端末に相当）では開けない
        let other = se.generate(KeyPurpose::KeyAgreement, KeyProtection::DeviceOnly).unwrap();
        assert!(open_on_device(&se, &other, b"from-passphrase", b"vault-1", &sealed, "test").is_err());
        let signing = se.generate(KeyPurpose::Signing, KeyProtection::DeviceOnly).unwrap();
        assert_eq!(
            seal_to_device(&se, &signing, b"", b"", b"x", &mut OsRng).err(),
            Some(HardwareError::WrongPurpose)
        );
    }
}
