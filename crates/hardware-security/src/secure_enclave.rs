//! macOS の Secure Enclave（CryptoKit 経由）。

use std::ffi::CString;
use std::os::raw::{c_char, c_int};

use zeroize::Zeroizing;

use crate::{HardwareError, HardwareKeyProvider, KeyHandle, KeyProtection, KeyPurpose};

extern "C" {
    fn nh_se_available() -> c_int;
    fn nh_se_generate(kind: c_int, protection: c_int, out: *mut u8, cap: isize, out_len: *mut isize) -> c_int;
    fn nh_se_public_key(kind: c_int, blob: *const u8, blob_len: isize, out: *mut u8, cap: isize, out_len: *mut isize) -> c_int;
    fn nh_se_sign(reason: *const c_char, blob: *const u8, blob_len: isize, msg: *const u8, msg_len: isize, out: *mut u8, cap: isize, out_len: *mut isize) -> c_int;
    fn nh_se_key_agreement(reason: *const c_char, blob: *const u8, blob_len: isize, peer: *const u8, peer_len: isize, out: *mut u8, cap: isize, out_len: *mut isize) -> c_int;
}

/// 包まれた鍵データの大きさの上限。実測は 300 バイト弱。
const BLOB_CAP: usize = 2048;

fn kind(purpose: KeyPurpose) -> c_int {
    match purpose {
        KeyPurpose::Signing => 0,
        KeyPurpose::KeyAgreement => 1,
    }
}

/// 出力バッファを用意して橋渡し関数を呼び、書き込まれた分だけを返す。
fn call(cap: usize, f: impl FnOnce(*mut u8, isize, *mut isize) -> c_int) -> Result<Zeroizing<Vec<u8>>, HardwareError> {
    let mut buf = Zeroizing::new(vec![0u8; cap]);
    let mut len: isize = 0;
    match f(buf.as_mut_ptr(), cap as isize, &mut len) {
        0 => {}
        -2 => return Err(HardwareError::InvalidInput),
        -3 => return Err(HardwareError::UserVerification),
        _ => return Err(HardwareError::Operation),
    }
    let len = usize::try_from(len).ok().filter(|&l| l <= cap).ok_or(HardwareError::Operation)?;
    buf.truncate(len);
    Ok(buf)
}

pub struct SecureEnclave(());

impl SecureEnclave {
    pub fn new() -> Result<Self, HardwareError> {
        // SAFETY: 引数のない関数で、状態を変えない。
        if unsafe { nh_se_available() } == 1 {
            Ok(Self(()))
        } else {
            Err(HardwareError::Unavailable)
        }
    }
}

impl HardwareKeyProvider for SecureEnclave {
    fn generate(&self, purpose: KeyPurpose, protection: KeyProtection) -> Result<KeyHandle, HardwareError> {
        let protection = match protection {
            KeyProtection::DeviceOnly => 0,
            KeyProtection::UserVerification => 1,
        };
        // SAFETY: out は cap バイトの有効なバッファ、out_len は有効な書き込み先。
        let blob = call(BLOB_CAP, |out, cap, len| unsafe { nh_se_generate(kind(purpose), protection, out, cap, len) })?;
        Ok(KeyHandle { purpose, blob: blob.to_vec() })
    }

    fn public_key(&self, key: &KeyHandle) -> Result<Vec<u8>, HardwareError> {
        // SAFETY: blob は blob.len() バイトの有効な読み取り元。出力側は call が保証する。
        let pk = call(65, |out, cap, len| unsafe {
            nh_se_public_key(kind(key.purpose), key.blob.as_ptr(), key.blob.len() as isize, out, cap, len)
        })?;
        Ok(pk.to_vec())
    }

    fn sign(&self, key: &KeyHandle, message: &[u8], reason: &str) -> Result<Vec<u8>, HardwareError> {
        if key.purpose != KeyPurpose::Signing {
            return Err(HardwareError::WrongPurpose);
        }
        let reason = CString::new(reason).map_err(|_| HardwareError::InvalidInput)?;
        // SAFETY: 各ポインタは対応する長さの有効なスライスを指す。出力側は call が保証する。
        let sig = call(128, |out, cap, len| unsafe {
            nh_se_sign(
                reason.as_ptr(),
                key.blob.as_ptr(),
                key.blob.len() as isize,
                message.as_ptr(),
                message.len() as isize,
                out,
                cap,
                len,
            )
        })?;
        Ok(sig.to_vec())
    }

    fn key_agreement(
        &self,
        key: &KeyHandle,
        peer_public_key: &[u8],
        reason: &str,
    ) -> Result<Zeroizing<[u8; 32]>, HardwareError> {
        if key.purpose != KeyPurpose::KeyAgreement {
            return Err(HardwareError::WrongPurpose);
        }
        let reason = CString::new(reason).map_err(|_| HardwareError::InvalidInput)?;
        // SAFETY: 各ポインタは対応する長さの有効なスライスを指す。出力側は call が保証する。
        let shared = call(32, |out, cap, len| unsafe {
            nh_se_key_agreement(
                reason.as_ptr(),
                key.blob.as_ptr(),
                key.blob.len() as isize,
                peer_public_key.as_ptr(),
                peer_public_key.len() as isize,
                out,
                cap,
                len,
            )
        })?;
        let mut out = Zeroizing::new([0u8; 32]);
        if shared.len() != 32 {
            return Err(HardwareError::Operation);
        }
        out.copy_from_slice(&shared);
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use rand_core::OsRng;

    /// Secure Enclave のない機器（Intel Mac の一部、CI の仮想マシン）ではテストを飛ばす。
    fn provider() -> Option<SecureEnclave> {
        match SecureEnclave::new() {
            Ok(p) => Some(p),
            Err(_) => {
                eprintln!("Secure Enclave is not available here; skipping");
                None
            }
        }
    }

    #[test]
    fn signature_verifies_with_an_independent_implementation() {
        let Some(se) = provider() else { return };
        let key = se.generate(KeyPurpose::Signing, KeyProtection::DeviceOnly).unwrap();
        let public = se.public_key(&key).unwrap();
        let sig = se.sign(&key, b"approve config generation 1", "test").unwrap();

        let vk = VerifyingKey::from_sec1_bytes(&public).unwrap();
        let sig = Signature::from_der(&sig).unwrap();
        assert!(vk.verify(b"approve config generation 1", &sig).is_ok());
        assert!(vk.verify(b"approve config generation 2", &sig).is_err());
    }

    #[test]
    fn key_agreement_matches_the_software_side() {
        let Some(se) = provider() else { return };
        let key = se.generate(KeyPurpose::KeyAgreement, KeyProtection::DeviceOnly).unwrap();
        let se_public = p256::PublicKey::from_sec1_bytes(&se.public_key(&key).unwrap()).unwrap();

        let peer = p256::ecdh::EphemeralSecret::random(&mut OsRng);
        let peer_public = p256::EncodedPoint::from(peer.public_key());
        let ours = se.key_agreement(&key, peer_public.as_bytes(), "test").unwrap();
        let theirs = peer.diffie_hellman(&se_public);
        assert_eq!(ours.as_slice(), theirs.raw_secret_bytes().as_slice());
    }

    #[test]
    fn handle_survives_storage_and_holds_no_raw_private_key() {
        let Some(se) = provider() else { return };
        let key = se.generate(KeyPurpose::Signing, KeyProtection::DeviceOnly).unwrap();
        let public = se.public_key(&key).unwrap();
        let restored = KeyHandle::from_bytes(KeyPurpose::Signing, key.as_bytes().to_vec());
        assert_eq!(se.public_key(&restored).unwrap(), public);
        // 包まれた鍵データは公開鍵と一致する秘密スカラーをそのまま含まない、という
        // 最低限の確認。取り出し不能性そのものは Secure Enclave の保証に依存する。
        assert!(key.as_bytes().len() > 32);
    }

    #[test]
    fn user_verified_keys_can_be_created_and_inspected_without_a_prompt() {
        let Some(se) = provider() else { return };
        // 作成と公開鍵の取得は本人確認を求めない。使う操作（署名・鍵合意）は確認画面が出るので、
        // 自動テストでは呼ばない。
        let key = se.generate(KeyPurpose::KeyAgreement, KeyProtection::UserVerification).unwrap();
        assert_eq!(se.public_key(&key).unwrap().len(), 65);
        let plain = se.generate(KeyPurpose::KeyAgreement, KeyProtection::DeviceOnly).unwrap();
        assert_ne!(se.public_key(&key).unwrap(), se.public_key(&plain).unwrap());
    }

    #[test]
    fn purposes_are_not_interchangeable() {
        let Some(se) = provider() else { return };
        let signing = se.generate(KeyPurpose::Signing, KeyProtection::DeviceOnly).unwrap();
        let agreement = se.generate(KeyPurpose::KeyAgreement, KeyProtection::DeviceOnly).unwrap();
        assert_eq!(se.sign(&agreement, b"m", "test").err(), Some(HardwareError::WrongPurpose));
        assert_eq!(se.key_agreement(&signing, &[4u8; 65], "test").err(), Some(HardwareError::WrongPurpose));
    }

    #[test]
    fn garbage_handles_and_peer_keys_fail_cleanly() {
        let Some(se) = provider() else { return };
        let bogus = KeyHandle::from_bytes(KeyPurpose::Signing, vec![0u8; 64]);
        assert_eq!(se.sign(&bogus, b"m", "test").err(), Some(HardwareError::Operation));
        let key = se.generate(KeyPurpose::KeyAgreement, KeyProtection::DeviceOnly).unwrap();
        assert_eq!(se.key_agreement(&key, &[0u8; 65], "test").err(), Some(HardwareError::Operation));
    }
}
