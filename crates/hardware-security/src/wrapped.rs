//! 端末に結び付けて包んだ鍵（Windows 用）。
//!
//! Secure Enclave と違い、Windows には「P-256 の鍵合意を、本人確認つきで、ハードウェアの中だけで
//! 行う」ための、どの機器でも同じように動く API がない。そこで次の形にする。
//!
//! - P-256 の秘密鍵はソフトウェアで作り、すぐに包んで（暗号化して）鍵への参照に入れる。
//! - 包む鍵は、その端末でしか作れない値（[`DeviceBinding::device_secret`]。TPM の中の鍵による
//!   決定的な署名）から導く。参照を別の端末へ持ち出しても開けない。
//! - 本人確認つきの鍵は、本人確認のあとにしか作れない値（[`DeviceBinding::user_secret`]。
//!   Windows Hello の鍵による決定的な署名）も混ぜる。確認を通さないと開けない。
//!
//! Secure Enclave より弱い点: 署名や鍵合意のあいだ、秘密鍵がこのプロセスのメモリに載る
//! （使い終えたら消す）。保存されているあいだは、TPM と Windows Hello に結び付いている。
//!
//! 公開鍵は、端末の値から作った認証タグで守る。参照を書き換えて公開鍵をすり替えても、
//! [`HardwareKeyProvider::public_key`] が拒む。
//!
//! 未監査。

use std::collections::HashSet;
use std::sync::Mutex;

use crypto_core::{derive_key, encoding, open, seal, Sealed, NONCE_LEN};
use p256::ecdsa::signature::Signer;
use p256::ecdsa::{Signature, SigningKey};
use p256::elliptic_curve::sec1::ToEncodedPoint;
use p256::{PublicKey, SecretKey};
use rand_core::{OsRng, RngCore};
use zeroize::Zeroizing;

use crate::{HardwareError, HardwareKeyProvider, KeyHandle, KeyProtection, KeyPurpose};

const MAGIC: &[u8; 4] = b"NHW1";
const FLAG_USER_VERIFICATION: u8 = 1;
const PUBLIC_LEN: usize = 65;
pub(crate) const CHALLENGE_LEN: usize = 32;
const TAG_LEN: usize = 32;
/// 秘密鍵 32 バイトと認証タグ 16 バイト。
const CIPHERTEXT_LEN: usize = 48;
const BLOB_LEN: usize = MAGIC.len() + 1 + PUBLIC_LEN + CHALLENGE_LEN + TAG_LEN + NONCE_LEN + CIPHERTEXT_LEN;

const LABEL_WRAP: &str = "nohack/wrapped-key/wrap/v1";
const LABEL_PUBLIC: &str = "nohack/wrapped-key/public/v1";

/// 鍵を端末と本人に結び付けるための値の出どころ。どちらも、同じ入力には同じ値を返すこと。
pub trait DeviceBinding {
    /// この端末でしか作れない値。本人確認は求めない。
    fn device_secret(&self, challenge: &[u8; CHALLENGE_LEN]) -> Result<Zeroizing<Vec<u8>>, HardwareError>;

    /// 本人確認のあとにだけ作れる値。`reason` は確認の画面に出す説明（出せない OS もある）。
    fn user_secret(&self, challenge: &[u8; CHALLENGE_LEN], reason: &str) -> Result<Zeroizing<Vec<u8>>, HardwareError>;
}

/// [`DeviceBinding`] の上に作る鍵ストア。
pub struct WrappedKeys<B> {
    binding: B,
    /// 公開鍵の認証タグを確かめ終えた参照。同じ参照で端末の鍵を何度も使わないため。
    verified: Mutex<HashSet<Vec<u8>>>,
}

struct Parsed<'a> {
    flags: u8,
    public: &'a [u8],
    challenge: [u8; CHALLENGE_LEN],
    tag: &'a [u8],
    sealed: Sealed,
}

fn parse(key: &KeyHandle) -> Result<Parsed<'_>, HardwareError> {
    let blob = key.as_bytes();
    if blob.len() != BLOB_LEN || &blob[..MAGIC.len()] != MAGIC {
        return Err(HardwareError::InvalidInput);
    }
    let rest = &blob[MAGIC.len()..];
    let (flags, rest) = (rest[0], &rest[1..]);
    if flags & !FLAG_USER_VERIFICATION != 0 {
        return Err(HardwareError::InvalidInput);
    }
    let (public, rest) = rest.split_at(PUBLIC_LEN);
    let (challenge, rest) = rest.split_at(CHALLENGE_LEN);
    let (tag, rest) = rest.split_at(TAG_LEN);
    let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
    Ok(Parsed {
        flags,
        public,
        challenge: challenge.try_into().expect("32 bytes"),
        tag,
        sealed: Sealed { nonce: nonce.try_into().expect("24 bytes"), ciphertext: ciphertext.to_vec() },
    })
}

fn purpose_byte(purpose: KeyPurpose) -> u8 {
    match purpose {
        KeyPurpose::Signing => 0,
        KeyPurpose::KeyAgreement => 1,
    }
}

/// 鍵の用途・条件・公開鍵・チャレンジ。包む鍵の導出と認証の両方に入れて、参照の一部だけを
/// 別の参照のものと入れ替えられないようにする。
fn context(purpose: KeyPurpose, flags: u8, public: &[u8], challenge: &[u8]) -> Vec<u8> {
    encoding::concat(&[&[purpose_byte(purpose)], &[flags], public, challenge])
}

fn public_tag(device_secret: &[u8], context: &[u8]) -> Zeroizing<[u8; TAG_LEN]> {
    derive_key(device_secret, LABEL_PUBLIC, context)
}

fn wrapping_key(device_secret: &[u8], user_secret: &[u8], context: &[u8]) -> Zeroizing<[u8; 32]> {
    let ikm = Zeroizing::new(encoding::concat(&[device_secret, user_secret]));
    derive_key(&ikm, LABEL_WRAP, context)
}

/// 長さの同じバイト列を、内容によらず同じ時間で比べる。
fn same(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

fn encoded_public(secret: &SecretKey) -> Vec<u8> {
    secret.public_key().to_encoded_point(false).as_bytes().to_vec()
}

impl<B: DeviceBinding> WrappedKeys<B> {
    pub fn with_binding(binding: B) -> Self {
        Self { binding, verified: Mutex::new(HashSet::new()) }
    }

    /// 包みを開いて秘密鍵を得る。本人確認つきの鍵なら、ここで確認の画面が出る。
    fn unwrap(&self, key: &KeyHandle, reason: &str) -> Result<SecretKey, HardwareError> {
        let parsed = parse(key)?;
        let context = context(key.purpose(), parsed.flags, parsed.public, &parsed.challenge);
        // 先に端末の値を確かめる。別の端末の参照なら、本人確認の画面を出す前に失敗させる。
        let device = self.binding.device_secret(&parsed.challenge)?;
        if !same(public_tag(&device, &context).as_slice(), parsed.tag) {
            return Err(HardwareError::Operation);
        }
        let user = if parsed.flags & FLAG_USER_VERIFICATION != 0 {
            self.binding.user_secret(&parsed.challenge, reason)?
        } else {
            Zeroizing::new(Vec::new())
        };
        let wrapping = wrapping_key(&device, &user, &context);
        let scalar = open(&wrapping, &context, &parsed.sealed).map_err(|_| HardwareError::Operation)?;
        let secret = SecretKey::from_slice(&scalar).map_err(|_| HardwareError::Operation)?;
        if encoded_public(&secret) != parsed.public {
            return Err(HardwareError::Operation);
        }
        Ok(secret)
    }
}

impl<B: DeviceBinding> HardwareKeyProvider for WrappedKeys<B> {
    /// 本人確認つきの鍵は、作るときにも確認の画面が出る（包む鍵に本人確認の値が要るため）。
    fn generate(&self, purpose: KeyPurpose, protection: KeyProtection) -> Result<KeyHandle, HardwareError> {
        let flags = match protection {
            KeyProtection::DeviceOnly => 0,
            KeyProtection::UserVerification => FLAG_USER_VERIFICATION,
        };
        let mut challenge = [0u8; CHALLENGE_LEN];
        OsRng.fill_bytes(&mut challenge);
        let device = self.binding.device_secret(&challenge)?;
        // 同じ入力に同じ値が返らない端末では、包んだ鍵を二度と開けない。作る前に確かめる。
        if !same(&device, &self.binding.device_secret(&challenge)?) {
            return Err(HardwareError::Operation);
        }
        let user = if flags & FLAG_USER_VERIFICATION != 0 {
            self.binding.user_secret(&challenge, "")?
        } else {
            Zeroizing::new(Vec::new())
        };

        let secret = SecretKey::random(&mut OsRng);
        let public = encoded_public(&secret);
        let context = context(purpose, flags, &public, &challenge);
        let wrapping = wrapping_key(&device, &user, &context);
        let scalar = Zeroizing::new(secret.to_bytes());
        let sealed = seal(&wrapping, &context, scalar.as_slice(), &mut OsRng).map_err(|_| HardwareError::Operation)?;
        if sealed.ciphertext.len() != CIPHERTEXT_LEN {
            return Err(HardwareError::Operation);
        }

        let mut blob = Vec::with_capacity(BLOB_LEN);
        blob.extend_from_slice(MAGIC);
        blob.push(flags);
        blob.extend_from_slice(&public);
        blob.extend_from_slice(&challenge);
        blob.extend_from_slice(public_tag(&device, &context).as_slice());
        blob.extend_from_slice(&sealed.nonce);
        blob.extend_from_slice(&sealed.ciphertext);
        let mut seen = blob.clone();
        seen.push(purpose_byte(purpose));
        self.verified.lock().unwrap_or_else(|e| e.into_inner()).insert(seen);
        Ok(KeyHandle::from_bytes(purpose, blob))
    }

    fn public_key(&self, key: &KeyHandle) -> Result<Vec<u8>, HardwareError> {
        let parsed = parse(key)?;
        // 用途も確かめ済みの印に含める（同じ参照を別の用途として渡されても通さない）。
        let mut seen = key.as_bytes().to_vec();
        seen.push(purpose_byte(key.purpose()));
        if !self.verified.lock().unwrap_or_else(|e| e.into_inner()).contains(&seen) {
            let context = context(key.purpose(), parsed.flags, parsed.public, &parsed.challenge);
            let device = self.binding.device_secret(&parsed.challenge)?;
            if !same(public_tag(&device, &context).as_slice(), parsed.tag) {
                return Err(HardwareError::Operation);
            }
            self.verified.lock().unwrap_or_else(|e| e.into_inner()).insert(seen);
        }
        Ok(parsed.public.to_vec())
    }

    fn sign(&self, key: &KeyHandle, message: &[u8], reason: &str) -> Result<Vec<u8>, HardwareError> {
        if key.purpose() != KeyPurpose::Signing {
            return Err(HardwareError::WrongPurpose);
        }
        let signature: Signature = SigningKey::from(self.unwrap(key, reason)?).sign(message);
        Ok(signature.to_der().as_bytes().to_vec())
    }

    fn key_agreement(
        &self,
        key: &KeyHandle,
        peer_public_key: &[u8],
        reason: &str,
    ) -> Result<Zeroizing<[u8; 32]>, HardwareError> {
        if key.purpose() != KeyPurpose::KeyAgreement {
            return Err(HardwareError::WrongPurpose);
        }
        let peer = PublicKey::from_sec1_bytes(peer_public_key).map_err(|_| HardwareError::InvalidInput)?;
        let secret = self.unwrap(key, reason)?;
        let shared = p256::ecdh::diffie_hellman(secret.to_nonzero_scalar(), peer.as_affine());
        let mut out = Zeroizing::new([0u8; 32]);
        out.copy_from_slice(shared.raw_secret_bytes());
        Ok(out)
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::rc::Rc;

    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::VerifyingKey;
    use sha2::{Digest, Sha256};

    use super::*;
    use crate::sealing::{open_on_device, seal_to_device};

    /// 端末と本人の代役。値は種とチャレンジのハッシュ。
    #[derive(Clone)]
    struct Fake {
        device: u8,
        user: u8,
        /// 偽なら本人確認を取り消したことにする。
        confirms: Rc<Cell<bool>>,
        prompts: Rc<Cell<u32>>,
        device_calls: Rc<Cell<u32>>,
        /// 真なら、端末の値を呼ぶたびに変える（決定的でない端末）。
        unstable: bool,
    }

    impl Fake {
        fn new(device: u8, user: u8) -> Self {
            Self {
                device,
                user,
                confirms: Rc::new(Cell::new(true)),
                prompts: Rc::new(Cell::new(0)),
                device_calls: Rc::new(Cell::new(0)),
                unstable: false,
            }
        }
    }

    impl DeviceBinding for Fake {
        fn device_secret(&self, challenge: &[u8; CHALLENGE_LEN]) -> Result<Zeroizing<Vec<u8>>, HardwareError> {
            self.device_calls.set(self.device_calls.get() + 1);
            let salt = if self.unstable { self.device_calls.get() as u8 } else { 0 };
            Ok(Zeroizing::new(Sha256::digest([&[b'd', self.device, salt][..], challenge].concat()).to_vec()))
        }

        fn user_secret(&self, challenge: &[u8; CHALLENGE_LEN], _reason: &str) -> Result<Zeroizing<Vec<u8>>, HardwareError> {
            self.prompts.set(self.prompts.get() + 1);
            if !self.confirms.get() {
                return Err(HardwareError::UserVerification);
            }
            Ok(Zeroizing::new(Sha256::digest([&[b'u', self.user][..], challenge].concat()).to_vec()))
        }
    }

    fn keys(device: u8, user: u8) -> (WrappedKeys<Fake>, Fake) {
        let fake = Fake::new(device, user);
        (WrappedKeys::with_binding(fake.clone()), fake)
    }

    #[test]
    fn signs_and_the_signature_verifies() {
        let (keys, fake) = keys(1, 1);
        let key = keys.generate(KeyPurpose::Signing, KeyProtection::DeviceOnly).unwrap();
        let public = keys.public_key(&key).unwrap();
        assert_eq!(public.len(), 65);
        let der = keys.sign(&key, b"hello", "test").unwrap();
        let verifying = VerifyingKey::from_sec1_bytes(&public).unwrap();
        verifying.verify(b"hello", &Signature::from_der(&der).unwrap()).unwrap();
        assert_eq!(fake.prompts.get(), 0, "a device-only key never asks for the user");
    }

    #[test]
    fn seals_and_opens_like_any_other_provider() {
        let (keys, _) = keys(1, 1);
        let key = keys.generate(KeyPurpose::KeyAgreement, KeyProtection::DeviceOnly).unwrap();
        let sealed = seal_to_device(&keys, &key, b"extra", b"aad", b"secret", &mut OsRng).unwrap();
        assert_eq!(open_on_device(&keys, &key, b"extra", b"aad", &sealed, "test").unwrap().as_slice(), b"secret");
    }

    #[test]
    fn a_key_with_user_verification_asks_each_time_and_fails_when_cancelled() {
        let (keys, fake) = keys(1, 1);
        let key = keys.generate(KeyPurpose::KeyAgreement, KeyProtection::UserVerification).unwrap();
        assert_eq!(fake.prompts.get(), 1, "creating the key asks once");
        let sealed = seal_to_device(&keys, &key, b"", b"aad", b"secret", &mut OsRng).unwrap();
        assert_eq!(fake.prompts.get(), 1, "sealing needs only the public key");
        assert_eq!(open_on_device(&keys, &key, b"", b"aad", &sealed, "test").unwrap().as_slice(), b"secret");
        assert_eq!(fake.prompts.get(), 2);

        fake.confirms.set(false);
        assert_eq!(open_on_device(&keys, &key, b"", b"aad", &sealed, "test"), Err(HardwareError::UserVerification));
    }

    #[test]
    fn another_device_cannot_use_the_handle_and_is_not_asked_to_confirm() {
        let (keys, _) = keys(1, 1);
        let key = keys.generate(KeyPurpose::KeyAgreement, KeyProtection::UserVerification).unwrap();
        let sealed = seal_to_device(&keys, &key, b"", b"", b"secret", &mut OsRng).unwrap();

        let (other, other_fake) = super::tests::keys(2, 1);
        assert_eq!(other.public_key(&key), Err(HardwareError::Operation));
        assert_eq!(open_on_device(&other, &key, b"", b"", &sealed, "test"), Err(HardwareError::Operation));
        assert_eq!(other_fake.prompts.get(), 0);
    }

    #[test]
    fn another_user_on_the_same_device_cannot_open_it() {
        let (keys, _) = keys(1, 1);
        let key = keys.generate(KeyPurpose::KeyAgreement, KeyProtection::UserVerification).unwrap();
        let (other, _) = super::tests::keys(1, 2);
        let peer = other.public_key(&key).unwrap();
        assert_eq!(other.key_agreement(&key, &peer, "test"), Err(HardwareError::Operation));
    }

    #[test]
    fn a_swapped_public_key_is_refused() {
        let (keys, _) = keys(1, 1);
        let key = keys.generate(KeyPurpose::KeyAgreement, KeyProtection::DeviceOnly).unwrap();
        let attacker = keys.generate(KeyPurpose::KeyAgreement, KeyProtection::DeviceOnly).unwrap();
        let mut blob = key.as_bytes().to_vec();
        let at = MAGIC.len() + 1;
        blob[at..at + PUBLIC_LEN].copy_from_slice(&attacker.as_bytes()[at..at + PUBLIC_LEN]);
        let forged = KeyHandle::from_bytes(KeyPurpose::KeyAgreement, blob);
        assert_eq!(keys.public_key(&forged), Err(HardwareError::Operation));
        assert_eq!(seal_to_device(&keys, &forged, b"", b"", b"x", &mut OsRng).err(), Some(HardwareError::Operation));
    }

    #[test]
    fn clearing_the_user_verification_flag_does_not_open_the_key() {
        let (keys, fake) = keys(1, 1);
        let key = keys.generate(KeyPurpose::KeyAgreement, KeyProtection::UserVerification).unwrap();
        let mut blob = key.as_bytes().to_vec();
        blob[MAGIC.len()] = 0;
        let forged = KeyHandle::from_bytes(KeyPurpose::KeyAgreement, blob);
        let prompts = fake.prompts.get();
        assert_eq!(keys.public_key(&forged), Err(HardwareError::Operation));
        let peer = keys.public_key(&key).unwrap();
        assert_eq!(keys.key_agreement(&forged, &peer, "test"), Err(HardwareError::Operation));
        assert_eq!(fake.prompts.get(), prompts);
    }

    #[test]
    fn a_handle_cannot_be_used_for_the_other_purpose() {
        let (keys, _) = keys(1, 1);
        let key = keys.generate(KeyPurpose::Signing, KeyProtection::DeviceOnly).unwrap();
        let peer = keys.public_key(&key).unwrap();
        assert_eq!(keys.key_agreement(&key, &peer, "test"), Err(HardwareError::WrongPurpose));
        let relabelled = KeyHandle::from_bytes(KeyPurpose::KeyAgreement, key.as_bytes().to_vec());
        assert_eq!(keys.public_key(&relabelled), Err(HardwareError::Operation));
        assert_eq!(keys.key_agreement(&relabelled, &peer, "test"), Err(HardwareError::Operation));
    }

    #[test]
    fn malformed_handles_are_rejected() {
        let (keys, _) = keys(1, 1);
        let key = keys.generate(KeyPurpose::Signing, KeyProtection::DeviceOnly).unwrap();
        for blob in [vec![], b"NHW1".to_vec(), key.as_bytes()[1..].to_vec(), [key.as_bytes(), &[0]].concat()] {
            assert_eq!(keys.public_key(&KeyHandle::from_bytes(KeyPurpose::Signing, blob)), Err(HardwareError::InvalidInput));
        }
        let mut unknown_flag = key.as_bytes().to_vec();
        unknown_flag[MAGIC.len()] = 2;
        assert_eq!(keys.public_key(&KeyHandle::from_bytes(KeyPurpose::Signing, unknown_flag)), Err(HardwareError::InvalidInput));
    }

    #[test]
    fn a_device_whose_secret_is_not_stable_refuses_to_create_keys() {
        let mut fake = Fake::new(1, 1);
        fake.unstable = true;
        let keys = WrappedKeys::with_binding(fake);
        assert_eq!(keys.generate(KeyPurpose::Signing, KeyProtection::DeviceOnly).err(), Some(HardwareError::Operation));
    }

    #[test]
    fn the_public_key_check_uses_the_device_once_per_handle() {
        let (keys, _) = keys(1, 1);
        let key = keys.generate(KeyPurpose::KeyAgreement, KeyProtection::DeviceOnly).unwrap();
        // 別の入れ物（起動し直した後）で同じ参照を読む。
        let (again, fake) = super::tests::keys(1, 1);
        again.public_key(&key).unwrap();
        again.public_key(&key).unwrap();
        assert_eq!(fake.device_calls.get(), 1);
    }
}
