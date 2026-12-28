//! 別の端末宛ての封印（従来の暗号と耐量子暗号の併用）。
//!
//! 端末の間で Vault の鍵を渡すときに使う。封印の鍵は、ハードウェア鍵（P-256）の ECDH と
//! ML-KEM-768（FIPS 203）の**両方**の共有値から導く。片方が破られても開けない。
//! 通信を保存しておき、将来の量子計算機で解く攻撃への備え。
//!
//! ML-KEM の秘密鍵はハードウェアの中に置けないので、本人確認のいらないハードウェア鍵で
//! 封印して保存する。本人確認は ECDH に使う主の鍵が求める（確認画面は 1 回で済む）。
//!
//! 未監査。

use crypto_core::{derive_key, encoding, open, seal, Sealed, NONCE_LEN};
use ml_kem::kem::{Decapsulate, KeyExport};
use ml_kem::{B32, MlKem768, Seed};
use p256::ecdh::EphemeralSecret;
use p256::{EncodedPoint, PublicKey};
use rand_core::{CryptoRng, RngCore};
use zeroize::{Zeroize, Zeroizing};

use crate::sealing::{open_on_device, seal_to_device, DeviceSealed};
use crate::{HardwareError, HardwareKeyProvider, KeyHandle, KeyProtection, KeyPurpose};

type Dk = ml_kem::DecapsulationKey<MlKem768>;
type Ek = ml_kem::EncapsulationKey<MlKem768>;

const LABEL: &str = "nohack/hybrid-seal/v1";
const SEED_AAD: &[u8] = b"nohack/hybrid-seed/v1";
const P256_LEN: usize = 65;
const EK_LEN: usize = 1184;
const CT_LEN: usize = 1088;
const SEED_LEN: usize = 64;

/// 宛先の公開鍵（P-256 と ML-KEM-768）。公開してよい。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridPublic {
    p256: [u8; P256_LEN],
    ml_kem: Vec<u8>,
}

impl HybridPublic {
    pub const LEN: usize = P256_LEN + EK_LEN;

    pub fn to_bytes(&self) -> Vec<u8> {
        [&self.p256[..], &self.ml_kem].concat()
    }

    /// 2 つの鍵が、どちらも正しい形かを確かめて読み込む。
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HardwareError> {
        if bytes.len() != Self::LEN {
            return Err(HardwareError::InvalidInput);
        }
        let (p256, ml_kem) = bytes.split_at(P256_LEN);
        let public = Self { p256: p256.try_into().expect("65 bytes"), ml_kem: ml_kem.to_vec() };
        public.keys()?;
        Ok(public)
    }

    fn keys(&self) -> Result<(PublicKey, Ek), HardwareError> {
        const BAD: HardwareError = HardwareError::InvalidInput;
        let p256 = PublicKey::from_sec1_bytes(&self.p256).map_err(|_| BAD)?;
        let ml_kem = Ek::new(&self.ml_kem.as_slice().try_into().map_err(|_| BAD)?).map_err(|_| BAD)?;
        Ok((p256, ml_kem))
    }
}

/// 封印したデータ。開けるのは、宛先の端末だけ。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HybridSealed {
    ephemeral: [u8; P256_LEN],
    kem_ciphertext: Vec<u8>,
    sealed: Sealed,
}

impl HybridSealed {
    pub fn to_bytes(&self) -> Vec<u8> {
        [&self.ephemeral[..], &self.kem_ciphertext, &self.sealed.nonce, &self.sealed.ciphertext].concat()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, HardwareError> {
        if bytes.len() < P256_LEN + CT_LEN + NONCE_LEN {
            return Err(HardwareError::InvalidInput);
        }
        let (ephemeral, rest) = bytes.split_at(P256_LEN);
        let (kem_ciphertext, rest) = rest.split_at(CT_LEN);
        let (nonce, ciphertext) = rest.split_at(NONCE_LEN);
        Ok(Self {
            ephemeral: ephemeral.try_into().expect("65 bytes"),
            kem_ciphertext: kem_ciphertext.to_vec(),
            sealed: Sealed { nonce: nonce.try_into().expect("24 bytes"), ciphertext: ciphertext.to_vec() },
        })
    }
}

/// 2 つの共有値と、やり取りした公開の値の全てから、封印の鍵を導く。
fn kek(ecdh: &[u8], kem: &[u8], to: &HybridPublic, ephemeral: &[u8], kem_ciphertext: &[u8], aad: &[u8]) -> Zeroizing<[u8; 32]> {
    let ikm = Zeroizing::new(encoding::concat(&[ecdh, kem]));
    derive_key(&ikm, LABEL, &encoding::concat(&[&to.p256, &to.ml_kem, ephemeral, kem_ciphertext, aad]))
}

/// 宛先の公開鍵だけで封印する。
pub fn seal_to(to: &HybridPublic, aad: &[u8], plaintext: &[u8], rng: &mut (impl RngCore + CryptoRng)) -> Result<HybridSealed, HardwareError> {
    let (p256, ml_kem) = to.keys()?;
    let secret = EphemeralSecret::random(rng);
    let ephemeral: [u8; P256_LEN] =
        EncodedPoint::from(secret.public_key()).as_bytes().try_into().map_err(|_| HardwareError::Operation)?;
    let ecdh = secret.diffie_hellman(&p256);
    let mut m = B32::default();
    rng.fill_bytes(&mut m);
    let (kem_ciphertext, mut shared) = ml_kem.encapsulate_deterministic(&m);
    m.zeroize();
    let key = kek(ecdh.raw_secret_bytes(), &shared, to, &ephemeral, &kem_ciphertext, aad);
    shared.zeroize();
    let sealed = seal(&key, aad, plaintext, rng).map_err(|_| HardwareError::Operation)?;
    Ok(HybridSealed { ephemeral, kem_ciphertext: kem_ciphertext.to_vec(), sealed })
}

/// 受け取る側の鍵。中の ML-KEM の秘密鍵は封印してあるので、このまま保存してよい。
#[derive(Clone, Debug)]
pub struct HybridKeys {
    /// ECDH に使う主の鍵。使うときの条件（本人確認）はこの鍵が決める。
    pub main: KeyHandle,
    seed_key: KeyHandle,
    sealed_seed: DeviceSealed,
    public: HybridPublic,
}

impl HybridKeys {
    /// 既にある主の鍵に、ML-KEM の鍵を足す。本人確認は求めない。
    pub fn attach<P: HardwareKeyProvider>(provider: &P, main: KeyHandle, rng: &mut (impl RngCore + CryptoRng)) -> Result<Self, HardwareError> {
        if main.purpose() != KeyPurpose::KeyAgreement {
            return Err(HardwareError::WrongPurpose);
        }
        let p256: [u8; P256_LEN] = provider.public_key(&main)?.try_into().map_err(|_| HardwareError::InvalidInput)?;
        let mut seed = Seed::default();
        rng.fill_bytes(&mut seed);
        let ml_kem = Dk::from_seed(seed).encapsulation_key().to_bytes().to_vec();
        let seed_key = provider.generate(KeyPurpose::KeyAgreement, KeyProtection::DeviceOnly)?;
        let sealed_seed = seal_to_device(provider, &seed_key, &[], &encoding::concat(&[SEED_AAD, &ml_kem]), &seed, rng);
        seed.zeroize();
        Ok(Self { main, seed_key, sealed_seed: sealed_seed?, public: HybridPublic { p256, ml_kem } })
    }

    pub fn public(&self) -> &HybridPublic {
        &self.public
    }

    pub fn to_bytes(&self) -> Vec<u8> {
        encoding::concat(&[self.main.as_bytes(), self.seed_key.as_bytes(), &self.sealed_seed.to_bytes(), &self.public.to_bytes()])
    }

    pub fn from_bytes(mut bytes: &[u8]) -> Result<Self, HardwareError> {
        const BAD: HardwareError = HardwareError::InvalidInput;
        let mut take = || -> Result<&[u8], HardwareError> {
            let (len, rest) = bytes.split_first_chunk::<8>().ok_or(BAD)?;
            let len = usize::try_from(u64::from_le_bytes(*len)).map_err(|_| BAD)?;
            if rest.len() < len {
                return Err(BAD);
            }
            let (item, rest) = rest.split_at(len);
            bytes = rest;
            Ok(item)
        };
        let main = KeyHandle::from_bytes(KeyPurpose::KeyAgreement, take()?.to_vec());
        let seed_key = KeyHandle::from_bytes(KeyPurpose::KeyAgreement, take()?.to_vec());
        let sealed_seed = DeviceSealed::from_bytes(take()?)?;
        let public = HybridPublic::from_bytes(take()?)?;
        if !bytes.is_empty() {
            return Err(BAD);
        }
        Ok(Self { main, seed_key, sealed_seed, public })
    }

    /// 封印を開く。宛先が違う、`aad` が違う、壊れている、のどれでも同じ失敗になる。
    pub fn open<P: HardwareKeyProvider>(&self, provider: &P, aad: &[u8], sealed: &HybridSealed, reason: &str) -> Result<Zeroizing<Vec<u8>>, HardwareError> {
        let seed = open_on_device(provider, &self.seed_key, &[], &encoding::concat(&[SEED_AAD, &self.public.ml_kem]), &self.sealed_seed, reason)?;
        let mut seed: Seed = seed.as_slice().try_into().map_err(|_| HardwareError::Operation)?;
        debug_assert_eq!(seed.len(), SEED_LEN);
        let dk = Dk::from_seed(seed);
        seed.zeroize();
        let mut shared = dk.decapsulate(&sealed.kem_ciphertext.as_slice().try_into().map_err(|_| HardwareError::InvalidInput)?);
        // ここで主の鍵が本人確認を求める。
        let ecdh = provider.key_agreement(&self.main, &sealed.ephemeral, reason);
        let key = ecdh.map(|ecdh| kek(ecdh.as_slice(), &shared, &self.public, &sealed.ephemeral, &sealed.kem_ciphertext, aad));
        shared.zeroize();
        let key = key?;
        open(&key, aad, &sealed.sealed).map_err(|_| HardwareError::Operation)
    }
}

#[cfg(all(test, feature = "insecure-software-keys"))]
mod tests {
    use super::*;
    use crate::InsecureSoftwareKeys;
    use rand_core::OsRng;

    fn device() -> HybridKeys {
        let main = InsecureSoftwareKeys.generate(KeyPurpose::KeyAgreement, KeyProtection::DeviceOnly).unwrap();
        HybridKeys::attach(&InsecureSoftwareKeys, main, &mut OsRng).unwrap()
    }

    #[test]
    fn only_the_addressee_opens_it() {
        let (a, b) = (device(), device());
        // 鍵も封印も、保存・送信する形にしてから使う。
        let to = HybridPublic::from_bytes(&a.public().to_bytes()).unwrap();
        let sealed = seal_to(&to, b"ctx", b"vault key", &mut OsRng).unwrap();
        let sealed = HybridSealed::from_bytes(&sealed.to_bytes()).unwrap();
        let a = HybridKeys::from_bytes(&a.to_bytes()).unwrap();
        assert_eq!(&**a.open(&InsecureSoftwareKeys, b"ctx", &sealed, "t").unwrap(), b"vault key");
        assert!(a.open(&InsecureSoftwareKeys, b"other", &sealed, "t").is_err());
        assert!(b.open(&InsecureSoftwareKeys, b"ctx", &sealed, "t").is_err());
    }

    /// 片方の秘密鍵だけを手に入れても開けない。
    #[test]
    fn one_broken_algorithm_is_not_enough() {
        let (victim, thief) = (device(), device());
        let sealed = seal_to(victim.public(), b"ctx", b"vault key", &mut OsRng).unwrap();
        // P-256 を破った（主の鍵だけを持つ）。
        let p256_only = HybridKeys { main: victim.main.clone(), ..thief.clone() };
        let p256_only = HybridKeys { public: HybridPublic { p256: victim.public.p256, ml_kem: thief.public.ml_kem.clone() }, ..p256_only };
        assert!(p256_only.open(&InsecureSoftwareKeys, b"ctx", &sealed, "t").is_err());
        // ML-KEM を破った（種だけを持つ）。
        let kem_only = HybridKeys { main: thief.main.clone(), ..victim.clone() };
        assert!(kem_only.open(&InsecureSoftwareKeys, b"ctx", &sealed, "t").is_err());
    }

    #[test]
    fn any_changed_byte_is_refused() {
        let a = device();
        let bytes = seal_to(a.public(), b"ctx", b"k", &mut OsRng).unwrap().to_bytes();
        for at in [1, P256_LEN + 3, P256_LEN + CT_LEN + 1, bytes.len() - 1] {
            let mut bad = bytes.clone();
            bad[at] ^= 1;
            let opened = HybridSealed::from_bytes(&bad).and_then(|s| a.open(&InsecureSoftwareKeys, b"ctx", &s, "t"));
            assert!(opened.is_err(), "byte {at}");
        }
        assert!(HybridPublic::from_bytes(&[0; HybridPublic::LEN]).is_err());
        assert!(HybridSealed::from_bytes(&bytes[..100]).is_err());
    }
}
