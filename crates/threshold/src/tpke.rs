//! ラベル付き閾値公開鍵復号（TDH2 型、Shoup–Gennaro の構成に基づく）。
//!
//! 暗号化は公開鍵だけでできる。復号は閾値数の端末がそれぞれ復号シェアを出し、
//! 要求した端末が合成する。秘密鍵はどこにも復元されない。
//!
//! - 暗号文には「`u` と `ū` が同じ乱数で作られた」ことの証明が付く。これがないと、
//!   攻撃者が他人の暗号文を加工して端末に復号させ、元の中身を探れてしまう。
//! - ラベルは暗号文に結び付く。端末は復号シェアを出す前に、ラベルが指す項目について
//!   要求者が認可されているかを判断できる（設計書 §4 の項目別認可）。
//! - 復号シェアにも正当性の証明が付き、壊れたシェアを出した端末を特定できる。
//!
//! 中身（DEK）は共有値から HKDF で導いた鍵で AEAD 暗号化する。

use std::collections::BTreeSet;

use crypto_core::{derive_key, encoding, open, seal, Sealed};
use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::dkg::{GroupPublic, KeyShare};
use crate::dleq::{self, DleqProof, SchnorrProof};
use crate::shamir::lagrange_at_zero;
use crate::{ParticipantId, ThresholdError};

const CT_DOMAIN: &str = "nohack/tpke/ciphertext/v1";
const SHARE_DOMAIN: &str = "nohack/tpke/share/v1";
const HOLDING_DOMAIN: &str = "nohack/tpke/holding/v1";
const KEM_LABEL: &str = "nohack/tpke/kem/v1";

/// 暗号文の正当性証明に使う第 2 の生成元。離散対数が誰にも分からないようハッシュから作る。
fn second_generator() -> RistrettoPoint {
    RistrettoPoint::hash_from_bytes::<Sha512>(b"nohack/tpke/second-generator/v1")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ciphertext {
    pub u: RistrettoPoint,
    pub u_bar: RistrettoPoint,
    pub proof: DleqProof,
    pub sealed: Sealed,
}

/// 保存形式の版。
const FORMAT_V1: u8 = 1;
/// 版 1 + 点 2 個 + スカラー 2 個 + Nonce。
const HEADER_LEN: usize = 1 + 32 * 4 + crypto_core::NONCE_LEN;

impl Ciphertext {
    /// 保存・送信用のバイト列。
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.sealed.ciphertext.len());
        out.push(FORMAT_V1);
        out.extend_from_slice(self.u.compress().as_bytes());
        out.extend_from_slice(self.u_bar.compress().as_bytes());
        out.extend_from_slice(self.proof.c.as_bytes());
        out.extend_from_slice(self.proof.z.as_bytes());
        out.extend_from_slice(&self.sealed.nonce);
        out.extend_from_slice(&self.sealed.ciphertext);
        out
    }

    /// 形式だけを確かめて読み込む。正当性は復号時に [`verify_ciphertext`] が確かめる。
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, ThresholdError> {
        use curve25519_dalek::ristretto::CompressedRistretto;
        if bytes.len() < HEADER_LEN || bytes[0] != FORMAT_V1 {
            return Err(ThresholdError::InvalidCiphertext);
        }
        let chunk = |i: usize| -> [u8; 32] { bytes[1 + 32 * i..33 + 32 * i].try_into().expect("32 bytes") };
        let point = |i| CompressedRistretto(chunk(i)).decompress().ok_or(ThresholdError::InvalidCiphertext);
        let scalar = |i| Option::<Scalar>::from(Scalar::from_canonical_bytes(chunk(i))).ok_or(ThresholdError::InvalidCiphertext);
        Ok(Self {
            u: point(0)?,
            u_bar: point(1)?,
            proof: DleqProof { c: scalar(2)?, z: scalar(3)? },
            sealed: Sealed {
                nonce: bytes[129..HEADER_LEN].try_into().expect("nonce"),
                ciphertext: bytes[HEADER_LEN..].to_vec(),
            },
        })
    }

    /// 証明の対象になる値。ラベルと AEAD 暗号文を証明に結び付ける。
    fn proof_context(label: &[u8], sealed: &Sealed) -> Vec<u8> {
        encoding::concat(&[label, &sealed.nonce, &sealed.ciphertext])
    }

    /// 暗号文全体の識別子。復号シェアをこの暗号文に結び付ける。
    fn digest(&self, label: &[u8]) -> [u8; 64] {
        let mut h = Sha512::new();
        h.update(encoding::concat(&[
            b"nohack/tpke/ct-digest/v1",
            label,
            self.u.compress().as_bytes(),
            self.u_bar.compress().as_bytes(),
            self.proof.c.as_bytes(),
            self.proof.z.as_bytes(),
            &self.sealed.nonce,
            &self.sealed.ciphertext,
        ]));
        h.finalize().into()
    }
}

fn kem_key(shared: &RistrettoPoint, public_key: &RistrettoPoint, u: &RistrettoPoint, label: &[u8]) -> Zeroizing<[u8; 32]> {
    let context = encoding::concat(&[public_key.compress().as_bytes(), u.compress().as_bytes(), label]);
    let mut ikm = shared.compress().to_bytes();
    let key = derive_key(&ikm, KEM_LABEL, &context);
    ikm.zeroize();
    key
}

/// `public_key` 宛てに `payload` を暗号化する。`label` は復号時に同じ値が必要。
pub fn encrypt(
    public_key: &RistrettoPoint,
    label: &[u8],
    payload: &[u8],
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Ciphertext, ThresholdError> {
    if *public_key == RistrettoPoint::identity() {
        return Err(ThresholdError::InvalidParameters("public key is the identity"));
    }
    let g_bar = second_generator();
    let mut r = Scalar::random(rng);
    let u = RistrettoPoint::mul_base(&r);
    let u_bar = r * g_bar;
    let key = kem_key(&(r * public_key), public_key, &u, label);
    let sealed = seal(&key, label, payload, rng).map_err(|_| ThresholdError::InvalidParameters("seal failed"))?;
    let proof = dleq::prove(
        CT_DOMAIN,
        &Ciphertext::proof_context(label, &sealed),
        &curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT,
        &u,
        &g_bar,
        &u_bar,
        &r,
        rng,
    );
    r.zeroize();
    Ok(Ciphertext { u, u_bar, proof, sealed })
}

/// 暗号文が正しく作られ、このラベルに結び付いていることを確かめる。
pub fn verify_ciphertext(ct: &Ciphertext, label: &[u8]) -> Result<(), ThresholdError> {
    let ok = ct.u != RistrettoPoint::identity()
        && dleq::verify(
            CT_DOMAIN,
            &Ciphertext::proof_context(label, &ct.sealed),
            &curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT,
            &ct.u,
            &second_generator(),
            &ct.u_bar,
            &ct.proof,
        );
    ok.then_some(()).ok_or(ThresholdError::InvalidCiphertext)
}

/// 端末 1 台が出す復号シェア。閾値数そろうまで中身は得られない。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DecryptionShare {
    pub id: ParticipantId,
    pub value: RistrettoPoint,
    pub proof: DleqProof,
}

impl DecryptionShare {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(98);
        out.extend_from_slice(&self.id.get().to_le_bytes());
        out.extend_from_slice(self.value.compress().as_bytes());
        out.extend_from_slice(self.proof.c.as_bytes());
        out.extend_from_slice(self.proof.z.as_bytes());
        out
    }

    /// 形式だけを確かめて読み込む。正当性は [`verify_share`] / [`combine`] が確かめる。
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        use curve25519_dalek::ristretto::CompressedRistretto;
        if bytes.len() != 98 {
            return None;
        }
        let chunk = |i: usize| -> [u8; 32] { bytes[2 + 32 * i..34 + 32 * i].try_into().expect("32 bytes") };
        let scalar = |i| Option::<Scalar>::from(Scalar::from_canonical_bytes(chunk(i)));
        Some(Self {
            id: ParticipantId::new(u16::from_le_bytes([bytes[0], bytes[1]]))?,
            value: CompressedRistretto(chunk(0)).decompress()?,
            proof: DleqProof { c: scalar(1)?, z: scalar(2)? },
        })
    }
}

fn share_context(ct: &Ciphertext, label: &[u8], id: ParticipantId) -> Vec<u8> {
    encoding::concat(&[&ct.digest(label), &id.get().to_le_bytes()])
}

/// 自分の鍵断片で復号シェアを作る。
///
/// 呼ぶ前に、`label` が指す項目について要求者が認可されているかを呼び出し側で判断すること。
/// 正当性証明のない暗号文には応じない。
pub fn partial_decrypt(
    key_share: &KeyShare,
    ct: &Ciphertext,
    label: &[u8],
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<DecryptionShare, ThresholdError> {
    verify_ciphertext(ct, label)?;
    let value = key_share.secret * ct.u;
    let proof = dleq::prove(
        SHARE_DOMAIN,
        &share_context(ct, label, key_share.id),
        &curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT,
        &RistrettoPoint::mul_base(&key_share.secret),
        &ct.u,
        &value,
        &key_share.secret,
        rng,
    );
    Ok(DecryptionShare { id: key_share.id, value, proof })
}

/// 復号シェアが、公開されている検証鍵に対応する鍵断片で作られたことを確かめる。
pub fn verify_share(
    group: &GroupPublic,
    ct: &Ciphertext,
    label: &[u8],
    share: &DecryptionShare,
) -> Result<(), ThresholdError> {
    let ok = group.verification_keys.get(&share.id).is_some_and(|vk| {
        dleq::verify(
            SHARE_DOMAIN,
            &share_context(ct, label, share.id),
            &curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT,
            vk,
            &ct.u,
            &share.value,
            &share.proof,
        )
    });
    ok.then_some(()).ok_or(ThresholdError::InvalidDecryptionShare(share.id.get()))
}

/// 閾値数の復号シェアを合成して中身を取り出す。不正なシェアが混じっていれば誰のものかを返す。
pub fn combine(
    group: &GroupPublic,
    ct: &Ciphertext,
    label: &[u8],
    shares: &[DecryptionShare],
) -> Result<Zeroizing<Vec<u8>>, ThresholdError> {
    verify_ciphertext(ct, label)?;
    let mut seen = BTreeSet::new();
    let mut valid = Vec::new();
    for share in shares {
        verify_share(group, ct, label, share)?;
        if seen.insert(share.id) {
            valid.push(share);
        }
    }
    if valid.len() < group.threshold {
        return Err(ThresholdError::NotEnoughShares { needed: group.threshold, got: valid.len() });
    }
    valid.truncate(group.threshold);
    let ids: Vec<ParticipantId> = valid.iter().map(|s| s.id).collect();
    let mut shared = RistrettoPoint::identity();
    for share in &valid {
        shared += lagrange_at_zero(&ids, share.id)? * share.value;
    }
    let key = kem_key(&shared, &group.public_key, &ct.u, label);
    open(&key, label, &ct.sealed).map_err(|_| ThresholdError::Decrypt)
}

/// 鍵断片を今も持っていることの証明。断片の中身は明かさない。
///
/// `context` には、確かめる側が毎回新しく選んだ値を入れること（前の証明の使い回しを防ぐ）。
pub fn prove_holding(key_share: &KeyShare, context: &[u8], rng: &mut (impl RngCore + CryptoRng)) -> SchnorrProof {
    let public = RistrettoPoint::mul_base(&key_share.secret);
    dleq::schnorr_prove(HOLDING_DOMAIN, &holding_context(key_share.id, context), &public, &key_share.secret, rng)
}

/// [`prove_holding`] の証明が、検証鍵に対応する断片で、この `context` のために作られたことを確かめる。
pub fn verify_holding(group: &GroupPublic, id: ParticipantId, context: &[u8], proof: &SchnorrProof) -> bool {
    group
        .verification_keys
        .get(&id)
        .is_some_and(|vk| dleq::schnorr_verify(HOLDING_DOMAIN, &holding_context(id, context), vk, proof))
}

fn holding_context(id: ParticipantId, context: &[u8]) -> Vec<u8> {
    encoding::concat(&[&id.get().to_le_bytes(), context])
}

/// 秘密鍵を 1 か所に持つ場合の復号。復旧鍵の経路（設計書 §9）で使う。
pub fn decrypt_with_secret(
    secret: &Scalar,
    ct: &Ciphertext,
    label: &[u8],
) -> Result<Zeroizing<Vec<u8>>, ThresholdError> {
    verify_ciphertext(ct, label)?;
    let public_key = RistrettoPoint::mul_base(secret);
    let key = kem_key(&(secret * ct.u), &public_key, &ct.u, label);
    open(&key, label, &ct.sealed).map_err(|_| ThresholdError::Decrypt)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dkg::tests::{ids, run};
    use rand_core::OsRng;

    const LABEL: &[u8] = b"vault-1/rec-1/epoch-1";

    #[test]
    fn any_two_of_three_decrypt() {
        let (shares, group) = run(b"s", 2, &ids(&[1, 2, 3]));
        let ct = encrypt(&group.public_key, LABEL, b"dek-bytes", &mut OsRng).unwrap();
        for pair in [[0, 1], [0, 2], [1, 2]] {
            let ds: Vec<_> = pair
                .iter()
                .map(|&i| partial_decrypt(&shares[i], &ct, LABEL, &mut OsRng).unwrap())
                .collect();
            assert_eq!(&**combine(&group, &ct, LABEL, &ds).unwrap(), b"dek-bytes");
        }
    }

    #[test]
    fn one_share_is_not_enough_even_if_repeated() {
        let (shares, group) = run(b"s", 2, &ids(&[1, 2, 3]));
        let ct = encrypt(&group.public_key, LABEL, b"dek", &mut OsRng).unwrap();
        let d = partial_decrypt(&shares[0], &ct, LABEL, &mut OsRng).unwrap();
        let again = partial_decrypt(&shares[0], &ct, LABEL, &mut OsRng).unwrap();
        assert_eq!(
            combine(&group, &ct, LABEL, &[d, again]),
            Err(ThresholdError::NotEnoughShares { needed: 2, got: 1 })
        );
    }

    #[test]
    fn label_is_bound_to_the_ciphertext() {
        let (shares, group) = run(b"s", 2, &ids(&[1, 2, 3]));
        let ct = encrypt(&group.public_key, LABEL, b"dek", &mut OsRng).unwrap();
        assert_eq!(
            partial_decrypt(&shares[0], &ct, b"vault-1/rec-2/epoch-1", &mut OsRng),
            Err(ThresholdError::InvalidCiphertext)
        );
    }

    #[test]
    fn mauled_ciphertexts_are_refused_before_any_share_is_made() {
        let (shares, group) = run(b"s", 2, &ids(&[1, 2, 3]));
        let ct = encrypt(&group.public_key, LABEL, b"dek", &mut OsRng).unwrap();

        let mut flipped = ct.clone();
        flipped.sealed.ciphertext[0] ^= 1;
        let mut shifted = ct.clone();
        shifted.u += curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
        let mut rerandomized = ct.clone();
        let s = Scalar::random(&mut OsRng);
        rerandomized.u = s * ct.u;
        rerandomized.u_bar = s * ct.u_bar;

        for bad in [flipped, shifted, rerandomized] {
            assert_eq!(
                partial_decrypt(&shares[0], &bad, LABEL, &mut OsRng),
                Err(ThresholdError::InvalidCiphertext)
            );
        }
    }

    #[test]
    fn bad_decryption_share_is_attributed() {
        let (shares, group) = run(b"s", 2, &ids(&[1, 2, 3]));
        let ct = encrypt(&group.public_key, LABEL, b"dek", &mut OsRng).unwrap();
        let good = partial_decrypt(&shares[0], &ct, LABEL, &mut OsRng).unwrap();
        let mut bad = partial_decrypt(&shares[1], &ct, LABEL, &mut OsRng).unwrap();
        bad.value += curve25519_dalek::constants::RISTRETTO_BASEPOINT_POINT;
        assert_eq!(
            combine(&group, &ct, LABEL, &[good, bad]),
            Err(ThresholdError::InvalidDecryptionShare(2))
        );
    }

    #[test]
    fn share_for_one_ciphertext_does_not_verify_for_another() {
        let (shares, group) = run(b"s", 2, &ids(&[1, 2, 3]));
        let a = encrypt(&group.public_key, LABEL, b"a", &mut OsRng).unwrap();
        let b = encrypt(&group.public_key, LABEL, b"b", &mut OsRng).unwrap();
        let for_a = partial_decrypt(&shares[0], &a, LABEL, &mut OsRng).unwrap();
        assert!(verify_share(&group, &b, LABEL, &for_a).is_err());
    }

    #[test]
    fn shares_from_another_key_epoch_are_rejected() {
        let (old_shares, _old) = run(b"epoch-1", 2, &ids(&[1, 2, 3]));
        let (new_shares, new) = run(b"epoch-2", 2, &ids(&[1, 2, 3]));
        let ct = encrypt(&new.public_key, LABEL, b"dek", &mut OsRng).unwrap();
        let good = partial_decrypt(&new_shares[0], &ct, LABEL, &mut OsRng).unwrap();
        let stale = partial_decrypt(&old_shares[1], &ct, LABEL, &mut OsRng).unwrap();
        assert_eq!(
            combine(&new, &ct, LABEL, &[good, stale]),
            Err(ThresholdError::InvalidDecryptionShare(2))
        );
    }

    #[test]
    fn byte_form_round_trips_and_rejects_garbage() {
        let sk = Scalar::random(&mut OsRng);
        let ct = encrypt(&RistrettoPoint::mul_base(&sk), LABEL, b"dek", &mut OsRng).unwrap();
        let bytes = ct.to_bytes();
        assert_eq!(Ciphertext::from_bytes(&bytes).unwrap(), ct);
        assert!(Ciphertext::from_bytes(&bytes[..100]).is_err());
        let mut wrong_version = bytes.clone();
        wrong_version[0] = 2;
        assert!(Ciphertext::from_bytes(&wrong_version).is_err());
        let mut bad_scalar = bytes.clone();
        bad_scalar[65..97].fill(0xff);
        assert!(Ciphertext::from_bytes(&bad_scalar).is_err());
        // 形式は通るが中身を書き換えたものは、復号時の検証で落ちる
        let mut flipped = bytes;
        *flipped.last_mut().unwrap() ^= 1;
        let parsed = Ciphertext::from_bytes(&flipped).unwrap();
        assert_eq!(decrypt_with_secret(&sk, &parsed, LABEL), Err(ThresholdError::InvalidCiphertext));
    }

    #[test]
    fn single_key_path_round_trips() {
        let sk = Scalar::random(&mut OsRng);
        let pk = RistrettoPoint::mul_base(&sk);
        let ct = encrypt(&pk, LABEL, b"dek", &mut OsRng).unwrap();
        assert_eq!(&**decrypt_with_secret(&sk, &ct, LABEL).unwrap(), b"dek");
        let other = Scalar::random(&mut OsRng);
        assert_eq!(decrypt_with_secret(&other, &ct, LABEL), Err(ThresholdError::Decrypt));
    }
}
