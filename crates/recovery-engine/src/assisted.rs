//! 復旧鍵を組み立てない復旧。
//!
//! 復旧断片の 1 個を預かる相手（クラウド）は、断片を渡さず、「復旧の包み」（[`Capsule`]）1 つに
//! 対する計算結果だけを返す。復旧する端末は、手元の断片 1 個の計算結果と合成して包みを開く。
//! 復旧鍵は、クラウドにも、通信路にも、復旧する端末にも現れない。
//!
//! 包みの中身は、先に「外側の鍵」（[`OuterKey`]）で暗号化してある。外側の鍵はクラウドに渡さず、
//! クラウド以外の断片と一緒に置く。そのため、クラウドの持ち物を全て盗んでも、さらに断片を
//! もう 1 個手に入れても、将来の量子計算機で公開鍵暗号を解いても、外側の鍵がなければ開けない。
//!
//! 新しい暗号方式は使わない。閾値復号（`threshold::tpke`）と AEAD の組み合わせだけ。未監査。

use std::collections::BTreeMap;

use crypto_core::{derive_key, encoding, open, seal, Sealed, NONCE_LEN};
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use threshold::dkg::{GroupPublic, KeyShare};
use threshold::tpke::{self, Ciphertext, DecryptionShare};
use threshold::{ParticipantId, RistrettoPoint, Scalar, SchnorrProof};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{RecoveryError, RecoveryPublicKey, RecoveryShare};

const OUTER_PREFIX: &str = "nho1-";
const OUTER_LABEL: &str = "nohack/recovery-capsule/outer/v1";

/// 包みの外側の鍵（256 ビットの乱数）。**クラウドには決して渡さない。**
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct OuterKey([u8; 32]);

impl OuterKey {
    pub fn generate(rng: &mut (impl RngCore + CryptoRng)) -> Self {
        let mut key = [0u8; 32];
        rng.fill_bytes(&mut key);
        Self(key)
    }

    pub fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// 保存用。端末のハードウェア鍵か、端末間で暗号化される置き場所にだけ置くこと。
    pub fn expose(&self) -> &[u8; 32] {
        &self.0
    }
}

/// 外側の鍵を断片に添えて、1 つの文字列にする。クラウドに預ける断片には**添えないこと**。
///
/// 断片と外側の鍵を必ず同じ場所に置き、片方だけが古くなるのを防ぐ。
pub fn with_outer(share: &str, outer: &OuterKey) -> Zeroizing<String> {
    let mut text = Zeroizing::new(String::with_capacity(share.len() + 80));
    text.push_str(share);
    text.push(' ');
    text.push_str(OUTER_PREFIX);
    for byte in &outer.0 {
        for digit in [byte >> 4, byte & 15] {
            text.push(char::from_digit(u32::from(digit), 16).expect("a hex digit"));
        }
    }
    text
}

/// 保存した文字列を、断片と外側の鍵に分ける。外側の鍵がない（断片だけの）こともある。
pub fn split_outer(text: &str) -> (&str, Option<OuterKey>) {
    let mut parts = text.split_whitespace();
    let share = parts.next().unwrap_or_default();
    let outer = parts.next().and_then(|t| t.strip_prefix(OUTER_PREFIX)).filter(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit())).and_then(|h| {
        let mut key = OuterKey([0; 32]);
        for (i, byte) in key.0.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()?;
        }
        Some(key)
    });
    (share, outer)
}

fn key_share(share: &RecoveryShare) -> Result<KeyShare, RecoveryError> {
    let mut bytes = Zeroizing::new(u16::from(share.index).to_le_bytes().to_vec());
    bytes.extend_from_slice(share.value.as_bytes());
    KeyShare::from_bytes(&bytes).ok_or(RecoveryError::MalformedShare)
}

/// 断片ごとの検証鍵。公開してよい。断片を分けた直後に、全ての断片から作る。
pub fn group(public: &RecoveryPublicKey, shares: &[RecoveryShare], threshold: usize) -> Result<GroupPublic, RecoveryError> {
    // 断片が、この復旧公開鍵を分けたものであること。
    crate::reconstruct(shares, threshold, public)?;
    let mut verification_keys = BTreeMap::new();
    for share in shares {
        let id = ParticipantId::new(u16::from(share.index)).ok_or(RecoveryError::MalformedShare)?;
        if verification_keys.insert(id, RistrettoPoint::mul_base(&share.value)).is_some() {
            return Err(RecoveryError::InvalidParameters("duplicate share"));
        }
    }
    let mut group = GroupPublic { threshold, public_key: public.0, verification_keys, transcript: [0; 32] };
    group.transcript = Sha256::digest(encoding::concat(&[b"nohack/recovery-group/v1", &group.to_bytes()])).into();
    Ok(group)
}

fn label(vault_id: &str, epoch: u64) -> Vec<u8> {
    encoding::concat(&[b"nohack/recovery-capsule/v1", vault_id.as_bytes(), &epoch.to_le_bytes()])
}

/// 復旧の包み。クラウドに渡してよい。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Capsule {
    pub vault_id: String,
    /// 鍵の世代。復旧鍵を作り直すたびに進める。
    pub epoch: u64,
    envelope: Ciphertext,
}

impl Capsule {
    fn outer_aad(group: &GroupPublic, vault_id: &str, epoch: u64) -> Vec<u8> {
        // 公開情報を結び付ける。偽の公開情報を渡されたら、開くときに失敗する。
        encoding::concat(&[&label(vault_id, epoch), &group.to_bytes()])
    }

    /// 包みを作る。公開情報と外側の鍵だけでできる。
    pub fn seal(
        group: &GroupPublic,
        vault_id: &str,
        epoch: u64,
        outer: &OuterKey,
        payload: &[u8],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self, RecoveryError> {
        let aad = Self::outer_aad(group, vault_id, epoch);
        let inner = seal(&derive_key(&outer.0, OUTER_LABEL, &aad), &aad, payload, rng)
            .map_err(|_| RecoveryError::InvalidParameters("seal failed"))?;
        let inner = [&inner.nonce[..], &inner.ciphertext].concat();
        let envelope = tpke::encrypt(&group.public_key, &label(vault_id, epoch), &inner, rng)?;
        Ok(Self { vault_id: vault_id.to_owned(), epoch, envelope })
    }

    pub fn envelope_bytes(&self) -> Vec<u8> {
        self.envelope.to_bytes()
    }

    pub fn from_parts(vault_id: &str, epoch: u64, envelope: &[u8]) -> Result<Self, RecoveryError> {
        Ok(Self { vault_id: vault_id.to_owned(), epoch, envelope: Ciphertext::from_bytes(envelope)? })
    }

    /// 断片 1 個分の計算をする。クラウドも、復旧する端末も、これを使う。
    ///
    /// 結果には、断片を正しく使った証明が付く。結果から断片は分からない。
    pub fn assist(&self, share: &RecoveryShare, rng: &mut (impl RngCore + CryptoRng)) -> Result<Assist, RecoveryError> {
        let made = tpke::partial_decrypt(&key_share(share)?, &self.envelope, &label(&self.vault_id, self.epoch), rng)?;
        Ok(Assist(made))
    }

    /// 閾値数の計算結果と外側の鍵で開く。嘘の計算結果があれば、合成する前に断る。
    pub fn open(&self, group: &GroupPublic, outer: &OuterKey, assists: &[Assist]) -> Result<Zeroizing<Vec<u8>>, RecoveryError> {
        let shares: Vec<DecryptionShare> = assists.iter().map(|a| a.0.clone()).collect();
        let inner = tpke::combine(group, &self.envelope, &label(&self.vault_id, self.epoch), &shares)?;
        let (nonce, ciphertext) = inner.split_first_chunk::<NONCE_LEN>().ok_or(RecoveryError::WrongKey)?;
        let aad = Self::outer_aad(group, &self.vault_id, self.epoch);
        let sealed = Sealed { nonce: *nonce, ciphertext: ciphertext.to_vec() };
        open(&derive_key(&outer.0, OUTER_LABEL, &aad), &aad, &sealed).map_err(|_| RecoveryError::WrongKey)
    }
}

/// 断片 1 個分の計算結果と、その証明。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Assist(DecryptionShare);

impl Assist {
    pub fn to_bytes(&self) -> Vec<u8> {
        self.0.to_bytes()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        DecryptionShare::from_bytes(bytes).map(Self)
    }
}

/// 断片を今も持っていることの証明（64 バイト）。`challenge` は、確かめる側が毎回新しく選ぶ乱数。
pub fn prove_holding(share: &RecoveryShare, challenge: &[u8; 32], rng: &mut (impl RngCore + CryptoRng)) -> Result<[u8; 64], RecoveryError> {
    let proof = tpke::prove_holding(&key_share(share)?, challenge, rng);
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(proof.c.as_bytes());
    out[32..].copy_from_slice(proof.z.as_bytes());
    Ok(out)
}

pub fn verify_holding(group: &GroupPublic, index: u8, challenge: &[u8; 32], proof: &[u8; 64]) -> bool {
    let scalar = |bytes: &[u8]| Option::<Scalar>::from(Scalar::from_canonical_bytes(bytes.try_into().expect("32 bytes")));
    let (Some(id), Some(c), Some(z)) = (ParticipantId::new(u16::from(index)), scalar(&proof[..32]), scalar(&proof[32..])) else {
        return false;
    };
    tpke::verify_holding(group, id, challenge, &SchnorrProof { c, z })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RecoverySecret;
    use rand_core::OsRng;

    const PAYLOAD: &[u8] = b"vault key and backup key";

    struct Setup {
        shares: Vec<RecoveryShare>,
        group: GroupPublic,
        outer: OuterKey,
        capsule: Capsule,
    }

    fn setup() -> Setup {
        let (secret, public) = RecoverySecret::generate(&mut OsRng);
        let shares = secret.split(2, 3, &mut OsRng).unwrap();
        let group = group(&public, &shares, 2).unwrap();
        let outer = OuterKey::generate(&mut OsRng);
        let capsule = Capsule::seal(&group, "v1", 1, &outer, PAYLOAD, &mut OsRng).unwrap();
        Setup { shares, group, outer, capsule }
    }

    #[test]
    fn any_two_holders_recover_without_building_the_key() {
        let s = setup();
        for (a, b) in [(0, 1), (0, 2), (1, 2)] {
            // 計算結果も包みも、通信で運ぶ形にしてから使う。
            let capsule = Capsule::from_parts("v1", 1, &s.capsule.envelope_bytes()).unwrap();
            let assists: Vec<_> = [a, b]
                .iter()
                .map(|&i| Assist::from_bytes(&capsule.assist(&s.shares[i], &mut OsRng).unwrap().to_bytes()).unwrap())
                .collect();
            assert_eq!(&**capsule.open(&s.group, &s.outer, &assists).unwrap(), PAYLOAD);
        }
    }

    /// クラウドを乗っ取った者は、断片 1 個・公開情報・包みを持ち、計算を何度でもできる。
    #[test]
    fn everything_the_cloud_has_is_not_enough() {
        let s = setup();
        let cloud: Vec<_> = (0..5).map(|_| s.capsule.assist(&s.shares[1], &mut OsRng).unwrap()).collect();
        let guess = OuterKey::generate(&mut OsRng);
        assert!(matches!(s.capsule.open(&s.group, &guess, &cloud), Err(RecoveryError::Threshold(_))));
        // 外側の鍵まで漏れても、断片が 1 個では開けない。
        assert!(matches!(s.capsule.open(&s.group, &s.outer, &cloud), Err(RecoveryError::Threshold(_))));
    }

    #[test]
    fn even_two_shares_do_not_open_it_without_the_outer_key() {
        let s = setup();
        let both: Vec<_> = s.shares[..2].iter().map(|x| s.capsule.assist(x, &mut OsRng).unwrap()).collect();
        assert_eq!(s.capsule.open(&s.group, &OuterKey::generate(&mut OsRng), &both).unwrap_err(), RecoveryError::WrongKey);
        // 公開鍵暗号を解かれて復旧鍵そのものが知られた場合も、出てくるのは外側の暗号文まで。
        let public = RecoveryPublicKey(s.group.public_key);
        let secret = crate::reconstruct(&s.shares, 2, &public).unwrap();
        let inner = secret.unwrap_dek(&s.capsule.envelope, &label("v1", 1)).unwrap();
        assert!(!inner.windows(PAYLOAD.len()).any(|w| w == PAYLOAD));
    }

    #[test]
    fn the_outer_key_travels_with_the_share() {
        let s = setup();
        let share = s.shares[0].encode();
        let text = with_outer(&share, &s.outer);
        let (back, outer) = split_outer(&text);
        assert_eq!((back, outer.unwrap().expose()), (share.as_str(), s.outer.expose()));
        assert!(split_outer(&share).1.is_none() && split_outer("").1.is_none());
        assert!(split_outer("a nho1-zz").1.is_none() && split_outer(&format!("a nho1-{}", "+f".repeat(32))).1.is_none());
    }

    #[test]
    fn a_lying_cloud_is_caught() {
        let s = setup();
        let mine = s.capsule.assist(&s.shares[0], &mut OsRng).unwrap();
        // 別の Vault の断片で計算した結果。
        let other = setup();
        let lie = s.capsule.assist(&other.shares[1], &mut OsRng).unwrap();
        assert_eq!(
            s.capsule.open(&s.group, &s.outer, &[mine.clone(), lie]).unwrap_err(),
            RecoveryError::Threshold(threshold::ThresholdError::InvalidDecryptionShare(2))
        );
        // 別の包みに対する正しい結果の使い回し。
        let newer = Capsule::seal(&s.group, "v1", 2, &s.outer, PAYLOAD, &mut OsRng).unwrap();
        let stale = newer.assist(&s.shares[1], &mut OsRng).unwrap();
        assert!(s.capsule.open(&s.group, &s.outer, &[mine, stale]).is_err());
    }

    /// 偽の公開情報と、それに合う偽の包みを丸ごと渡されても、偽の Vault 鍵を受け取らない。
    #[test]
    fn a_forged_group_and_capsule_are_refused() {
        let (real, fake) = (setup(), setup());
        let assists: Vec<_> = fake.shares[..2].iter().map(|x| fake.capsule.assist(x, &mut OsRng).unwrap()).collect();
        assert_eq!(fake.capsule.open(&fake.group, &real.outer, &assists).unwrap_err(), RecoveryError::WrongKey);
    }

    #[test]
    fn holding_a_share_is_proved_for_a_fresh_challenge_only() {
        let s = setup();
        let (first, second) = ([1u8; 32], [2u8; 32]);
        let proof = prove_holding(&s.shares[1], &first, &mut OsRng).unwrap();
        assert!(verify_holding(&s.group, 2, &first, &proof));
        assert!(!verify_holding(&s.group, 2, &second, &proof), "an old proof must not be reusable");
        assert!(!verify_holding(&s.group, 1, &first, &proof), "it speaks for one share only");
        assert!(!verify_holding(&s.group, 9, &first, &proof));
        assert!(!verify_holding(&s.group, 2, &first, &[0xff; 64]));
    }

    #[test]
    fn shares_of_another_key_make_no_group() {
        let (a, b) = (setup(), setup());
        assert!(group(&RecoveryPublicKey(a.group.public_key), &b.shares, 2).is_err());
        let twice = [a.shares[0].clone(), a.shares[1].clone(), a.shares[1].clone()];
        assert!(group(&RecoveryPublicKey(a.group.public_key), &twice, 2).is_err());
    }
}
