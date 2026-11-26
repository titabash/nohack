//! 分散鍵生成（DKG）。
//!
//! 参加者全員が Feldman VSS のディーラーになり、各自の多項式の和を共有鍵にする
//! （Pedersen 型 / joint-Feldman）。各ディーラーは定数項の所持証明を付け、
//! 他人の公開値に依存した値を出す攻撃（rogue-key）を防ぐ。
//!
//! 流れ:
//! 1. 各参加者が [`deal`] を呼ぶ。[`DealerBroadcast`] を全員に同報し、
//!    [`DealerShare`] を宛先ごとに**暗号化・認証された経路**で送る。
//! 2. 各参加者が [`finalize`] で全員分を検証し、自分の [`KeyShare`] と [`GroupPublic`] を得る。
//! 3. 全員の `GroupPublic::transcript` が一致することを確認してから鍵を使い始める。
//!
//! PoC の限界: 不正なディーラーを見つけたら中断するだけで、苦情処理と除外のラウンドはない。
//! 同報の一貫性は transcript の照合に任せている。joint-Feldman は最後に公開する参加者が
//! 公開鍵の分布を偏らせられることが知られている（秘密鍵の漏洩にはつながらない）。

use std::collections::{BTreeMap, BTreeSet};

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use curve25519_dalek::traits::Identity;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::dleq::{schnorr_prove, schnorr_verify, SchnorrProof};
use crate::shamir::Polynomial;
use crate::{ParticipantId, ThresholdError};

const POP_DOMAIN: &str = "nohack/dkg/pop/v1";

/// 全員に同報する値。係数へのコミットメントと定数項の所持証明。
#[derive(Clone, Debug)]
pub struct DealerBroadcast {
    pub dealer: ParticipantId,
    pub commitments: Vec<RistrettoPoint>,
    pub proof_of_possession: SchnorrProof,
}

impl DealerBroadcast {
    /// 送信用のバイト列。
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(4 + 32 * (self.commitments.len() + 2));
        out.extend_from_slice(&self.dealer.get().to_le_bytes());
        out.extend_from_slice(&(self.commitments.len() as u16).to_le_bytes());
        for c in &self.commitments {
            out.extend_from_slice(c.compress().as_bytes());
        }
        out.extend_from_slice(self.proof_of_possession.c.as_bytes());
        out.extend_from_slice(self.proof_of_possession.z.as_bytes());
        out
    }

    /// 形式だけを確かめて読み込む。中身の正当性は [`finalize`] が確かめる。
    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        use curve25519_dalek::ristretto::CompressedRistretto;
        let dealer = ParticipantId::new(u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?))?;
        let count = usize::from(u16::from_le_bytes(bytes.get(2..4)?.try_into().ok()?));
        if bytes.len() != 4 + 32 * (count + 2) {
            return None;
        }
        let chunk = |i: usize| -> [u8; 32] { bytes[4 + 32 * i..36 + 32 * i].try_into().expect("32 bytes") };
        let scalar = |i| Option::<Scalar>::from(Scalar::from_canonical_bytes(chunk(i)));
        let commitments = (0..count).map(|i| CompressedRistretto(chunk(i)).decompress()).collect::<Option<Vec<_>>>()?;
        Some(Self { dealer, commitments, proof_of_possession: SchnorrProof { c: scalar(count)?, z: scalar(count + 1)? } })
    }
}

/// 宛先 1 人にだけ渡す秘密の値。平文で送ってはならない。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct DealerShare {
    #[zeroize(skip)]
    pub dealer: ParticipantId,
    #[zeroize(skip)]
    pub recipient: ParticipantId,
    pub value: Scalar,
}

impl DealerShare {
    /// 宛先に渡す値。必ず宛先の鍵で暗号化してから送ること。
    pub fn value_bytes(&self) -> zeroize::Zeroizing<[u8; 32]> {
        zeroize::Zeroizing::new(self.value.to_bytes())
    }

    pub fn from_parts(dealer: ParticipantId, recipient: ParticipantId, value: &[u8]) -> Option<Self> {
        let value = Option::<Scalar>::from(Scalar::from_canonical_bytes(value.try_into().ok()?))?;
        Some(Self { dealer, recipient, value })
    }
}

/// 端末が保持する鍵断片。これ単体では何も復号できない。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct KeyShare {
    #[zeroize(skip)]
    pub id: ParticipantId,
    pub(crate) secret: Scalar,
}

/// 全員が共有する公開情報。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GroupPublic {
    pub threshold: usize,
    pub public_key: RistrettoPoint,
    /// 各参加者の鍵断片に対応する公開値。復号シェアの検証に使う。
    pub verification_keys: BTreeMap<ParticipantId, RistrettoPoint>,
    /// DKG 全体のハッシュ。全員で一致を確認する。
    pub transcript: [u8; 32],
}

impl KeyShare {
    /// 保存用のバイト列。必ずハードウェア鍵で封印してから保存すること。
    pub fn to_bytes(&self) -> zeroize::Zeroizing<Vec<u8>> {
        let mut out = self.id.get().to_le_bytes().to_vec();
        out.extend_from_slice(self.secret.as_bytes());
        zeroize::Zeroizing::new(out)
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        let id = ParticipantId::new(u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?))?;
        let secret = Option::<Scalar>::from(Scalar::from_canonical_bytes(bytes.get(2..)?.try_into().ok()?))?;
        Some(Self { id, secret })
    }
}

impl GroupPublic {
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut out = (self.threshold as u16).to_le_bytes().to_vec();
        out.extend_from_slice(self.public_key.compress().as_bytes());
        out.extend_from_slice(&self.transcript);
        out.extend_from_slice(&(self.verification_keys.len() as u16).to_le_bytes());
        for (id, vk) in &self.verification_keys {
            out.extend_from_slice(&id.get().to_le_bytes());
            out.extend_from_slice(vk.compress().as_bytes());
        }
        out
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        use curve25519_dalek::ristretto::CompressedRistretto;
        let point = |b: &[u8]| CompressedRistretto::from_slice(b).ok()?.decompress();
        let threshold = usize::from(u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?));
        let public_key = point(bytes.get(2..34)?)?;
        let transcript: [u8; 32] = bytes.get(34..66)?.try_into().ok()?;
        let count = usize::from(u16::from_le_bytes(bytes.get(66..68)?.try_into().ok()?));
        let rest = bytes.get(68..)?;
        if rest.len() != count * 34 {
            return None;
        }
        let mut verification_keys = BTreeMap::new();
        for entry in rest.chunks_exact(34) {
            let id = ParticipantId::new(u16::from_le_bytes([entry[0], entry[1]]))?;
            verification_keys.insert(id, point(&entry[2..])?);
        }
        (verification_keys.len() == count).then_some(Self { threshold, public_key, verification_keys, transcript })
    }
}

fn check_parameters(threshold: usize, participants: &[ParticipantId]) -> Result<(), ThresholdError> {
    let unique: BTreeSet<_> = participants.iter().collect();
    if unique.len() != participants.len() {
        return Err(ThresholdError::InvalidParameters("duplicate participant"));
    }
    if threshold < 2 || threshold > participants.len() {
        return Err(ThresholdError::InvalidParameters("threshold must satisfy 2 <= t <= n"));
    }
    Ok(())
}

fn pop_context(session: &[u8], dealer: ParticipantId) -> Vec<u8> {
    let mut ctx = Vec::with_capacity(session.len() + 10);
    ctx.extend_from_slice(&(session.len() as u64).to_le_bytes());
    ctx.extend_from_slice(session);
    ctx.extend_from_slice(&dealer.get().to_le_bytes());
    ctx
}

/// `Σ C_k · x^k`。コミットメントから `x` での公開値を求める。
fn eval_commitments(commitments: &[RistrettoPoint], x: Scalar) -> RistrettoPoint {
    commitments
        .iter()
        .rev()
        .fold(RistrettoPoint::identity(), |acc, c| acc * x + c)
}

/// ディーラーとして自分の寄与を作る。`session` は Vault ID と鍵世代など、この DKG に固有の値。
pub fn deal(
    session: &[u8],
    me: ParticipantId,
    threshold: usize,
    participants: &[ParticipantId],
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(DealerBroadcast, Vec<DealerShare>), ThresholdError> {
    check_parameters(threshold, participants)?;
    if !participants.contains(&me) {
        return Err(ThresholdError::InvalidParameters("dealer is not a participant"));
    }
    let poly = Polynomial::random(Scalar::random(rng), threshold, rng);
    let commitments: Vec<RistrettoPoint> = poly.coeffs().iter().map(RistrettoPoint::mul_base).collect();
    let proof_of_possession = schnorr_prove(
        POP_DOMAIN,
        &pop_context(session, me),
        &commitments[0],
        &poly.coeffs()[0],
        rng,
    );
    let shares = participants
        .iter()
        .map(|&recipient| DealerShare { dealer: me, recipient, value: poly.eval_at(recipient) })
        .collect();
    Ok((DealerBroadcast { dealer: me, commitments, proof_of_possession }, shares))
}

/// 全員の同報と自分宛ての値を検証し、鍵断片と公開情報を確定する。
pub fn finalize(
    session: &[u8],
    me: ParticipantId,
    threshold: usize,
    participants: &[ParticipantId],
    broadcasts: &[DealerBroadcast],
    shares_for_me: &[DealerShare],
) -> Result<(KeyShare, GroupPublic), ThresholdError> {
    check_parameters(threshold, participants)?;
    if !participants.contains(&me) {
        return Err(ThresholdError::InvalidParameters("not a participant"));
    }

    let mut by_dealer: BTreeMap<ParticipantId, &DealerBroadcast> = BTreeMap::new();
    for b in broadcasts {
        let ok = participants.contains(&b.dealer)
            && b.commitments.len() == threshold
            && schnorr_verify(
                POP_DOMAIN,
                &pop_context(session, b.dealer),
                &b.commitments[0],
                &b.proof_of_possession,
            );
        if !ok || by_dealer.insert(b.dealer, b).is_some() {
            return Err(ThresholdError::InvalidBroadcast(b.dealer.get()));
        }
    }
    if by_dealer.len() != participants.len() {
        return Err(ThresholdError::InvalidParameters("missing a dealer broadcast"));
    }

    let mut seen = BTreeSet::new();
    let mut secret = Scalar::ZERO;
    for share in shares_for_me {
        let Some(b) = by_dealer.get(&share.dealer) else {
            return Err(ThresholdError::InvalidShare(share.dealer.get()));
        };
        let expected = eval_commitments(&b.commitments, me.scalar());
        if share.recipient != me
            || !seen.insert(share.dealer)
            || RistrettoPoint::mul_base(&share.value) != expected
        {
            return Err(ThresholdError::InvalidShare(share.dealer.get()));
        }
        secret += share.value;
    }
    if seen.len() != participants.len() {
        secret.zeroize();
        return Err(ThresholdError::InvalidParameters("missing a share from a dealer"));
    }

    let public_key = by_dealer
        .values()
        .fold(RistrettoPoint::identity(), |acc, b| acc + b.commitments[0]);
    if public_key == RistrettoPoint::identity() {
        secret.zeroize();
        return Err(ThresholdError::InvalidParameters("group key is the identity"));
    }
    let verification_keys = participants
        .iter()
        .map(|&p| {
            let vk = by_dealer
                .values()
                .fold(RistrettoPoint::identity(), |acc, b| acc + eval_commitments(&b.commitments, p.scalar()));
            (p, vk)
        })
        .collect();

    let mut h = Sha256::new();
    h.update(b"nohack/dkg/transcript/v1");
    h.update((session.len() as u64).to_le_bytes());
    h.update(session);
    h.update((threshold as u64).to_le_bytes());
    for b in by_dealer.values() {
        h.update(b.dealer.get().to_le_bytes());
        for c in &b.commitments {
            h.update(c.compress().as_bytes());
        }
    }

    Ok((
        KeyShare { id: me, secret },
        GroupPublic { threshold, public_key, verification_keys, transcript: h.finalize().into() },
    ))
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use rand_core::OsRng;

    pub(crate) fn ids(ns: &[u16]) -> Vec<ParticipantId> {
        ns.iter().map(|&n| ParticipantId::new(n).unwrap()).collect()
    }

    /// 正直な参加者だけで DKG を最後まで実行する。
    pub(crate) fn run(session: &[u8], threshold: usize, participants: &[ParticipantId]) -> (Vec<KeyShare>, GroupPublic) {
        let mut broadcasts = Vec::new();
        let mut inbox: BTreeMap<ParticipantId, Vec<DealerShare>> = BTreeMap::new();
        for &p in participants {
            let (b, shares) = deal(session, p, threshold, participants, &mut OsRng).unwrap();
            broadcasts.push(b);
            for s in shares {
                inbox.entry(s.recipient).or_default().push(s);
            }
        }
        let mut key_shares = Vec::new();
        let mut group = None;
        for &p in participants {
            let (ks, g) = finalize(session, p, threshold, participants, &broadcasts, &inbox[&p]).unwrap();
            if let Some(prev) = &group {
                assert_eq!(prev, &g, "all participants must derive the same public data");
            }
            group = Some(g);
            key_shares.push(ks);
        }
        (key_shares, group.unwrap())
    }

    #[test]
    fn shares_are_consistent_with_the_group_key() {
        let participants = ids(&[1, 2, 3]);
        let (shares, group) = run(b"s", 2, &participants);
        for ks in &shares {
            assert_eq!(RistrettoPoint::mul_base(&ks.secret), group.verification_keys[&ks.id]);
        }
        // テストの中でだけ秘密鍵を復元し、公開鍵と一致することを確かめる。
        let points: Vec<_> = shares.iter().take(2).map(|ks| (ks.id, ks.secret)).collect();
        let sk = crate::shamir::interpolate_at_zero(&points).unwrap();
        assert_eq!(RistrettoPoint::mul_base(&sk), group.public_key);
    }

    #[test]
    fn tampered_share_is_attributed_to_its_dealer() {
        let participants = ids(&[1, 2, 3]);
        let mut broadcasts = Vec::new();
        let mut mine = Vec::new();
        for &p in &participants {
            let (b, shares) = deal(b"s", p, 2, &participants, &mut OsRng).unwrap();
            broadcasts.push(b);
            mine.extend(shares.into_iter().filter(|s| s.recipient == participants[0]));
        }
        mine[1].value += Scalar::ONE;
        let err = finalize(b"s", participants[0], 2, &participants, &broadcasts, &mine).err();
        assert_eq!(err, Some(ThresholdError::InvalidShare(2)));
    }

    #[test]
    fn proof_of_possession_is_bound_to_session_and_dealer() {
        let participants = ids(&[1, 2, 3]);
        let mut broadcasts = Vec::new();
        let mut mine = Vec::new();
        for &p in &participants {
            let (b, shares) = deal(b"s", p, 2, &participants, &mut OsRng).unwrap();
            broadcasts.push(b);
            mine.extend(shares.into_iter().filter(|s| s.recipient == participants[0]));
        }
        // 別セッションへの使い回し
        let err = finalize(b"other", participants[0], 2, &participants, &broadcasts, &mine).err();
        assert_eq!(err, Some(ThresholdError::InvalidBroadcast(1)));
        // 他人の同報を自分のものとして出す
        broadcasts[2].commitments = broadcasts[1].commitments.clone();
        broadcasts[2].proof_of_possession = broadcasts[1].proof_of_possession.clone();
        let err = finalize(b"s", participants[0], 2, &participants, &broadcasts, &mine).err();
        assert_eq!(err, Some(ThresholdError::InvalidBroadcast(3)));
    }

    #[test]
    fn stored_forms_round_trip() {
        let (shares, group) = run(b"s", 2, &ids(&[1, 2, 3]));
        assert_eq!(GroupPublic::from_bytes(&group.to_bytes()), Some(group.clone()));
        assert_eq!(GroupPublic::from_bytes(&group.to_bytes()[..70]), None);
        let restored = KeyShare::from_bytes(&shares[0].to_bytes()).unwrap();
        assert_eq!((restored.id, restored.secret), (shares[0].id, shares[0].secret));
        assert!(KeyShare::from_bytes(&[0u8; 34]).is_none());
        assert!(DealerBroadcast::from_bytes(&[1, 0, 2, 0]).is_none());
    }

    #[test]
    fn parameters_are_validated() {
        let participants = ids(&[1, 2, 3]);
        assert!(deal(b"s", participants[0], 1, &participants, &mut OsRng).is_err());
        assert!(deal(b"s", participants[0], 4, &participants, &mut OsRng).is_err());
        assert!(deal(b"s", ParticipantId::new(9).unwrap(), 2, &participants, &mut OsRng).is_err());
    }
}
