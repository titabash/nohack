//! 端末メンバー構成の合意（設計書 §7）。
//!
//! 端末の登録・失効・権限変更は CRDT/LWW で扱わない。構成は世代番号と直前の構成の
//! ハッシュを持つ鎖にし、直前の構成のメンバーが閾値数署名したものだけを次の世代と認める。
//!
//! 2-of-3 の承認だけでは、悪意ある 1 台が 2 つの異なる構成の両方に署名して分岐を
//! 作ることを防げない。この PoC は分岐を**防ぐ**のではなく、分岐した 2 つの構成を
//! 見比べたときに**検出し、二重署名した端末を特定する**ところまでを行う。
//!
//! 端末の署名に加えて、直前の構成に載っているパスキー 1 つの署名も必ず求める（[`passkey`]）。
//! 盗んだ端末だけでは、端末を足すことも外すこともできない。
//!
//! 未監査の PoC。

#![forbid(unsafe_code)]

use std::collections::BTreeSet;

pub mod passkey;

use passkey::{Passkey, PasskeyProof, MAX_PASSKEYS};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

const APPROVAL_DOMAIN: &[u8] = b"nohack/membership/approval/v1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum MembershipError {
    #[error("malformed configuration: {0}")]
    Malformed(&'static str),
    #[error("configuration does not extend the current one: {0}")]
    NotASuccessor(&'static str),
    #[error("need {needed} approvals from current members, got {got}")]
    NotEnoughApprovals { needed: usize, got: usize },
    #[error("a passkey of the current configuration must sign the change")]
    NoPasskey,
    #[error("new member {0} has not signed the configuration")]
    NewMemberDidNotSign(String),
    #[error("rollback: generation {offered} is not newer than known generation {known}")]
    Rollback { offered: u64, known: u64 },
    #[error("fork at generation {}: signed twice by {:?}", .0.generation, .0.equivocators)]
    Fork(ForkEvidence),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Member {
    pub device_id: String,
    pub signing_key: [u8; 32],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MembershipConfig {
    pub vault_id: String,
    pub generation: u64,
    /// 直前の構成のハッシュ。初代は全て 0。
    pub prev_hash: [u8; 32],
    /// `device_id` の昇順で重複なし。
    pub members: Vec<Member>,
    /// 次の構成を承認できるパスキー。昇順で重複なし。1 つ以上。
    pub passkeys: Vec<Passkey>,
    /// 次の構成を承認するのに必要な現メンバーの署名数。
    pub approval_threshold: u16,
    pub key_epoch: u64,
    /// 中央の郵便受けを使うか。端末 1 台の都合で切られないように、構成に含める。
    pub mailbox: bool,
    /// この鍵世代の閾値公開鍵。
    pub group_public_key: [u8; 32],
}

impl MembershipConfig {
    fn validate(&self) -> Result<(), MembershipError> {
        if self.members.is_empty() {
            return Err(MembershipError::Malformed("no members"));
        }
        if !self.members.windows(2).all(|w| w[0].device_id < w[1].device_id) {
            return Err(MembershipError::Malformed("members must be sorted and unique"));
        }
        let keys: BTreeSet<_> = self.members.iter().map(|m| m.signing_key).collect();
        if keys.len() != self.members.len() {
            return Err(MembershipError::Malformed("signing keys must be unique"));
        }
        let t = usize::from(self.approval_threshold);
        if t == 0 || t > self.members.len() {
            return Err(MembershipError::Malformed("approval threshold out of range"));
        }
        if self.passkeys.is_empty() || self.passkeys.len() > MAX_PASSKEYS {
            return Err(MembershipError::Malformed("number of passkeys out of range"));
        }
        if !self.passkeys.windows(2).all(|w| w[0].credential_id < w[1].credential_id) || !self.passkeys.iter().all(Passkey::is_valid) {
            return Err(MembershipError::Malformed("passkeys must be valid, sorted and unique"));
        }
        Ok(())
    }

    /// 署名とハッシュの対象になる決定的なバイト列。
    pub fn encode(&self) -> Vec<u8> {
        fn put(buf: &mut Vec<u8>, item: &[u8]) {
            buf.extend_from_slice(&(item.len() as u64).to_le_bytes());
            buf.extend_from_slice(item);
        }
        let mut buf = Vec::new();
        put(&mut buf, b"nohack/membership/config/v3");
        put(&mut buf, self.vault_id.as_bytes());
        put(&mut buf, &self.generation.to_le_bytes());
        put(&mut buf, &self.prev_hash);
        put(&mut buf, &(self.members.len() as u64).to_le_bytes());
        for m in &self.members {
            put(&mut buf, m.device_id.as_bytes());
            put(&mut buf, &m.signing_key);
        }
        put(&mut buf, &(self.passkeys.len() as u64).to_le_bytes());
        for p in &self.passkeys {
            put(&mut buf, &p.credential_id);
            put(&mut buf, &p.public_key);
        }
        put(&mut buf, &self.approval_threshold.to_le_bytes());
        put(&mut buf, &self.key_epoch.to_le_bytes());
        put(&mut buf, &[u8::from(self.mailbox)]);
        put(&mut buf, &self.group_public_key);
        buf
    }

    pub fn hash(&self) -> [u8; 32] {
        Sha256::digest(self.encode()).into()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Approval {
    pub device_id: String,
    pub signature: [u8; 64],
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SignedConfig {
    pub config: MembershipConfig,
    pub approvals: Vec<Approval>,
    /// パスキーの署名。ハッシュには入らない。
    pub proof: Option<PasskeyProof>,
}

/// `next` を、`passkeys` のどれかが承認しているか。
pub fn verify_passkey(next: &SignedConfig, passkeys: &[Passkey]) -> Result<(), MembershipError> {
    let hash = next.config.hash();
    match &next.proof {
        Some(proof) if passkey::proves(proof, passkeys, &hash) => Ok(()),
        _ => Err(MembershipError::NoPasskey),
    }
}

fn approval_message(config_hash: &[u8; 32]) -> Vec<u8> {
    [APPROVAL_DOMAIN, config_hash].concat()
}

/// 端末として構成を承認する。
pub fn approve(config: &MembershipConfig, device_id: &str, key: &SigningKey) -> Approval {
    Approval {
        device_id: device_id.to_owned(),
        signature: key.sign(&approval_message(&config.hash())).to_bytes(),
    }
}

/// `electorate` のうち、この構成に有効な署名をした端末。
pub fn valid_signers(signed: &SignedConfig, electorate: &[Member]) -> BTreeSet<String> {
    let message = approval_message(&signed.config.hash());
    signed
        .approvals
        .iter()
        .filter(|a| {
            electorate.iter().any(|m| {
                m.device_id == a.device_id
                    && VerifyingKey::from_bytes(&m.signing_key)
                        .is_ok_and(|vk| vk.verify_strict(&message, &Signature::from_bytes(&a.signature)).is_ok())
            })
        })
        .map(|a| a.device_id.clone())
        .collect()
}

/// 初代の構成を検証する。全メンバーの署名と、載せたパスキーのどれか 1 つの署名が必要。
///
/// 初代そのものが本物かどうか（どの Vault の鎖か）は、ペアリング時の帯域外確認で決める。
pub fn verify_genesis(signed: &SignedConfig) -> Result<(), MembershipError> {
    let config = &signed.config;
    config.validate()?;
    if config.generation != 0 || config.prev_hash != [0u8; 32] {
        return Err(MembershipError::Malformed("genesis must be generation 0 with zero prev_hash"));
    }
    let got = valid_signers(signed, &config.members).len();
    if got != config.members.len() {
        return Err(MembershipError::NotEnoughApprovals { needed: config.members.len(), got });
    }
    verify_passkey(signed, &config.passkeys)
}

/// `next` が検証済みの `current` の正当な後継かを検証する。
pub fn verify_transition(current: &SignedConfig, next: &SignedConfig) -> Result<(), MembershipError> {
    let (cur, new) = (&current.config, &next.config);
    new.validate()?;
    if new.vault_id != cur.vault_id {
        return Err(MembershipError::NotASuccessor("different vault"));
    }
    if cur.generation.checked_add(1) != Some(new.generation) {
        return Err(MembershipError::NotASuccessor("generation must increase by exactly one"));
    }
    if new.prev_hash != cur.hash() {
        return Err(MembershipError::NotASuccessor("prev_hash does not match"));
    }
    if new.key_epoch < cur.key_epoch {
        return Err(MembershipError::NotASuccessor("key epoch must not decrease"));
    }
    // 承認するのは「今のメンバー」。新しい構成が自分で自分を承認することはできない。
    let needed = usize::from(cur.approval_threshold);
    let got = valid_signers(next, &cur.members).len();
    if got < needed {
        return Err(MembershipError::NotEnoughApprovals { needed, got });
    }
    // パスキーも「今の構成」のもの。新しい構成で足したパスキーで、その構成自身を承認することはできない。
    verify_passkey(next, &cur.passkeys)?;
    // 追加される端末は自分の鍵で署名し、鍵を持っていることを示す。
    let new_signers = valid_signers(next, &new.members);
    for m in &new.members {
        let is_new = !cur.members.iter().any(|c| c.device_id == m.device_id && c.signing_key == m.signing_key);
        if is_new && !new_signers.contains(&m.device_id) {
            return Err(MembershipError::NewMemberDidNotSign(m.device_id.clone()));
        }
    }
    Ok(())
}

/// 同じ世代に異なる 2 つの構成が存在する証拠。`equivocators` は両方に署名した端末。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ForkEvidence {
    pub generation: u64,
    pub hashes: [[u8; 32]; 2],
    pub equivocators: Vec<String>,
}

/// 同じ世代の 2 つの構成を見比べて分岐を検出する。`electorate` は直前の構成のメンバー。
pub fn detect_fork(a: &SignedConfig, b: &SignedConfig, electorate: &[Member]) -> Option<ForkEvidence> {
    let (ha, hb) = (a.config.hash(), b.config.hash());
    if a.config.vault_id != b.config.vault_id || a.config.generation != b.config.generation || ha == hb {
        return None;
    }
    let equivocators = valid_signers(a, electorate)
        .intersection(&valid_signers(b, electorate))
        .cloned()
        .collect();
    Some(ForkEvidence { generation: a.config.generation, hashes: [ha, hb], equivocators })
}

/// 端末が知っている最新の構成を保持し、巻き戻しと分岐を拒否する。
#[derive(Clone, Debug)]
pub struct ConfigTracker {
    previous: Option<SignedConfig>,
    latest: SignedConfig,
}

impl ConfigTracker {
    pub fn new(genesis: SignedConfig) -> Result<Self, MembershipError> {
        verify_genesis(&genesis)?;
        Ok(Self { previous: None, latest: genesis })
    }

    pub fn latest(&self) -> &SignedConfig {
        &self.latest
    }

    /// 他の端末やバックアップから提示された構成を受け入れるか判断する。
    pub fn offer(&mut self, offered: SignedConfig) -> Result<(), MembershipError> {
        let known = self.latest.config.generation;
        if offered.config.generation == known && offered.config.vault_id == self.latest.config.vault_id {
            if offered.config.hash() == self.latest.config.hash() {
                return Ok(());
            }
            // 同じ世代の別の構成。直前の構成のメンバーによる正当な署名があれば分岐。
            if let Some(prev) = &self.previous {
                if verify_transition(prev, &offered).is_ok() {
                    let evidence = detect_fork(&self.latest, &offered, &prev.config.members)
                        .expect("hashes differ at the same generation");
                    return Err(MembershipError::Fork(evidence));
                }
            }
        }
        if offered.config.generation <= known {
            return Err(MembershipError::Rollback { offered: offered.config.generation, known });
        }
        verify_transition(&self.latest, &offered)?;
        self.previous = Some(std::mem::replace(&mut self.latest, offered));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use passkey::software::SoftwarePasskey;
    use rand_core::OsRng;

    /// 今の一覧に載せるパスキー。
    fn holder() -> &'static SoftwarePasskey {
        static HOLDER: std::sync::OnceLock<SoftwarePasskey> = std::sync::OnceLock::new();
        HOLDER.get_or_init(|| SoftwarePasskey::new(&mut OsRng))
    }

    struct Device {
        id: &'static str,
        key: SigningKey,
    }

    fn device(id: &'static str) -> Device {
        Device { id, key: SigningKey::generate(&mut OsRng) }
    }

    fn member(d: &Device) -> Member {
        Member { device_id: d.id.into(), signing_key: d.key.verifying_key().to_bytes() }
    }

    fn config(generation: u64, prev: Option<&MembershipConfig>, devices: &[&Device], key_epoch: u64) -> MembershipConfig {
        MembershipConfig {
            vault_id: "vault-1".into(),
            generation,
            prev_hash: prev.map_or([0; 32], MembershipConfig::hash),
            members: devices.iter().map(|d| member(d)).collect(),
            passkeys: vec![holder().public()],
            approval_threshold: 2,
            mailbox: false,
        key_epoch,
            group_public_key: [key_epoch as u8; 32],
        }
    }

    fn sign(config: MembershipConfig, signers: &[&Device]) -> SignedConfig {
        let approvals = signers.iter().map(|d| approve(&config, d.id, &d.key)).collect();
        let proof = Some(holder().sign(&passkey::challenge(&config.hash())));
        SignedConfig { config, approvals, proof }
    }

    #[test]
    fn genesis_needs_every_member() {
        let (a, b, c) = (device("a"), device("b"), device("c"));
        let cfg = config(0, None, &[&a, &b, &c], 1);
        assert!(verify_genesis(&sign(cfg.clone(), &[&a, &b, &c])).is_ok());
        assert_eq!(
            verify_genesis(&sign(cfg, &[&a, &b])),
            Err(MembershipError::NotEnoughApprovals { needed: 3, got: 2 })
        );
    }

    #[test]
    fn revocation_with_quorum_is_accepted() {
        let (a, b, c) = (device("a"), device("b"), device("c"));
        let g0 = sign(config(0, None, &[&a, &b, &c], 1), &[&a, &b, &c]);
        let g1 = sign(config(1, Some(&g0.config), &[&a, &b], 2), &[&a, &b]);
        assert!(verify_transition(&g0, &g1).is_ok());
    }

    #[test]
    fn a_single_device_cannot_add_a_device() {
        let (a, b, c, evil) = (device("a"), device("b"), device("c"), device("x"));
        let g0 = sign(config(0, None, &[&a, &b, &c], 1), &[&a, &b, &c]);
        let next = config(1, Some(&g0.config), &[&a, &b, &c, &evil], 1);
        // 侵害された c と、攻撃者の新端末だけが署名する
        let g1 = sign(next, &[&c, &evil]);
        assert_eq!(
            verify_transition(&g0, &g1),
            Err(MembershipError::NotEnoughApprovals { needed: 2, got: 1 })
        );
    }

    #[test]
    fn added_device_must_prove_its_key() {
        let (a, b, c, d) = (device("a"), device("b"), device("c"), device("d"));
        let g0 = sign(config(0, None, &[&a, &b, &c], 1), &[&a, &b, &c]);
        let next = config(1, Some(&g0.config), &[&a, &b, &c, &d], 1);
        assert_eq!(
            verify_transition(&g0, &sign(next.clone(), &[&a, &b])),
            Err(MembershipError::NewMemberDidNotSign("d".into()))
        );
        assert!(verify_transition(&g0, &sign(next, &[&a, &b, &d])).is_ok());
    }

    #[test]
    fn forged_and_misattributed_signatures_do_not_count() {
        let (a, b, c) = (device("a"), device("b"), device("c"));
        let g0 = sign(config(0, None, &[&a, &b, &c], 1), &[&a, &b, &c]);
        let next = config(1, Some(&g0.config), &[&a, &b], 2);
        let mut g1 = sign(next.clone(), &[&a]);
        // a の署名を b の名前でもう一度出す
        let mut reused = g1.approvals[0].clone();
        reused.device_id = "b".into();
        g1.approvals.push(reused);
        // 同じ端末の署名を重ねる
        g1.approvals.push(approve(&next, "a", &a.key));
        assert_eq!(
            verify_transition(&g0, &g1),
            Err(MembershipError::NotEnoughApprovals { needed: 2, got: 1 })
        );
    }

    /// 端末の署名が足りていても、今の一覧のパスキーがなければ何も変えられない。
    #[test]
    fn devices_alone_cannot_change_anything() {
        let (a, b, x) = (device("a"), device("b"), device("x"));
        let g0 = sign(config(0, None, &[&a, &b], 1), &[&a, &b]);
        let thief = SoftwarePasskey::new(&mut OsRng);
        let mut swapped = config(1, Some(&g0.config), &[&a, &b], 1);
        swapped.passkeys = vec![thief.public()];
        for next in [config(1, Some(&g0.config), &[&a, &b, &x], 1), config(1, Some(&g0.config), &[&a, &b], 2), swapped] {
            let good = sign(next, &[&a, &b, &x]);
            assert!(verify_transition(&g0, &good).is_ok());
            let replayed = g0.proof.clone();
            let own = Some(thief.sign(&passkey::challenge(&good.config.hash())));
            for proof in [None, replayed, own] {
                assert_eq!(verify_transition(&g0, &SignedConfig { proof, ..good.clone() }), Err(MembershipError::NoPasskey));
            }
        }
        assert_eq!(verify_genesis(&SignedConfig { proof: None, ..g0.clone() }), Err(MembershipError::NoPasskey));
        // パスキーを 1 つも載せない一覧や、並びの崩れた一覧は作れない。
        for passkeys in [vec![], vec![holder().public(); 2], vec![Passkey { credential_id: vec![1], public_key: vec![4; 65] }]] {
            let next = MembershipConfig { passkeys, ..config(1, Some(&g0.config), &[&a, &b], 1) };
            assert!(matches!(verify_transition(&g0, &sign(next, &[&a, &b])), Err(MembershipError::Malformed(_))));
        }
    }

    #[test]
    fn approvals_do_not_transfer_between_configs() {
        let (a, b, c) = (device("a"), device("b"), device("c"));
        let g0 = sign(config(0, None, &[&a, &b, &c], 1), &[&a, &b, &c]);
        let honest = sign(config(1, Some(&g0.config), &[&a, &b], 2), &[&a, &b]);
        let mut tampered = honest.clone();
        tampered.config.group_public_key = [0xee; 32];
        assert_eq!(
            verify_transition(&g0, &tampered),
            Err(MembershipError::NotEnoughApprovals { needed: 2, got: 0 })
        );
    }

    #[test]
    fn tracker_rejects_rollback_and_skipped_generations() {
        let (a, b, c) = (device("a"), device("b"), device("c"));
        let g0 = sign(config(0, None, &[&a, &b, &c], 1), &[&a, &b, &c]);
        let g1 = sign(config(1, Some(&g0.config), &[&a, &b], 2), &[&a, &b]);
        let g2 = sign(config(2, Some(&g1.config), &[&a, &b], 3), &[&a, &b]);
        let mut tracker = ConfigTracker::new(g0.clone()).unwrap();
        assert!(matches!(tracker.offer(g2.clone()), Err(MembershipError::NotASuccessor(_))));
        tracker.offer(g1.clone()).unwrap();
        tracker.offer(g1).unwrap();
        tracker.offer(g2).unwrap();
        // 失効前の古い構成（正規の署名つき）を持ち込まれても戻らない
        assert_eq!(tracker.offer(g0), Err(MembershipError::Rollback { offered: 0, known: 2 }));
    }

    #[test]
    fn fork_is_detected_and_the_double_signer_identified() {
        let (a, b, c, x) = (device("a"), device("b"), device("c"), device("x"));
        let g0 = sign(config(0, None, &[&a, &b, &c], 1), &[&a, &b, &c]);
        // c が侵害されている。a とは「b を失効」、b とは「攻撃者の端末 x を追加」に合意する。
        let left = sign(config(1, Some(&g0.config), &[&a, &c], 2), &[&a, &c]);
        let right = sign(config(1, Some(&g0.config), &[&a, &b, &c, &x], 1), &[&b, &c, &x]);
        // どちらも単体では正当な後継に見える。これが 2-of-3 の限界。
        assert!(verify_transition(&g0, &left).is_ok());
        assert!(verify_transition(&g0, &right).is_ok());

        let mut tracker = ConfigTracker::new(g0).unwrap();
        tracker.offer(left).unwrap();
        match tracker.offer(right) {
            Err(MembershipError::Fork(evidence)) => {
                assert_eq!(evidence.generation, 1);
                assert_eq!(evidence.equivocators, vec!["c".to_string()]);
            }
            other => panic!("expected fork, got {other:?}"),
        }
    }
}
