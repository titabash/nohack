//! 端末間のやり取り（Advanced モードの中核）。
//!
//! 通信方式に依存しない。要求を受け取って応答を返す [`Node::handle`] と、相手に要求を送る
//! [`Network`] だけで組み立ててあり、実際の P2P 通信（Iroh）はこの上に載せる。
//! 通信路は「相手が誰か（[`DeviceId`]）を認証済み」であることを前提にする。
//!
//! できること:
//!
//! - **分散鍵生成**: [`run_dkg`] が全メンバーに順に依頼して閾値鍵を作る。各端末の鍵断片は
//!   宛先端末のハードウェア鍵宛てに封印して運ぶので、取りまとめ役の端末も他人の断片を読めない。
//!   完全な秘密鍵はどの端末にも現れない。
//! - **共同復号**: [`request_decryption_share`] で相手に復号シェアを依頼する。相手は自分の
//!   認可器（項目の範囲・回数・累積の上限）で判断し、応じるときだけシェアを返す。
//!
//! 名簿（[`Roster`]）は、利用者がその端末で承認したものだけを受け付ける。他の端末から届いた
//! 名簿を鵜呑みにして鍵を作ることはしない。
//!
//! 未監査。項目の同期、状態の永続化、端末の追加・失効（鍵世代の更新）は未実装。

#![forbid(unsafe_code)]

use std::collections::BTreeMap;

use crypto_core::{encoding, RecordAad};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hardware_security::sealing::{open_on_device, seal_to_public_key, DeviceSealed};
pub use hardware_security::HardwareKeyProvider;
use hardware_security::{HardwareError, KeyHandle, KeyProtection, KeyPurpose};
pub use rand_core::OsRng;
use policy_engine::{Denial, Grant, PeerAuthorizer};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use threshold::dkg::{self, DealerBroadcast, DealerShare, GroupPublic, KeyShare};
use threshold::tpke::{self, Ciphertext, DecryptionShare};
use threshold::ParticipantId;

/// 端末の識別子（Ed25519 公開鍵）。P2P 通信の接続先の識別子と同じものを使う。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct DeviceId(pub [u8; 32]);

impl DeviceId {
    pub fn to_hex(&self) -> String {
        hex::encode(self.0)
    }
}

/// 閾値鍵を共有する端末 1 台。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Member {
    pub device: DeviceId,
    /// 閾値方式での番号（1 以上）。
    pub participant: u16,
    /// 鍵断片を受け取るためのハードウェア鍵の公開鍵（P-256、SEC1 非圧縮）。
    pub transport_key: Vec<u8>,
}

/// 閾値鍵を共有する端末の名簿。ペアリングで全員が同じものを確認・承認する。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Roster {
    pub vault_id: String,
    pub key_epoch: u64,
    pub threshold: u16,
    pub members: Vec<Member>,
}

impl Roster {
    /// 名簿全体のハッシュ。鍵生成のセッション識別子にもなる。
    pub fn hash(&self) -> [u8; 32] {
        let mut buf = encoding::concat(&[
            b"nohack/roster/v1",
            self.vault_id.as_bytes(),
            &self.key_epoch.to_le_bytes(),
            &self.threshold.to_le_bytes(),
            &(self.members.len() as u64).to_le_bytes(),
        ]);
        for m in &self.members {
            encoding::put(&mut buf, &m.device.0);
            encoding::put(&mut buf, &m.participant.to_le_bytes());
            encoding::put(&mut buf, &m.transport_key);
        }
        Sha256::digest(buf).into()
    }

    /// 利用者が読み合わせて確認するための短い表示（全員の端末で一致するはず）。
    pub fn fingerprint(&self) -> String {
        let h = self.hash();
        format!("{}-{}-{}", hex::encode(&h[..2]), hex::encode(&h[2..4]), hex::encode(&h[4..6]))
    }

    fn participants(&self) -> Option<Vec<ParticipantId>> {
        self.members.iter().map(|m| ParticipantId::new(m.participant)).collect()
    }

    fn member_by_device(&self, device: &DeviceId) -> Option<&Member> {
        self.members.iter().find(|m| &m.device == device)
    }

    fn member_by_participant(&self, participant: u16) -> Option<&Member> {
        self.members.iter().find(|m| m.participant == participant)
    }

    fn validate(&self) -> Result<(), SyncError> {
        let devices: std::collections::BTreeSet<_> = self.members.iter().map(|m| m.device).collect();
        let numbers: std::collections::BTreeSet<_> = self.members.iter().map(|m| m.participant).collect();
        let t = usize::from(self.threshold);
        let ok = devices.len() == self.members.len()
            && numbers.len() == self.members.len()
            && self.participants().is_some()
            && (2..=self.members.len()).contains(&t);
        ok.then_some(()).ok_or(SyncError::InvalidRoster)
    }
}

/// 1 人のディーラーの寄与。同報する値と、宛先ごとに封印した鍵断片。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DkgContribution {
    pub dealer: u16,
    pub broadcast: Vec<u8>,
    /// (宛先の番号, 宛先のハードウェア鍵宛てに封印した値)
    pub sealed_shares: Vec<(u16, Vec<u8>)>,
    /// 上の全体に対するディーラー端末の署名。
    pub signature: Vec<u8>,
}

impl DkgContribution {
    fn signed_bytes(roster_hash: &[u8; 32], dealer: u16, broadcast: &[u8], sealed: &[(u16, Vec<u8>)]) -> Vec<u8> {
        let mut buf = encoding::concat(&[b"nohack/dkg/contribution/v1", roster_hash, &dealer.to_le_bytes(), broadcast]);
        for (recipient, bytes) in sealed {
            encoding::put(&mut buf, &recipient.to_le_bytes());
            encoding::put(&mut buf, bytes);
        }
        buf
    }
}

fn share_aad(roster_hash: &[u8; 32], dealer: u16, recipient: u16) -> Vec<u8> {
    encoding::concat(&[b"nohack/dkg/share/v1", roster_hash, &dealer.to_le_bytes(), &recipient.to_le_bytes()])
}

/// 復号を依頼する項目。相手はこの値から自分でラベルを組み立てるので、
/// 「許可された項目だと偽って別の項目の鍵包を渡す」ことはできない。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RecordRef {
    pub record_id: String,
    pub version: u64,
    pub schema: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Request {
    /// 鍵生成の第 1 段階: 自分の寄与を作って返す。
    DkgDeal { roster_hash: [u8; 32] },
    /// 第 2 段階: 全員の寄与を検証し、自分の鍵断片を確定する（まだ使い始めない）。
    DkgFinalize { roster_hash: [u8; 32], contributions: Vec<DkgContribution> },
    /// 第 3 段階: 全員の結果が一致したので使い始める。
    DkgCommit { roster_hash: [u8; 32], transcript: [u8; 32] },
    /// 復号シェアの依頼。
    Decrypt { record: RecordRef, envelope: Vec<u8> },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refusal {
    /// 相手が名簿のメンバーでない。
    NotAMember,
    /// この端末の利用者が承認していない名簿。
    RosterNotApproved,
    /// 鍵生成の内容が検証を通らなかった。
    InvalidDkg,
    /// まだ閾値鍵がない。
    NotReady,
    /// 認可器が拒否した。
    Denied,
    /// レート制限。
    RateLimited,
    /// 暗号文が不正、または要求の形式が不正。
    BadRequest,
    /// 端末内部の失敗。
    Internal,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Response {
    DkgContribution(DkgContribution),
    DkgTranscript { transcript: [u8; 32] },
    DkgCommitted,
    DecryptionShare(Vec<u8>),
    Refused(Refusal),
}

/// 通信路で送る形（CBOR）。
pub fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).expect("serialization to a Vec cannot fail");
    out
}

pub fn decode<T: for<'de> Deserialize<'de>>(bytes: &[u8]) -> Option<T> {
    ciborium::from_reader(bytes).ok()
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SyncError {
    #[error("roster is malformed")]
    InvalidRoster,
    #[error("this device is not in the roster")]
    NotInRoster,
    #[error("peer {0} could not be reached")]
    Unreachable(String),
    #[error("peer {peer} refused: {refusal:?}")]
    Refused { peer: String, refusal: Refusal },
    #[error("peer {0} sent an unexpected response")]
    Protocol(String),
    #[error("devices disagree on the generated key; do not use it")]
    TranscriptMismatch,
    #[error("no threshold key on this device yet")]
    NotReady,
    #[error("hardware key operation failed")]
    Hardware,
    #[error("threshold operation failed: {0}")]
    Threshold(#[from] threshold::ThresholdError),
}

impl From<HardwareError> for SyncError {
    fn from(_: HardwareError) -> Self {
        Self::Hardware
    }
}

/// 相手の端末へ要求を送る手段。実装は相手が `to` 本人であることを保証する。
pub trait Network {
    fn call(&mut self, to: &DeviceId, request: Request) -> Result<Response, SyncError>;
}

struct Active {
    roster: Roster,
    share: KeyShare,
    group: GroupPublic,
}

/// 端末 1 台分の状態と処理。
pub struct Node<P: HardwareKeyProvider> {
    provider: P,
    signing: SigningKey,
    transport: KeyHandle,
    transport_public: Vec<u8>,
    /// この端末の利用者が承認した名簿。
    approved: Option<Roster>,
    /// 鍵生成の途中の結果。全員の一致を確かめるまで使わない。
    pending: Option<Active>,
    active: Option<Active>,
    policy: PeerAuthorizer,
}

impl<P: HardwareKeyProvider> Node<P> {
    /// 端末の鍵を作る。鍵断片を受け取る鍵はハードウェア内に作り、取り出せない。
    pub fn new(provider: P, rng: &mut (impl RngCore + CryptoRng)) -> Result<Self, SyncError> {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        Self::with_identity(provider, &seed)
    }

    /// 既にある端末の署名鍵（Ed25519 の種）を使う。P2P 通信の接続鍵と同じ鍵にして、
    /// 「通信相手」と「名簿上の端末」を同じ識別子で結び付ける。
    pub fn with_identity(provider: P, identity_seed: &[u8; 32]) -> Result<Self, SyncError> {
        // 鍵断片の受け取りは他の端末からの要求で起きるので、本人確認なしで使える鍵にする。
        let transport = provider.generate(KeyPurpose::KeyAgreement, KeyProtection::DeviceOnly)?;
        let transport_public = provider.public_key(&transport)?;
        Ok(Self {
            provider,
            signing: SigningKey::from_bytes(identity_seed),
            transport,
            transport_public,
            approved: None,
            pending: None,
            active: None,
            policy: PeerAuthorizer::new(),
        })
    }

    pub fn device_id(&self) -> DeviceId {
        DeviceId(self.signing.verifying_key().to_bytes())
    }

    /// 名簿に載せる自分の情報。
    pub fn member(&self, participant: u16) -> Member {
        Member { device: self.device_id(), participant, transport_key: self.transport_public.clone() }
    }

    /// 利用者がこの端末で名簿を承認する。画面で [`Roster::fingerprint`] を読み合わせた後に呼ぶ。
    pub fn approve_roster(&mut self, roster: Roster) -> Result<(), SyncError> {
        roster.validate()?;
        let me = roster.member_by_device(&self.device_id()).ok_or(SyncError::NotInRoster)?;
        if me.transport_key != self.transport_public {
            return Err(SyncError::InvalidRoster);
        }
        self.approved = Some(roster);
        self.pending = None;
        Ok(())
    }

    /// 相手の端末に与える許可を設定する。利用者の明示的な操作として呼ぶ。
    pub fn set_grant(&mut self, peer: &DeviceId, grant: Grant) {
        self.policy.set_grant(&peer.to_hex(), grant);
    }

    pub fn group(&self) -> Option<&GroupPublic> {
        self.active.as_ref().map(|a| &a.group)
    }

    fn approved_for(&self, roster_hash: &[u8; 32], from: &DeviceId) -> Result<&Roster, Refusal> {
        let roster = self.approved.as_ref().filter(|r| &r.hash() == roster_hash).ok_or(Refusal::RosterNotApproved)?;
        roster.member_by_device(from).map(|_| roster).ok_or(Refusal::NotAMember)
    }

    fn deal(&self, roster: &Roster, rng: &mut (impl RngCore + CryptoRng)) -> Result<DkgContribution, Refusal> {
        let roster_hash = roster.hash();
        let me = roster.member_by_device(&self.device_id()).ok_or(Refusal::Internal)?;
        let my_id = ParticipantId::new(me.participant).ok_or(Refusal::Internal)?;
        let participants = roster.participants().ok_or(Refusal::Internal)?;
        let (broadcast, shares) = dkg::deal(&roster_hash, my_id, usize::from(roster.threshold), &participants, rng)
            .map_err(|_| Refusal::Internal)?;
        let mut sealed_shares = Vec::with_capacity(shares.len());
        for share in &shares {
            let recipient = roster.member_by_participant(share.recipient.get()).ok_or(Refusal::Internal)?;
            let sealed = seal_to_public_key(
                &recipient.transport_key,
                &[],
                &share_aad(&roster_hash, me.participant, recipient.participant),
                share.value_bytes().as_slice(),
                rng,
            )
            .map_err(|_| Refusal::Internal)?;
            sealed_shares.push((recipient.participant, sealed.to_bytes()));
        }
        let broadcast = broadcast.to_bytes();
        let signed = DkgContribution::signed_bytes(&roster_hash, me.participant, &broadcast, &sealed_shares);
        let signature = self.signing.sign(&signed).to_bytes().to_vec();
        Ok(DkgContribution { dealer: me.participant, broadcast, sealed_shares, signature })
    }

    fn finalize(&mut self, roster: &Roster, contributions: &[DkgContribution]) -> Result<[u8; 32], Refusal> {
        let roster_hash = roster.hash();
        let me = roster.member_by_device(&self.device_id()).ok_or(Refusal::Internal)?;
        let my_id = ParticipantId::new(me.participant).ok_or(Refusal::Internal)?;
        let participants = roster.participants().ok_or(Refusal::Internal)?;
        if contributions.len() != roster.members.len() {
            return Err(Refusal::InvalidDkg);
        }
        let mut broadcasts = Vec::new();
        let mut my_shares = Vec::new();
        for c in contributions {
            // 寄与は取りまとめ役が中継してくるので、ディーラー本人の署名で出どころを確かめる。
            let dealer = roster.member_by_participant(c.dealer).ok_or(Refusal::InvalidDkg)?;
            let signed = DkgContribution::signed_bytes(&roster_hash, c.dealer, &c.broadcast, &c.sealed_shares);
            let signature = Signature::from_slice(&c.signature).map_err(|_| Refusal::InvalidDkg)?;
            VerifyingKey::from_bytes(&dealer.device.0)
                .and_then(|vk| vk.verify_strict(&signed, &signature))
                .map_err(|_| Refusal::InvalidDkg)?;
            let broadcast = DealerBroadcast::from_bytes(&c.broadcast).filter(|b| b.dealer.get() == c.dealer);
            broadcasts.push(broadcast.ok_or(Refusal::InvalidDkg)?);

            let sealed = c.sealed_shares.iter().find(|(r, _)| *r == me.participant).ok_or(Refusal::InvalidDkg)?;
            let sealed = DeviceSealed::from_bytes(&sealed.1).map_err(|_| Refusal::InvalidDkg)?;
            let value = open_on_device(
                &self.provider,
                &self.transport,
                &[],
                &share_aad(&roster_hash, c.dealer, me.participant),
                &sealed,
                "鍵断片の受け取り",
            )
            .map_err(|_| Refusal::InvalidDkg)?;
            let dealer_id = ParticipantId::new(c.dealer).ok_or(Refusal::InvalidDkg)?;
            my_shares.push(DealerShare::from_parts(dealer_id, my_id, &value).ok_or(Refusal::InvalidDkg)?);
        }
        let (share, group) =
            dkg::finalize(&roster_hash, my_id, usize::from(roster.threshold), &participants, &broadcasts, &my_shares)
                .map_err(|_| Refusal::InvalidDkg)?;
        let transcript = group.transcript;
        self.pending = Some(Active { roster: roster.clone(), share, group });
        Ok(transcript)
    }

    fn commit(&mut self, roster_hash: &[u8; 32], transcript: &[u8; 32]) -> Result<(), Refusal> {
        let matches = self
            .pending
            .as_ref()
            .is_some_and(|p| &p.roster.hash() == roster_hash && &p.group.transcript == transcript);
        if !matches {
            return Err(Refusal::InvalidDkg);
        }
        self.active = self.pending.take();
        Ok(())
    }

    fn label(roster: &Roster, record: &RecordRef) -> Vec<u8> {
        RecordAad {
            vault_id: roster.vault_id.clone(),
            record_id: record.record_id.clone(),
            version: record.version,
            key_epoch: roster.key_epoch,
            schema: record.schema,
        }
        .encode()
    }

    fn decryption_share(
        &mut self,
        from: &DeviceId,
        record: &RecordRef,
        envelope: &[u8],
        now: u64,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Vec<u8>, Refusal> {
        let active = self.active.as_ref().ok_or(Refusal::NotReady)?;
        if from == &self.device_id() || active.roster.member_by_device(from).is_none() {
            return Err(Refusal::NotAMember);
        }
        let ciphertext = Ciphertext::from_bytes(envelope).map_err(|_| Refusal::BadRequest)?;
        let label = Self::label(&active.roster, record);
        // 暗号文がこの項目のものであることを確かめてから、認可の回数に数える。
        tpke::verify_ciphertext(&ciphertext, &label).map_err(|_| Refusal::BadRequest)?;
        self.policy.authorize(&from.to_hex(), &record.record_id, now).map_err(|denial| match denial {
            Denial::RateLimited { .. } => Refusal::RateLimited,
            _ => Refusal::Denied,
        })?;
        let share = tpke::partial_decrypt(&active.share, &ciphertext, &label, rng).map_err(|_| Refusal::BadRequest)?;
        Ok(share.to_bytes())
    }

    /// 相手 `from` からの要求を処理する。`now` は現在時刻（UNIX 秒）。
    pub fn handle(&mut self, from: &DeviceId, request: Request, now: u64, rng: &mut (impl RngCore + CryptoRng)) -> Response {
        let result = match request {
            Request::DkgDeal { roster_hash } => self
                .approved_for(&roster_hash, from)
                .cloned()
                .and_then(|roster| self.deal(&roster, rng))
                .map(Response::DkgContribution),
            Request::DkgFinalize { roster_hash, contributions } => self
                .approved_for(&roster_hash, from)
                .cloned()
                .and_then(|roster| self.finalize(&roster, &contributions))
                .map(|transcript| Response::DkgTranscript { transcript }),
            Request::DkgCommit { roster_hash, transcript } => self
                .approved_for(&roster_hash, from)
                .map(|_| ())
                .and_then(|()| self.commit(&roster_hash, &transcript))
                .map(|()| Response::DkgCommitted),
            Request::Decrypt { record, envelope } => {
                self.decryption_share(from, &record, &envelope, now, rng).map(Response::DecryptionShare)
            }
        };
        result.unwrap_or_else(Response::Refused)
    }

    /// 閾値公開鍵宛てに包む（保存時）。秘密鍵も他の端末も要らない。
    pub fn wrap(&self, record: &RecordRef, payload: &[u8], rng: &mut (impl RngCore + CryptoRng)) -> Result<Vec<u8>, SyncError> {
        let active = self.active.as_ref().ok_or(SyncError::NotReady)?;
        let label = Self::label(&active.roster, record);
        Ok(tpke::encrypt(&active.group.public_key, &label, payload, rng)?.to_bytes())
    }

    /// 自分の鍵断片と、相手から得た復号シェアを合成して中身を取り出す。
    pub fn unwrap(
        &self,
        record: &RecordRef,
        envelope: &[u8],
        peer_shares: &[Vec<u8>],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Vec<u8>, SyncError> {
        let active = self.active.as_ref().ok_or(SyncError::NotReady)?;
        let label = Self::label(&active.roster, record);
        let ciphertext = Ciphertext::from_bytes(envelope)?;
        let mut shares = vec![tpke::partial_decrypt(&active.share, &ciphertext, &label, rng)?];
        for bytes in peer_shares {
            shares.push(DecryptionShare::from_bytes(bytes).ok_or(threshold::ThresholdError::InvalidCiphertext)?);
        }
        Ok(tpke::combine(&active.group, &ciphertext, &label, &shares)?.to_vec())
    }
}

fn expect<T>(peer: &DeviceId, response: Response, pick: impl FnOnce(Response) -> Option<T>) -> Result<T, SyncError> {
    match response {
        Response::Refused(refusal) => Err(SyncError::Refused { peer: peer.to_hex(), refusal }),
        other => pick(other).ok_or_else(|| SyncError::Protocol(peer.to_hex())),
    }
}

/// 取りまとめ役として分散鍵生成を進める。全員の結果が一致したときだけ鍵を使い始める。
///
/// 事前に、全メンバーがそれぞれの端末で同じ名簿を承認していること。
pub fn run_dkg<P: HardwareKeyProvider>(
    me: &mut Node<P>,
    roster: &Roster,
    network: &mut impl Network,
    now: u64,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<GroupPublic, SyncError> {
    roster.validate()?;
    let my_id = me.device_id();
    roster.member_by_device(&my_id).ok_or(SyncError::NotInRoster)?;
    let roster_hash = roster.hash();
    // 自分宛ての要求は通信せずに自分で処理する。
    let mut ask = |me: &mut Node<P>, to: &DeviceId, request: Request, rng: &mut _| -> Result<Response, SyncError> {
        if to == &my_id {
            Ok(me.handle(&my_id, request, now, rng))
        } else {
            network.call(to, request)
        }
    };

    let mut contributions = Vec::new();
    for m in &roster.members {
        let response = ask(me, &m.device, Request::DkgDeal { roster_hash }, rng)?;
        let contribution = expect(&m.device, response, |r| match r {
            Response::DkgContribution(c) => Some(c),
            _ => None,
        })?;
        if contribution.dealer != m.participant {
            return Err(SyncError::Protocol(m.device.to_hex()));
        }
        contributions.push(contribution);
    }

    let mut transcript = None;
    for m in &roster.members {
        let request = Request::DkgFinalize { roster_hash, contributions: contributions.clone() };
        let response = ask(me, &m.device, request, rng)?;
        let theirs = expect(&m.device, response, |r| match r {
            Response::DkgTranscript { transcript } => Some(transcript),
            _ => None,
        })?;
        if *transcript.get_or_insert(theirs) != theirs {
            return Err(SyncError::TranscriptMismatch);
        }
    }
    let transcript = transcript.ok_or(SyncError::InvalidRoster)?;

    for m in &roster.members {
        let response = ask(me, &m.device, Request::DkgCommit { roster_hash, transcript }, rng)?;
        expect(&m.device, response, |r| matches!(r, Response::DkgCommitted).then_some(()))?;
    }
    me.group().cloned().ok_or(SyncError::NotReady)
}

/// 相手に復号シェアを依頼する。
pub fn request_decryption_share(
    network: &mut impl Network,
    peer: &DeviceId,
    record: &RecordRef,
    envelope: &[u8],
) -> Result<Vec<u8>, SyncError> {
    let response = network.call(peer, Request::Decrypt { record: record.clone(), envelope: envelope.to_vec() })?;
    expect(peer, response, |r| match r {
        Response::DecryptionShare(bytes) => Some(bytes),
        _ => None,
    })
}

/// テスト用: 同じプロセスの中で端末同士をつなぐ。
#[doc(hidden)]
pub struct LocalNetwork<'a, P: HardwareKeyProvider, R: RngCore + CryptoRng> {
    pub from: DeviceId,
    pub peers: BTreeMap<DeviceId, &'a mut Node<P>>,
    pub now: u64,
    pub rng: R,
}

impl<P: HardwareKeyProvider, R: RngCore + CryptoRng> Network for LocalNetwork<'_, P, R> {
    fn call(&mut self, to: &DeviceId, request: Request) -> Result<Response, SyncError> {
        let node = self.peers.get_mut(to).ok_or_else(|| SyncError::Unreachable(to.to_hex()))?;
        // 実際の通信と同じく、いったん直列化して渡す。
        let request: Request = decode(&encode(&request)).ok_or_else(|| SyncError::Protocol(to.to_hex()))?;
        let response = node.handle(&self.from, request, self.now, &mut self.rng);
        decode(&encode(&response)).ok_or_else(|| SyncError::Protocol(to.to_hex()))
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use hardware_security::SecureEnclave;
    use rand_core::OsRng;

    type TestNode = Node<SecureEnclave>;

    fn nodes(n: usize) -> Option<Vec<TestNode>> {
        if SecureEnclave::new().is_err() {
            eprintln!("Secure Enclave is not available here; skipping");
            return None;
        }
        Some((0..n).map(|_| Node::new(SecureEnclave::new().unwrap(), &mut OsRng).unwrap()).collect())
    }

    fn roster(nodes: &[TestNode], threshold: u16) -> Roster {
        Roster {
            vault_id: "vault-1".into(),
            key_epoch: 1,
            threshold,
            members: nodes.iter().enumerate().map(|(i, n)| n.member(i as u16 + 1)).collect(),
        }
    }

    /// `nodes[0]` を取りまとめ役（かつ要求者）にし、残りを通信相手にする。
    fn split(nodes: &mut [TestNode]) -> (&mut TestNode, LocalNetwork<'_, SecureEnclave, OsRng>) {
        let (me, others) = nodes.split_first_mut().unwrap();
        let from = me.device_id();
        let peers = others.iter_mut().map(|n| (n.device_id(), n)).collect();
        (me, LocalNetwork { from, peers, now: 0, rng: OsRng })
    }

    fn grant(records: &[&str]) -> Grant {
        Grant {
            records: records.iter().map(|r| r.to_string()).collect(),
            max_per_window: 2,
            window_secs: 60,
            max_distinct_records: 5,
            expires_at: 1_000_000,
        }
    }

    fn record(id: &str) -> RecordRef {
        RecordRef { record_id: id.into(), version: 1, schema: 2 }
    }

    /// 3 台で鍵を作り、全員が同じ公開鍵に到達した状態にする。
    fn ready() -> Option<(Vec<TestNode>, Roster)> {
        let mut nodes = nodes(3)?;
        let roster = roster(&nodes, 2);
        for n in &mut nodes {
            n.approve_roster(roster.clone()).unwrap();
        }
        let (me, mut network) = split(&mut nodes);
        let group = run_dkg(me, &roster, &mut network, 0, &mut OsRng).unwrap();
        for n in &nodes {
            assert_eq!(n.group(), Some(&group));
        }
        Some((nodes, roster))
    }

    #[test]
    fn three_devices_generate_a_key_and_two_of_them_decrypt() {
        let Some((mut nodes, _)) = ready() else { return };
        let requester = nodes[0].device_id();
        nodes[1].set_grant(&requester, grant(&["github"]));
        nodes[2].set_grant(&requester, grant(&["github"]));

        let envelope = nodes[0].wrap(&record("github"), b"dek-bytes", &mut OsRng).unwrap();
        // 自分の鍵断片だけでは開けない
        assert_eq!(
            nodes[0].unwrap(&record("github"), &envelope, &[], &mut OsRng),
            Err(SyncError::Threshold(threshold::ThresholdError::NotEnoughShares { needed: 2, got: 1 }))
        );
        // どちらの相手の協力でも開ける
        for peer in [1, 2] {
            let peer_id = nodes[peer].device_id();
            let (me, mut network) = split(&mut nodes);
            let share = request_decryption_share(&mut network, &peer_id, &record("github"), &envelope).unwrap();
            assert_eq!(me.unwrap(&record("github"), &envelope, &[share], &mut OsRng).unwrap(), b"dek-bytes");
        }
    }

    #[test]
    fn peers_enforce_their_own_policy() {
        let Some((mut nodes, _)) = ready() else { return };
        let requester = nodes[0].device_id();
        let peer = nodes[1].device_id();
        let github = nodes[0].wrap(&record("github"), b"a", &mut OsRng).unwrap();
        let bank = nodes[0].wrap(&record("bank"), b"b", &mut OsRng).unwrap();
        let (_, mut network) = split(&mut nodes);
        let refused = |r| Err(SyncError::Refused { peer: peer.to_hex(), refusal: r });

        // 許可がなければ応じない（デフォルト拒否）
        assert_eq!(request_decryption_share(&mut network, &peer, &record("github"), &github), refused(Refusal::Denied));
        network.peers.get_mut(&peer).unwrap().set_grant(&requester, grant(&["github"]));
        assert!(request_decryption_share(&mut network, &peer, &record("github"), &github).is_ok());
        // 許可されていない項目
        assert_eq!(request_decryption_share(&mut network, &peer, &record("bank"), &bank), refused(Refusal::Denied));
        // 許可された項目だと偽って、別の項目の鍵包を渡す
        assert_eq!(request_decryption_share(&mut network, &peer, &record("github"), &bank), refused(Refusal::BadRequest));
        // 連続要求
        assert!(request_decryption_share(&mut network, &peer, &record("github"), &github).is_ok());
        assert_eq!(
            request_decryption_share(&mut network, &peer, &record("github"), &github),
            refused(Refusal::RateLimited)
        );
    }

    #[test]
    fn outsiders_get_nothing() {
        let Some((mut nodes, roster)) = ready() else { return };
        let envelope = nodes[0].wrap(&record("github"), b"a", &mut OsRng).unwrap();
        let outsider = Node::new(SecureEnclave::new().unwrap(), &mut OsRng).unwrap();
        let outsider_id = outsider.device_id();
        let peer = &mut nodes[1];
        peer.set_grant(&outsider_id, grant(&["github"]));
        let ask = |peer: &mut TestNode, request| peer.handle(&outsider_id, request, 0, &mut OsRng);

        let decrypt = Request::Decrypt { record: record("github"), envelope };
        assert_eq!(ask(peer, decrypt), Response::Refused(Refusal::NotAMember));
        // 承認済みの名簿を使った鍵の作り直しも、メンバー以外からは受け付けない
        assert_eq!(ask(peer, Request::DkgDeal { roster_hash: roster.hash() }), Response::Refused(Refusal::NotAMember));
    }

    #[test]
    fn a_roster_the_user_did_not_approve_is_refused() {
        let Some(mut nodes) = nodes(3) else { return };
        let honest = roster(&nodes, 2);
        // 取りまとめ役が、攻撃者の端末を紛れ込ませた名簿で鍵を作ろうとする
        let attacker = Node::new(SecureEnclave::new().unwrap(), &mut OsRng).unwrap();
        let mut padded = honest.clone();
        padded.members.push(attacker.member(4));

        for n in &mut nodes[1..] {
            n.approve_roster(honest.clone()).unwrap();
        }
        // 取りまとめ役の端末だけが、水増しした名簿を承認している
        nodes[0].approve_roster(padded.clone()).unwrap();

        let peer = nodes[1].device_id();
        let (me, mut network) = split(&mut nodes);
        assert_eq!(
            run_dkg(me, &padded, &mut network, 0, &mut OsRng),
            Err(SyncError::Refused { peer: peer.to_hex(), refusal: Refusal::RosterNotApproved })
        );
    }

    #[test]
    fn a_coordinator_cannot_read_or_swap_other_devices_shares() {
        let Some(mut nodes) = nodes(3) else { return };
        let roster = roster(&nodes, 2);
        for n in &mut nodes {
            n.approve_roster(roster.clone()).unwrap();
        }
        let hash = roster.hash();
        let ids: Vec<DeviceId> = nodes.iter().map(Node::device_id).collect();
        let mut contributions: Vec<DkgContribution> = nodes
            .iter_mut()
            .map(|n| match n.handle(&ids[0], Request::DkgDeal { roster_hash: hash }, 0, &mut OsRng) {
                Response::DkgContribution(c) => c,
                other => panic!("{other:?}"),
            })
            .collect();

        // 取りまとめ役（端末 1）は、端末 2 → 端末 3 宛ての鍵断片を自分の鍵では開けない
        let for_three = &contributions[1].sealed_shares.iter().find(|(r, _)| *r == 3).unwrap().1;
        let sealed = DeviceSealed::from_bytes(for_three).unwrap();
        let aad = share_aad(&hash, 2, 3);
        assert!(open_on_device(&nodes[0].provider, &nodes[0].transport, &[], &aad, &sealed, "test").is_err());

        // 取りまとめ役が端末 2 の寄与を書き換えると、署名の検証で止まる
        let original = contributions[1].clone();
        contributions[1].sealed_shares.swap(0, 1);
        let finalize = |nodes: &mut Vec<TestNode>, contributions: &Vec<DkgContribution>| {
            let request = Request::DkgFinalize { roster_hash: hash, contributions: contributions.clone() };
            nodes[2].handle(&ids[0], request, 0, &mut OsRng)
        };
        assert_eq!(finalize(&mut nodes, &contributions), Response::Refused(Refusal::InvalidDkg));
        // 端末 2 の寄与を自分のもので置き換えても止まる
        contributions[1] = DkgContribution { dealer: 2, ..contributions[0].clone() };
        assert_eq!(finalize(&mut nodes, &contributions), Response::Refused(Refusal::InvalidDkg));
        contributions[1] = original;
        assert!(matches!(finalize(&mut nodes, &contributions), Response::DkgTranscript { .. }));
        // 全員の一致を確かめる前（commit 前）は鍵を使い始めない
        assert!(nodes[2].group().is_none());
        let wrong = Request::DkgCommit { roster_hash: hash, transcript: [0; 32] };
        assert_eq!(nodes[2].handle(&ids[0], wrong, 0, &mut OsRng), Response::Refused(Refusal::InvalidDkg));
        assert!(nodes[2].group().is_none());
    }

    #[test]
    fn wire_form_round_trips() {
        let request = Request::Decrypt { record: record("github"), envelope: vec![1, 2, 3] };
        assert_eq!(decode::<Request>(&encode(&request)), Some(request));
        assert_eq!(decode::<Request>(b"garbage"), None);
    }
}
