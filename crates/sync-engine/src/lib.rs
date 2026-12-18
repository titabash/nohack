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
//! - **一覧用の鍵の配布**: [`distribute_vault_keys`] が、題名などを開くための鍵を各端末の
//!   ハードウェア鍵宛てに封印して配る。受け取った端末は、解錠用の鍵で封印し直して保存する。
//! - **項目の同期**: 暗号化済みの項目を端末間でやり取りする（[`shared::SharedVault::pull`]）。
//! - **状態の保存**: [`Node::save`] / [`Node::load`]。鍵断片と端末の署名鍵はハードウェア鍵で
//!   封印して保存する。
//!
//! 未監査。端末の追加・失効（鍵世代の更新）は未実装。相手への許可の使用量は再起動で 0 に戻る。

#![forbid(unsafe_code)]

pub mod shared;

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
use storage::{RecordRow, Store};
use threshold::{ParticipantId, RistrettoPoint, Scalar};
use zeroize::Zeroizing;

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
    /// 復号シェアを出すたびに、その端末の利用者の確認を求める端末か（スマートフォンなど）。
    /// 名簿の一部なので、確認コードの読み合わせで全員が同じ値を承認する。
    #[serde(default)]
    pub guarded: bool,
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
            encoding::put(&mut buf, &[u8::from(m.guarded)]);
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

/// 復号シェアを何に使うかの説明。利用者の確認を求める端末が、確認画面に出す。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Purpose {
    /// 操作の種類（"agent_fill"、"passkey_get" など）。
    pub kind: String,
    /// 依頼元が名乗った名前（AI エージェントなど）。確かめる手段はない。
    pub agent: String,
    /// 使う先のサイト。依頼した端末のブラウザの報告で、応じる端末からは確かめられない。
    pub origin: String,
    /// AI エージェントが申告した作業の説明。確かめる手段はない。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub note: String,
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
    /// 復号シェアの依頼。`purpose` は、利用者の確認を求める端末が画面に出す説明。
    Decrypt {
        record: RecordRef,
        envelope: Vec<u8>,
        #[serde(default)]
        purpose: Option<Purpose>,
    },
    /// 一覧用の鍵の配布。秘密鍵は宛先端末のハードウェア鍵宛てに封印してある。
    VaultKeys { roster_hash: [u8; 32], keys: VaultKeys },
    /// 端末の構成の提案。受け取った端末は、利用者が確認して承認するまで何もしない。
    ProposeRoster { roster: Roster, address_book: Vec<(DeviceId, Vec<u8>)> },
    /// 持っている項目の一覧（識別子と版）。
    SyncList,
    /// 項目の取得。
    SyncGet { ids: Vec<String> },
}

/// 一覧用の鍵と復旧公開鍵。`sealed_index_secret` は配布時には宛先の受け取り用の鍵宛て、
/// 保存時にはその端末の解錠用の鍵宛てに封印されている。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct VaultKeys {
    pub index_public: [u8; 32],
    pub recovery_public: [u8; 32],
    pub sealed_index_secret: Vec<u8>,
}

/// 通信で運ぶ項目 1 件（暗号化済み）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireRow {
    pub id: String,
    pub version: u64,
    pub key_epoch: u64,
    pub deleted: bool,
    pub meta: Vec<u8>,
    pub secret: Vec<u8>,
    pub updated_at: u64,
}

impl From<RecordRow> for WireRow {
    fn from(r: RecordRow) -> Self {
        Self { id: r.id, version: r.version, key_epoch: r.key_epoch, deleted: r.deleted, meta: r.meta, secret: r.secret, updated_at: r.updated_at }
    }
}

impl From<WireRow> for RecordRow {
    fn from(r: WireRow) -> Self {
        Self { id: r.id, version: r.version, key_epoch: r.key_epoch, deleted: r.deleted, meta: r.meta, secret: r.secret, updated_at: r.updated_at }
    }
}

/// 1 回の取得で返す項目数の上限。
const MAX_ROWS_PER_REQUEST: usize = 200;

fn index_aad(roster_hash: &[u8; 32], recipient: &DeviceId) -> Vec<u8> {
    encoding::concat(&[b"nohack/vault-keys/index/v1", roster_hash, &recipient.0])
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
    Accepted,
    SyncHeads(Vec<(String, u64)>),
    SyncRows(Vec<WireRow>),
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
    #[error("vault is locked")]
    Locked,
    #[error("item not found")]
    NotFound,
    #[error("no other device agreed to help decrypt this item")]
    NoPeerAgreed,
    #[error("stored state is missing or corrupt")]
    State,
    #[error("vault data error: {0}")]
    Vault(String),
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
    share: Share,
    group: GroupPublic,
}

/// この端末の鍵断片の持ち方。
enum Share {
    /// メモリに持つ。他の端末の要求に、認可器の判断だけで応じられる。
    Open(KeyShare),
    /// 解錠用の鍵宛てに封印したまま持つ。使うたびに、その鍵の条件（本人確認）を通す。
    Guarded(Vec<u8>),
}

/// 利用者の確認を待っている復号シェアの依頼。検証は済んでいる。
///
/// 鍵断片は封印されたままで、[`GuardedDecrypt::share`] が解錠用の鍵で開く。その鍵が
/// 本人確認を求めるなら、確認が通らない限りシェアは作れない（ハードウェアが強制する）。
pub struct GuardedDecrypt {
    pub from: DeviceId,
    pub record: RecordRef,
    pub purpose: Option<Purpose>,
    unlock: KeyHandle,
    sealed: Vec<u8>,
    envelope: Vec<u8>,
    label: Vec<u8>,
}

impl GuardedDecrypt {
    /// 鍵断片を開いて復号シェアを作る。端末の状態を握らずに呼べる。
    pub fn share(
        &self,
        provider: &impl HardwareKeyProvider,
        reason: &str,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Vec<u8>, SyncError> {
        let share = open_guarded(provider, &self.unlock, &self.sealed, reason)?;
        let ciphertext = Ciphertext::from_bytes(&self.envelope)?;
        Ok(tpke::partial_decrypt(&share, &ciphertext, &self.label, rng)?.to_bytes())
    }
}

fn open_guarded(
    provider: &impl HardwareKeyProvider,
    unlock: &KeyHandle,
    sealed: &[u8],
    reason: &str,
) -> Result<KeyShare, SyncError> {
    let sealed = DeviceSealed::from_bytes(sealed).map_err(|_| SyncError::State)?;
    let bytes = open_on_device(provider, unlock, &[], GUARDED_SHARE_AAD, &sealed, reason)?;
    KeyShare::from_bytes(&bytes).ok_or(SyncError::State)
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
    /// 設定した許可の控え（保存用）。
    grants: BTreeMap<String, Grant>,
    identity_seed: Zeroizing<[u8; 32]>,
    /// 解錠用の鍵。一覧用の鍵をこの鍵宛てに封印して保存する。
    unlock: KeyHandle,
    vault_keys: Option<VaultKeys>,
    /// 同期に応じるための項目の置き場。
    store: Option<Store>,
    /// 利用者の確認を待っている構成の提案。
    proposal: Option<Proposal>,
    /// 保存が必要な変更のたびに増える番号。
    revision: u64,
    /// 復号シェアを出すたびに、この端末の利用者の確認を求めるか。
    guarded: bool,
    /// 配り終えていない一覧用の鍵と復旧断片（[`distribute_vault_keys`] のやり直し用）。
    key_setup: Option<KeySetup>,
}

/// 配っている途中の一覧用の鍵と復旧断片。
///
/// 配布が途中で失敗したとき、やり直しで同じ鍵を配るためにメモリにだけ持つ（保存しない）。
/// 受け取り済みの端末は別の鍵への差し替えを断るので、作り直した鍵では続きができない。
/// 全員に配り終えたら消す。
struct KeySetup {
    roster_hash: [u8; 32],
    index_secret: Zeroizing<Scalar>,
    recovery_public: [u8; 32],
    shares: Vec<Zeroizing<String>>,
}

/// 他の端末から届いた構成の提案。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Proposal {
    pub from: DeviceId,
    pub roster: Roster,
    /// 各メンバーの接続先（通信層が解釈する値）。
    pub address_book: Vec<(DeviceId, Vec<u8>)>,
}

/// 一覧用の鍵を取り出すための値（封印されたままの鍵と、解錠用の鍵への参照）。秘密は含まない。
pub struct IndexSecretOpener {
    unlock: KeyHandle,
    sealed: Vec<u8>,
}

impl IndexSecretOpener {
    /// 解錠用の鍵で封印を開く。鍵が本人確認を求める場合はここで確認画面が出る。
    pub fn open(&self, provider: &impl HardwareKeyProvider, reason: &str) -> Result<Zeroizing<Scalar>, SyncError> {
        let sealed = DeviceSealed::from_bytes(&self.sealed).map_err(|_| SyncError::State)?;
        let bytes = open_on_device(provider, &self.unlock, &[], b"nohack/index-key/v1", &sealed, reason)?;
        let bytes: [u8; 32] = bytes.as_slice().try_into().map_err(|_| SyncError::State)?;
        let secret = Option::<Scalar>::from(Scalar::from_canonical_bytes(bytes)).ok_or(SyncError::State)?;
        Ok(Zeroizing::new(secret))
    }
}

/// 分散 Vault を扱うのに必要な公開情報。
pub struct VaultContext {
    pub vault_id: String,
    pub key_epoch: u64,
    pub threshold_public: RistrettoPoint,
    pub index_public: RistrettoPoint,
    pub recovery_public: recovery_engine::RecoveryPublicKey,
    /// 自分以外のメンバー。
    pub peers: Vec<DeviceId>,
    /// そのうち、復号に応じる前に利用者の確認を求める端末。
    pub guarded_peers: Vec<DeviceId>,
}

fn point(bytes: &[u8; 32]) -> Option<RistrettoPoint> {
    curve25519_dalek::ristretto::CompressedRistretto(*bytes).decompress()
}

impl<P: HardwareKeyProvider> Node<P> {
    /// 端末の鍵を作る。鍵断片を受け取る鍵はハードウェア内に作り、取り出せない。
    /// `unlock_protection` は解錠の条件。人が使う端末では `UserVerification` にする。
    pub fn new(
        provider: P,
        unlock_protection: KeyProtection,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Self, SyncError> {
        let mut seed = [0u8; 32];
        rng.fill_bytes(&mut seed);
        Self::with_identity(provider, &seed, unlock_protection)
    }

    /// 既にある端末の署名鍵（Ed25519 の種）を使う。P2P 通信の接続鍵と同じ鍵にして、
    /// 「通信相手」と「名簿上の端末」を同じ識別子で結び付ける。
    pub fn with_identity(
        provider: P,
        identity_seed: &[u8; 32],
        unlock_protection: KeyProtection,
    ) -> Result<Self, SyncError> {
        // 鍵断片の受け取りは他の端末からの要求で起きるので、本人確認なしで使える鍵にする。
        let transport = provider.generate(KeyPurpose::KeyAgreement, KeyProtection::DeviceOnly)?;
        let transport_public = provider.public_key(&transport)?;
        let unlock = provider.generate(KeyPurpose::KeyAgreement, unlock_protection)?;
        Ok(Self {
            grants: BTreeMap::new(),
            identity_seed: Zeroizing::new(*identity_seed),
            unlock,
            vault_keys: None,
            store: None,
            proposal: None,
            revision: 0,
            guarded: false,
            key_setup: None,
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

    /// 復号シェアを出すたびに、この端末の利用者の確認を求めるようにする（元には戻せない）。
    ///
    /// 鍵断片を解錠用の鍵宛てに封印し直し、メモリから消す。以後は [`Node::handle`] では
    /// シェアを出さず、[`Node::prepare_decrypt`] と [`GuardedDecrypt::share`] を通す。
    /// 人が持ち歩く端末（スマートフォン）で、鍵を作る前に呼ぶ。
    pub fn guard(&mut self, rng: &mut (impl RngCore + CryptoRng)) -> Result<(), SyncError> {
        self.guarded = true;
        self.revision += 1;
        self.seal_share(rng)
    }

    pub fn is_guarded(&self) -> bool {
        self.guarded
    }

    fn seal_share(&mut self, rng: &mut (impl RngCore + CryptoRng)) -> Result<(), SyncError> {
        let Some(active) = self.active.as_mut() else { return Ok(()) };
        if let Share::Open(share) = &active.share {
            let unlock_public = self.provider.public_key(&self.unlock)?;
            let sealed = seal_to_public_key(&unlock_public, &[], GUARDED_SHARE_AAD, &share.to_bytes(), rng)?;
            active.share = Share::Guarded(sealed.to_bytes());
        }
        Ok(())
    }

    pub fn device_id(&self) -> DeviceId {
        DeviceId(self.signing.verifying_key().to_bytes())
    }

    /// 名簿に載せる自分の情報。
    pub fn member(&self, participant: u16) -> Member {
        Member { device: self.device_id(), participant, transport_key: self.transport_public.clone(), guarded: self.guarded }
    }

    /// 利用者がこの端末で名簿を承認する。画面で [`Roster::fingerprint`] を読み合わせた後に呼ぶ。
    pub fn approve_roster(&mut self, roster: Roster) -> Result<(), SyncError> {
        roster.validate()?;
        let me = roster.member_by_device(&self.device_id()).ok_or(SyncError::NotInRoster)?;
        // 名簿に書かれた「確認を求める端末か」が、この端末の実際の動きと合っていること。
        if me.transport_key != self.transport_public || me.guarded != self.guarded {
            return Err(SyncError::InvalidRoster);
        }
        self.approved = Some(roster);
        self.pending = None;
        self.revision += 1;
        Ok(())
    }

    /// この端末の利用者が承認した名簿。
    pub fn approved_roster(&self) -> Option<&Roster> {
        self.approved.as_ref()
    }

    /// 保存が必要な変更のたびに増える番号。前回保存したときの値と比べて、保存するか決める。
    pub fn revision(&self) -> u64 {
        self.revision
    }

    /// 利用者の確認を待っている構成の提案。
    pub fn proposal(&self) -> Option<&Proposal> {
        self.proposal.as_ref()
    }

    /// 利用者が提案を承認した。名簿を承認済みにして、各メンバーの接続先を返す。
    pub fn accept_proposal(&mut self) -> Result<Vec<(DeviceId, Vec<u8>)>, SyncError> {
        let proposal = self.proposal.take().ok_or(SyncError::NotReady)?;
        self.approve_roster(proposal.roster)?;
        Ok(proposal.address_book)
    }

    pub fn reject_proposal(&mut self) {
        self.proposal = None;
    }

    fn receive_proposal(&mut self, from: &DeviceId, roster: Roster, address_book: Vec<(DeviceId, Vec<u8>)>) -> Result<(), Refusal> {
        // 既に鍵を持っている端末は、新しい構成の提案を受け付けない（端末の追加・失効は別の手順）。
        if self.active.is_some() {
            return Err(Refusal::Denied);
        }
        // 先に届いた提案を、後から来たもので上書きさせない。利用者が拒否すれば次を受け付ける。
        if self.proposal.is_some() {
            return Err(Refusal::Denied);
        }
        let valid = roster.validate().is_ok()
            && roster.member_by_device(from).is_some()
            && roster
                .member_by_device(&self.device_id())
                .is_some_and(|m| m.transport_key == self.transport_public && m.guarded == self.guarded)
            && address_book.len() <= roster.members.len();
        if !valid {
            return Err(Refusal::BadRequest);
        }
        self.proposal = Some(Proposal { from: *from, roster, address_book });
        Ok(())
    }

    /// 相手の端末に与える許可を設定する。利用者の明示的な操作として呼ぶ。
    pub fn set_grant(&mut self, peer: &DeviceId, grant: Grant) {
        self.revision += 1;
        self.grants.insert(peer.to_hex(), grant.clone());
        self.policy.set_grant(&peer.to_hex(), grant);
    }

    /// まだ許可を設定していないメンバーに `default` を設定する。ペアリングの完了時に呼ぶ。
    pub fn ensure_default_grants(&mut self, default: &Grant) {
        let me = self.device_id();
        let peers: Vec<DeviceId> = match &self.active {
            Some(a) => a.roster.members.iter().map(|m| m.device).filter(|d| d != &me).collect(),
            None => return,
        };
        for peer in peers {
            if !self.grants.contains_key(&peer.to_hex()) {
                self.set_grant(&peer, default.clone());
            }
        }
    }

    /// P2P 通信の接続鍵にも使う、端末の署名鍵の種。
    pub fn identity_seed(&self) -> &[u8; 32] {
        &self.identity_seed
    }

    /// 同期に応じるための項目の置き場をつなぐ。
    pub fn attach_store(&mut self, store: Store) {
        self.store = Some(store);
    }

    /// 分散 Vault の公開情報。鍵生成と一覧用の鍵の配布が済んでいれば返る。
    pub fn vault_context(&self) -> Option<VaultContext> {
        let active = self.active.as_ref()?;
        let keys = self.vault_keys.as_ref()?;
        let me = self.device_id();
        Some(VaultContext {
            vault_id: active.roster.vault_id.clone(),
            key_epoch: active.roster.key_epoch,
            threshold_public: active.group.public_key,
            index_public: point(&keys.index_public)?,
            recovery_public: recovery_engine::RecoveryPublicKey(point(&keys.recovery_public)?),
            peers: active.roster.members.iter().map(|m| m.device).filter(|d| d != &me).collect(),
            guarded_peers: active.roster.members.iter().filter(|m| m.guarded && m.device != me).map(|m| m.device).collect(),
        })
    }

    /// 一覧用の鍵を取り出す。解錠用の鍵が本人確認を求める場合はここで確認画面が出る。
    pub fn open_index_secret(&self, reason: &str) -> Result<Zeroizing<Scalar>, SyncError> {
        self.index_secret_opener()?.open(&self.provider, reason)
    }

    /// 一覧用の鍵を取り出すのに必要な値だけを取り出す。本人確認の画面が出ている間、
    /// 端末の状態を握り続けないために使う。
    pub fn index_secret_opener(&self) -> Result<IndexSecretOpener, SyncError> {
        let keys = self.vault_keys.as_ref().ok_or(SyncError::NotReady)?;
        Ok(IndexSecretOpener { unlock: self.unlock.clone(), sealed: keys.sealed_index_secret.clone() })
    }

    /// 一覧用の鍵を受け取って保存する。解錠用の鍵宛てに封印し直すので、以後は解錠しないと使えない。
    fn install_vault_keys(
        &mut self,
        roster_hash: &[u8; 32],
        keys: &VaultKeys,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(), Refusal> {
        let matches = self.active.as_ref().is_some_and(|a| &a.roster.hash() == roster_hash);
        if !matches {
            return Err(Refusal::NotReady);
        }
        // 既にある鍵を後から差し替えさせない。同じ鍵がもう一度届いた場合（取りまとめ役が、途中で
        // 失敗した配布をやり直した）は、何も変えずに受け取り済みと答える。
        if let Some(installed) = &self.vault_keys {
            let same = installed.index_public == keys.index_public && installed.recovery_public == keys.recovery_public;
            return if same { Ok(()) } else { Err(Refusal::Denied) };
        }
        let sealed = DeviceSealed::from_bytes(&keys.sealed_index_secret).map_err(|_| Refusal::BadRequest)?;
        let aad = index_aad(roster_hash, &self.device_id());
        let secret = open_on_device(&self.provider, &self.transport, &[], &aad, &sealed, "一覧用の鍵の受け取り")
            .map_err(|_| Refusal::BadRequest)?;
        let scalar = <[u8; 32]>::try_from(secret.as_slice())
            .ok()
            .and_then(|b| Option::<Scalar>::from(Scalar::from_canonical_bytes(b)))
            .ok_or(Refusal::BadRequest)?;
        if RistrettoPoint::mul_base(&scalar).compress().to_bytes() != keys.index_public || point(&keys.recovery_public).is_none() {
            return Err(Refusal::BadRequest);
        }
        let unlock_public = self.provider.public_key(&self.unlock).map_err(|_| Refusal::Internal)?;
        let resealed = seal_to_public_key(&unlock_public, &[], b"nohack/index-key/v1", &secret, rng).map_err(|_| Refusal::Internal)?;
        self.vault_keys = Some(VaultKeys {
            index_public: keys.index_public,
            recovery_public: keys.recovery_public,
            sealed_index_secret: resealed.to_bytes(),
        });
        self.revision += 1;
        Ok(())
    }

    fn is_peer(&self, from: &DeviceId) -> Result<(), Refusal> {
        let active = self.active.as_ref().ok_or(Refusal::NotReady)?;
        (from != &self.device_id() && active.roster.member_by_device(from).is_some()).then_some(()).ok_or(Refusal::NotAMember)
    }

    fn sync_heads(&self) -> Result<Vec<(String, u64)>, Refusal> {
        let store = self.store.as_ref().ok_or(Refusal::NotReady)?;
        let rows = store.records(true).map_err(|_| Refusal::Internal)?;
        Ok(rows.into_iter().map(|r| (r.id, r.version)).collect())
    }

    fn sync_rows(&self, ids: &[String]) -> Result<Vec<WireRow>, Refusal> {
        let store = self.store.as_ref().ok_or(Refusal::NotReady)?;
        if ids.len() > MAX_ROWS_PER_REQUEST {
            return Err(Refusal::BadRequest);
        }
        let mut rows = Vec::new();
        for id in ids {
            if let Some(row) = store.record(id).map_err(|_| Refusal::Internal)? {
                rows.push(row.into());
            }
        }
        Ok(rows)
    }

    pub fn group(&self) -> Option<&GroupPublic> {
        self.active.as_ref().map(|a| &a.group)
    }

    fn approved_for(&self, roster_hash: &[u8; 32], from: &DeviceId) -> Result<&Roster, Refusal> {
        let roster = self.approved.as_ref().filter(|r| &r.hash() == roster_hash).ok_or(Refusal::RosterNotApproved)?;
        roster.member_by_device(from).map(|_| roster).ok_or(Refusal::NotAMember)
    }

    /// この名簿で使い始めた鍵。
    fn active_for(&self, roster_hash: &[u8; 32]) -> Option<&Active> {
        self.active.as_ref().filter(|a| &a.roster.hash() == roster_hash)
    }

    /// この名簿の鍵を既に使い始めていたら、鍵生成のやり直しを断る。
    ///
    /// 鍵を作り直すと、この端末の鍵断片と公開鍵が置き換わり、既にある項目を開けなくなる。
    /// 名簿のメンバー（乗っ取られた端末を含む）からの要求だけで、それを起こさせない。
    fn refuse_if_active(&self, roster_hash: &[u8; 32]) -> Result<(), Refusal> {
        self.active_for(roster_hash).map_or(Ok(()), |_| Err(Refusal::Denied))
    }

    fn deal(&self, roster: &Roster, rng: &mut (impl RngCore + CryptoRng)) -> Result<DkgContribution, Refusal> {
        let roster_hash = roster.hash();
        self.refuse_if_active(&roster_hash)?;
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
        self.refuse_if_active(&roster_hash)?;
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
        self.pending = Some(Active { roster: roster.clone(), share: Share::Open(share), group });
        Ok(transcript)
    }

    fn commit(
        &mut self,
        roster_hash: &[u8; 32],
        transcript: &[u8; 32],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(), Refusal> {
        // 既に使い始めている場合。取りまとめ役が、届かなかった確定の連絡を送り直したのなら
        // （同じ結果）、何も変えずに同じ返事をする。別の結果への差し替えは断る。
        if let Some(active) = self.active_for(roster_hash) {
            return if &active.group.transcript == transcript { Ok(()) } else { Err(Refusal::Denied) };
        }
        let matches = self
            .pending
            .as_ref()
            .is_some_and(|p| &p.roster.hash() == roster_hash && &p.group.transcript == transcript);
        if !matches {
            return Err(Refusal::InvalidDkg);
        }
        self.active = self.pending.take();
        self.revision += 1;
        if self.guarded {
            self.seal_share(rng).map_err(|_| Refusal::Internal)?;
        }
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

    /// 復号シェアの依頼を検証し、認可の回数に数える。暗号文とラベルを返す。
    fn check_decrypt(
        &mut self,
        from: &DeviceId,
        record: &RecordRef,
        envelope: &[u8],
        now: u64,
    ) -> Result<(Ciphertext, Vec<u8>), Refusal> {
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
        Ok((ciphertext, label))
    }

    fn decryption_share(
        &mut self,
        from: &DeviceId,
        record: &RecordRef,
        envelope: &[u8],
        now: u64,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Vec<u8>, Refusal> {
        // 利用者の確認を求める端末は、確認を通さない経路ではシェアを出さない。
        if self.guarded {
            return Err(Refusal::Denied);
        }
        let (ciphertext, label) = self.check_decrypt(from, record, envelope, now)?;
        let Some(Share::Open(share)) = self.active.as_ref().map(|a| &a.share) else { return Err(Refusal::Internal) };
        let share = tpke::partial_decrypt(share, &ciphertext, &label, rng).map_err(|_| Refusal::BadRequest)?;
        Ok(share.to_bytes())
    }

    /// 利用者の確認を求める端末で、復号シェアの依頼を受け付ける。検証と認可の回数の計上まで
    /// 行い、確認待ちの依頼を返す。シェアそのものは [`GuardedDecrypt::share`] が作る。
    pub fn prepare_decrypt(
        &mut self,
        from: &DeviceId,
        record: &RecordRef,
        envelope: &[u8],
        purpose: Option<Purpose>,
        now: u64,
    ) -> Result<GuardedDecrypt, Refusal> {
        let (_, label) = self.check_decrypt(from, record, envelope, now)?;
        let Some(Share::Guarded(sealed)) = self.active.as_ref().map(|a| &a.share) else { return Err(Refusal::Internal) };
        Ok(GuardedDecrypt {
            from: *from,
            record: record.clone(),
            purpose,
            unlock: self.unlock.clone(),
            sealed: sealed.clone(),
            envelope: envelope.to_vec(),
            label,
        })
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
                .and_then(|()| self.commit(&roster_hash, &transcript, rng))
                .map(|()| Response::DkgCommitted),
            Request::Decrypt { record, envelope, purpose: _ } => {
                self.decryption_share(from, &record, &envelope, now, rng).map(Response::DecryptionShare)
            }
            Request::VaultKeys { roster_hash, keys } => self
                .approved_for(&roster_hash, from)
                .map(|_| ())
                .and_then(|()| self.install_vault_keys(&roster_hash, &keys, rng))
                .map(|()| Response::Accepted),
            Request::ProposeRoster { roster, address_book } => {
                self.receive_proposal(from, roster, address_book).map(|()| Response::Accepted)
            }
            Request::SyncList => self.is_peer(from).and_then(|()| self.sync_heads()).map(Response::SyncHeads),
            Request::SyncGet { ids } => self.is_peer(from).and_then(|()| self.sync_rows(&ids)).map(Response::SyncRows),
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
        // 封印してある鍵断片は、ここで解錠用の鍵の条件（本人確認）を通して開く。
        let opened;
        let own = match &active.share {
            Share::Open(share) => share,
            Share::Guarded(sealed) => {
                opened = open_guarded(&self.provider, &self.unlock, sealed, "項目を開く")?;
                &opened
            }
        };
        let mut shares = vec![tpke::partial_decrypt(own, &ciphertext, &label, rng)?];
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
///
/// やり直し: 確定の連絡が一部の端末に届かずに失敗した場合は、もう一度呼ぶと、同じ鍵のまま
/// 残りの端末に確定の連絡を送り直す（鍵は作り直さない）。その端末が確定前の結果を失っていた
/// 場合（再起動など）は `InvalidDkg` で断られ、続きはできない。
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

    // 自分が既にこの名簿の鍵を使い始めているなら、前回は確定の途中で止まった。同じ結果で続きを行う。
    let resumed = me.active_for(&roster_hash).map(|a| a.group.transcript);

    let mut contributions = Vec::new();
    for m in roster.members.iter().filter(|_| resumed.is_none()) {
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

    let mut transcript = resumed;
    for m in roster.members.iter().filter(|_| resumed.is_none()) {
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

    // 自分を先に確定する。途中で失敗しても、どの結果で続きを行うかが自分の端末に残る。
    let me_first = roster.members.iter().filter(|m| m.device == my_id).chain(roster.members.iter().filter(|m| m.device != my_id));
    for m in me_first {
        let response = ask(me, &m.device, Request::DkgCommit { roster_hash, transcript }, rng)?;
        expect(&m.device, response, |r| matches!(r, Response::DkgCommitted).then_some(()))?;
    }
    me.group().cloned().ok_or(SyncError::NotReady)
}

/// 取りまとめ役として、一覧用の鍵と復旧鍵を作って全メンバーに配る。鍵生成の直後に 1 回だけ行う。
///
/// 復旧断片（2-of-3）と、一覧用の鍵を返す。復旧断片はここでしか得られないので、利用者に
/// 控えてもらうこと。一覧用の鍵は、作った端末をそのまま解錠済みにするために使う。
///
/// やり直し: 一部の端末に届かずに失敗した場合は、もう一度呼ぶと同じ鍵を配り直す（受け取り済みの
/// 端末はそのまま受け取り済みと答える）。配りかけの鍵と復旧断片は、それまでメモリにだけ持つ。
/// アプリを終了するとやり直せない。
pub fn distribute_vault_keys<P: HardwareKeyProvider>(
    me: &mut Node<P>,
    network: &mut impl Network,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(Vec<Zeroizing<String>>, Zeroizing<Scalar>), SyncError> {
    let roster = me.active.as_ref().map(|a| a.roster.clone()).ok_or(SyncError::NotReady)?;
    let roster_hash = roster.hash();
    let my_id = me.device_id();

    let resumed = me.key_setup.take().filter(|s| s.roster_hash == roster_hash);
    let mut keep = resumed.is_some();
    let setup = match resumed {
        Some(setup) => setup,
        None => {
            let index_secret = Zeroizing::new(Scalar::random(rng));
            let (recovery_secret, recovery_public) = recovery_engine::RecoverySecret::generate(rng);
            let shares = recovery_secret
                .split(2, 3, rng)
                .map_err(|e| SyncError::Vault(e.to_string()))?
                .iter()
                .map(recovery_engine::RecoveryShare::encode)
                .collect();
            drop(recovery_secret);
            KeySetup { roster_hash, index_secret, recovery_public: recovery_public.0.compress().to_bytes(), shares }
        }
    };
    let index_public = RistrettoPoint::mul_base(&setup.index_secret).compress().to_bytes();

    for m in &roster.members {
        let mut send = || -> Result<(), SyncError> {
            let aad = index_aad(&roster_hash, &m.device);
            let sealed = seal_to_public_key(&m.transport_key, &[], &aad, setup.index_secret.as_bytes(), rng)?;
            let keys = VaultKeys { index_public, recovery_public: setup.recovery_public, sealed_index_secret: sealed.to_bytes() };
            let request = Request::VaultKeys { roster_hash, keys };
            let response = if m.device == my_id { me.handle(&my_id, request, 0, rng) } else { network.call(&m.device, request)? };
            expect(&m.device, response, |r| matches!(r, Response::Accepted).then_some(()))
        };
        if let Err(e) = send() {
            // 誰かが受け取った後なら、やり直しで同じ鍵を配れるように取っておく。
            // 誰も受け取っていなければ捨てる（何にも使われていない鍵を持ち続けない）。
            if keep {
                me.key_setup = Some(setup);
            }
            return Err(e);
        }
        keep = true;
    }
    Ok((setup.shares, setup.index_secret))
}

#[derive(Serialize, Deserialize)]
struct SavedGrant {
    peer: String,
    records: Vec<String>,
    max_per_window: u64,
    window_secs: u64,
    max_distinct_records: u64,
    expires_at: u64,
}

#[derive(Serialize, Deserialize)]
struct SavedActive {
    roster: Roster,
    /// 封印した鍵断片。宛先は受け取り用のハードウェア鍵、`guarded_share` なら解錠用の鍵。
    sealed_share: Vec<u8>,
    #[serde(default)]
    guarded_share: bool,
    group: Vec<u8>,
}

#[derive(Serialize, Deserialize)]
struct Saved {
    /// 受け取り用のハードウェア鍵宛てに封印した署名鍵の種。
    sealed_identity: Vec<u8>,
    transport: Vec<u8>,
    unlock: Vec<u8>,
    approved: Option<Roster>,
    active: Option<SavedActive>,
    vault_keys: Option<VaultKeys>,
    grants: Vec<SavedGrant>,
    #[serde(default)]
    guarded: bool,
}

const STATE_KEY: &str = "node";
const IDENTITY_AAD: &[u8] = b"nohack/node/identity/v1";
const SHARE_AAD: &[u8] = b"nohack/node/key-share/v1";
const GUARDED_SHARE_AAD: &[u8] = b"nohack/node/guarded-key-share/v1";

impl<P: HardwareKeyProvider> Node<P> {
    /// 状態を保存する。秘密（署名鍵の種、鍵断片）はこの端末のハードウェア鍵宛てに封印する。
    pub fn save(&self, store: &Store, rng: &mut (impl RngCore + CryptoRng)) -> Result<(), SyncError> {
        let seal = |aad: &[u8], secret: &[u8], rng: &mut _| -> Result<Vec<u8>, SyncError> {
            Ok(seal_to_public_key(&self.transport_public, &[], aad, secret, rng)?.to_bytes())
        };
        let active = match &self.active {
            Some(a) => Some(SavedActive {
                roster: a.roster.clone(),
                sealed_share: match &a.share {
                    Share::Open(share) => seal(SHARE_AAD, &share.to_bytes(), rng)?,
                    Share::Guarded(sealed) => sealed.clone(),
                },
                guarded_share: matches!(a.share, Share::Guarded(_)),
                group: a.group.to_bytes(),
            }),
            None => None,
        };
        let saved = Saved {
            sealed_identity: seal(IDENTITY_AAD, self.identity_seed.as_slice(), rng)?,
            transport: self.transport.as_bytes().to_vec(),
            unlock: self.unlock.as_bytes().to_vec(),
            approved: self.approved.clone(),
            active,
            vault_keys: self.vault_keys.clone(),
            guarded: self.guarded,
            grants: self
                .grants
                .iter()
                .map(|(peer, g)| SavedGrant {
                    peer: peer.clone(),
                    records: g.records.iter().cloned().collect(),
                    max_per_window: g.max_per_window as u64,
                    window_secs: g.window_secs,
                    max_distinct_records: g.max_distinct_records as u64,
                    expires_at: g.expires_at,
                })
                .collect(),
        };
        store.set_header(STATE_KEY, &encode(&saved)).map_err(|_| SyncError::State)
    }

    /// 保存した状態から端末を復元する。保存がなければ None。別の端末のデータは開けない。
    pub fn load(provider: P, store: &Store) -> Result<Option<Self>, SyncError> {
        let Some(bytes) = store.header(STATE_KEY).map_err(|_| SyncError::State)? else { return Ok(None) };
        let saved: Saved = decode(&bytes).ok_or(SyncError::State)?;
        let transport = KeyHandle::from_bytes(KeyPurpose::KeyAgreement, saved.transport);
        let transport_public = provider.public_key(&transport)?;
        let open = |aad: &[u8], sealed: &[u8]| -> Result<Zeroizing<Vec<u8>>, SyncError> {
            let sealed = DeviceSealed::from_bytes(sealed).map_err(|_| SyncError::State)?;
            Ok(open_on_device(&provider, &transport, &[], aad, &sealed, "端末の状態の読み込み")?)
        };
        let seed: [u8; 32] = open(IDENTITY_AAD, &saved.sealed_identity)?.as_slice().try_into().map_err(|_| SyncError::State)?;
        let active = match saved.active {
            Some(a) => Some(Active {
                share: if a.guarded_share {
                    Share::Guarded(a.sealed_share)
                } else {
                    Share::Open(KeyShare::from_bytes(&open(SHARE_AAD, &a.sealed_share)?).ok_or(SyncError::State)?)
                },
                group: GroupPublic::from_bytes(&a.group).ok_or(SyncError::State)?,
                roster: a.roster,
            }),
            None => None,
        };
        let mut node = Self {
            signing: SigningKey::from_bytes(&seed),
            identity_seed: Zeroizing::new(seed),
            transport,
            transport_public,
            unlock: KeyHandle::from_bytes(KeyPurpose::KeyAgreement, saved.unlock),
            approved: saved.approved,
            pending: None,
            active,
            policy: PeerAuthorizer::new(),
            grants: BTreeMap::new(),
            vault_keys: saved.vault_keys,
            store: None,
            proposal: None,
            revision: 0,
            guarded: saved.guarded,
            key_setup: None,
            provider,
        };
        for g in saved.grants {
            let grant = Grant {
                records: g.records.into_iter().collect(),
                max_per_window: g.max_per_window as usize,
                window_secs: g.window_secs,
                max_distinct_records: g.max_distinct_records as usize,
                expires_at: g.expires_at,
            };
            node.policy.set_grant(&g.peer, grant.clone());
            node.grants.insert(g.peer, grant);
        }
        Ok(Some(node))
    }
}

/// 相手に復号シェアを依頼する。
pub fn request_decryption_share(
    network: &mut impl Network,
    peer: &DeviceId,
    record: &RecordRef,
    envelope: &[u8],
    purpose: Option<&Purpose>,
) -> Result<Vec<u8>, SyncError> {
    let request = Request::Decrypt { record: record.clone(), envelope: envelope.to_vec(), purpose: purpose.cloned() };
    let response = network.call(peer, request)?;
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
        Some((0..n).map(|_| Node::new(SecureEnclave::new().unwrap(), KeyProtection::DeviceOnly, &mut OsRng).unwrap()).collect())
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
            let share = request_decryption_share(&mut network, &peer_id, &record("github"), &envelope, None).unwrap();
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
        assert_eq!(request_decryption_share(&mut network, &peer, &record("github"), &github, None), refused(Refusal::Denied));
        network.peers.get_mut(&peer).unwrap().set_grant(&requester, grant(&["github"]));
        assert!(request_decryption_share(&mut network, &peer, &record("github"), &github, None).is_ok());
        // 許可されていない項目
        assert_eq!(request_decryption_share(&mut network, &peer, &record("bank"), &bank, None), refused(Refusal::Denied));
        // 許可された項目だと偽って、別の項目の鍵包を渡す
        assert_eq!(request_decryption_share(&mut network, &peer, &record("github"), &bank, None), refused(Refusal::BadRequest));
        // 連続要求
        assert!(request_decryption_share(&mut network, &peer, &record("github"), &github, None).is_ok());
        assert_eq!(
            request_decryption_share(&mut network, &peer, &record("github"), &github, None),
            refused(Refusal::RateLimited)
        );
    }

    #[test]
    fn a_guarded_device_gives_a_share_only_through_the_confirmed_path() {
        let Some(mut nodes) = nodes(3) else { return };
        // 端末 1 は「利用者の確認を求める端末」。鍵を作る前に決める。
        nodes[1].guard(&mut OsRng).unwrap();
        let roster = roster(&nodes, 2);
        for n in &mut nodes {
            n.approve_roster(roster.clone()).unwrap();
        }
        let (me, mut network) = split(&mut nodes);
        run_dkg(me, &roster, &mut network, 0, &mut OsRng).unwrap();
        let requester = nodes[0].device_id();
        let guarded = nodes[1].device_id();
        let envelope = nodes[0].wrap(&record("github"), b"dek-bytes", &mut OsRng).unwrap();
        let purpose = Purpose { kind: "agent_fill".into(), agent: "claude".into(), origin: "https://github.com".into(), note: String::new() };

        // 許可がなければ、確認の手前で断る
        assert!(matches!(nodes[1].prepare_decrypt(&requester, &record("github"), &envelope, None, 0), Err(Refusal::Denied)));
        nodes[1].set_grant(&requester, grant(&["github"]));

        // 許可があっても、確認を通さない経路ではシェアを出さない
        {
            let (_, mut network) = split(&mut nodes);
            assert_eq!(
                request_decryption_share(&mut network, &guarded, &record("github"), &envelope, Some(&purpose)),
                Err(SyncError::Refused { peer: guarded.to_hex(), refusal: Refusal::Denied })
            );
        }

        // 確認の経路: 依頼の内容が確認画面に届き、鍵断片を開いたときだけシェアができる
        let pending = nodes[1].prepare_decrypt(&requester, &record("github"), &envelope, Some(purpose.clone()), 0).unwrap();
        assert_eq!((pending.from, &pending.record, &pending.purpose), (requester, &record("github"), &Some(purpose)));
        let share = pending.share(&SecureEnclave::new().unwrap(), "test", &mut OsRng).unwrap();
        assert_eq!(nodes[0].unwrap(&record("github"), &envelope, &[share], &mut OsRng).unwrap(), b"dek-bytes");

        // 別の項目の鍵包は、確認の手前で断る
        let bank = nodes[0].wrap(&record("bank"), b"b", &mut OsRng).unwrap();
        assert!(matches!(nodes[1].prepare_decrypt(&requester, &record("github"), &bank, None, 0), Err(Refusal::BadRequest)));

        // 保存して読み直しても、鍵断片は封印されたままで、確認の経路だけが通る
        let path = std::env::temp_dir().join(format!("nohack-guarded-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let store = Store::open(&path).unwrap();
        nodes[1].save(&store, &mut OsRng).unwrap();
        let mut reloaded = Node::load(SecureEnclave::new().unwrap(), &store).unwrap().unwrap();
        assert!(reloaded.is_guarded());
        let decrypt = Request::Decrypt { record: record("github"), envelope: envelope.clone(), purpose: None };
        assert_eq!(reloaded.handle(&requester, decrypt, 100, &mut OsRng), Response::Refused(Refusal::Denied));
        let pending = reloaded.prepare_decrypt(&requester, &record("github"), &envelope, None, 100).unwrap();
        let share = pending.share(&SecureEnclave::new().unwrap(), "test", &mut OsRng).unwrap();
        assert_eq!(nodes[0].unwrap(&record("github"), &envelope, &[share], &mut OsRng).unwrap(), b"dek-bytes");

        // 確認を求める端末が自分で開くとき: 相手のシェアと、封印を開いた自分の鍵断片を合わせる
        nodes[0].set_grant(&guarded, grant(&["github"]));
        let decrypt = Request::Decrypt { record: record("github"), envelope: envelope.clone(), purpose: None };
        let Response::DecryptionShare(share) = nodes[0].handle(&guarded, decrypt, 0, &mut OsRng) else { panic!("no share") };
        assert_eq!(reloaded.unwrap(&record("github"), &envelope, &[share], &mut OsRng).unwrap(), b"dek-bytes");
        let _ = std::fs::remove_file(&path);
    }

    #[test]
    fn outsiders_get_nothing() {
        let Some((mut nodes, roster)) = ready() else { return };
        let envelope = nodes[0].wrap(&record("github"), b"a", &mut OsRng).unwrap();
        let outsider = Node::new(SecureEnclave::new().unwrap(), KeyProtection::DeviceOnly, &mut OsRng).unwrap();
        let outsider_id = outsider.device_id();
        let peer = &mut nodes[1];
        peer.set_grant(&outsider_id, grant(&["github"]));
        let ask = |peer: &mut TestNode, request| peer.handle(&outsider_id, request, 0, &mut OsRng);

        let decrypt = Request::Decrypt { record: record("github"), envelope, purpose: None };
        assert_eq!(ask(peer, decrypt), Response::Refused(Refusal::NotAMember));
        // 承認済みの名簿を使った鍵の作り直しも、メンバー以外からは受け付けない
        assert_eq!(ask(peer, Request::DkgDeal { roster_hash: roster.hash() }), Response::Refused(Refusal::NotAMember));
    }

    #[test]
    fn a_roster_the_user_did_not_approve_is_refused() {
        let Some(mut nodes) = nodes(3) else { return };
        let honest = roster(&nodes, 2);
        // 取りまとめ役が、攻撃者の端末を紛れ込ませた名簿で鍵を作ろうとする
        let attacker = Node::new(SecureEnclave::new().unwrap(), KeyProtection::DeviceOnly, &mut OsRng).unwrap();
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

    /// `nodes[i]` を要求者にして、残りを通信相手にする。
    fn as_requester<T>(
        nodes: &mut [TestNode],
        i: usize,
        f: impl FnOnce(&mut TestNode, &mut LocalNetwork<'_, SecureEnclave, OsRng>) -> T,
    ) -> T {
        nodes.swap(0, i);
        let result = {
            let (me, mut network) = split(nodes);
            f(me, &mut network)
        };
        nodes.swap(0, i);
        result
    }

    fn ctx(node: &TestNode) -> VaultContext {
        node.vault_context().unwrap()
    }

    fn item(title: &str, password: &str) -> vault_core::ItemInput {
        vault_core::ItemInput {
            title: title.into(),
            username: "tester".into(),
            url: format!("https://{title}.example"),
            password: password.into(),
            notes: "memo".into(),
            totp: String::new(),
        }
    }

    fn wide_grant() -> Grant {
        Grant {
            records: Default::default(),
            max_per_window: 100,
            window_secs: 60,
            max_distinct_records: 100,
            expires_at: u64::MAX,
        }
    }

    #[test]
    fn shared_vault_syncs_items_and_needs_a_peer_for_secrets() {
        use crate::shared::SharedVault;
        let Some((mut nodes, roster)) = ready() else { return };
        let dir = std::path::PathBuf::from(format!("/tmp/nh-sync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = |i: usize| dir.join(format!("device-{i}.db"));
        for (i, n) in nodes.iter_mut().enumerate() {
            n.attach_store(Store::open(&db(i)).unwrap());
        }
        let mut vaults: Vec<SharedVault> = (0..3).map(|i| SharedVault::new(Store::open(&db(i)).unwrap())).collect();

        // 一覧用の鍵と復旧鍵を配る。配布は 1 回だけで、後から差し替えられない。
        assert!(nodes[1].vault_context().is_none());
        let (shares, _) = as_requester(&mut nodes, 0, |me, net| distribute_vault_keys(me, net, &mut OsRng)).unwrap();
        assert_eq!(shares.len(), 3);
        assert!(nodes.iter().all(|n| n.vault_context().is_some()));
        let again = as_requester(&mut nodes, 0, |me, net| distribute_vault_keys(me, net, &mut OsRng));
        assert!(matches!(again, Err(SyncError::Refused { refusal: Refusal::Denied, .. })));

        // 端末 0 で追加する。施錠中はできない。
        let ctx0 = ctx(&nodes[0]);
        assert_eq!(vaults[0].add(&ctx0, &item("github", "hunter2"), &mut OsRng), Err(SyncError::Locked));
        vaults[0].unlock(&nodes[0], "test").unwrap();
        let id = vaults[0].add(&ctx(&nodes[0]), &item("github", "hunter2"), &mut OsRng).unwrap();

        // 端末 1 が取り込み、単独で一覧を開ける
        vaults[1].unlock(&nodes[1], "test").unwrap();
        let from = nodes[0].device_id();
        assert_eq!(as_requester(&mut nodes, 1, |me, net| vaults[1].pull(&ctx(me), net, &from)), Ok(1));
        assert_eq!(as_requester(&mut nodes, 1, |me, net| vaults[1].pull(&ctx(me), net, &from)), Ok(0));
        let listed = vaults[1].list(&ctx(&nodes[1])).unwrap();
        assert_eq!((listed[0].title.as_str(), listed[0].username.as_str()), ("github", "tester"));

        // パスワードは、他の端末が許可するまで開けない
        let reveal = |nodes: &mut [TestNode], vault: &SharedVault, i: usize| {
            as_requester(nodes, i, |me, net| {
                let c = ctx(me);
                let me = &*me;
                let unwrap = |r: &RecordRef, e: &[u8], share: Vec<u8>| me.unwrap(r, e, &[share], &mut OsRng);
                vault.reveal(&c, net, &unwrap, &id, None).map(|s| s.password.clone())
            })
        };
        assert_eq!(reveal(&mut nodes, &vaults[1], 1), Err(SyncError::NoPeerAgreed));
        let requester = nodes[1].device_id();
        nodes[2].set_grant(&requester, Grant { records: [id.clone()].into(), ..wide_grant() });
        assert_eq!(reveal(&mut nodes, &vaults[1], 1).as_deref(), Ok("hunter2"));

        // 更新と削除も伝わる。古い版には戻らない。
        vaults[0].update(&ctx(&nodes[0]), &id, &item("github", "new-password"), &mut OsRng).unwrap();
        assert_eq!(as_requester(&mut nodes, 1, |me, net| vaults[1].pull(&ctx(me), net, &from)), Ok(1));
        assert_eq!(reveal(&mut nodes, &vaults[1], 1).as_deref(), Ok("new-password"));
        let stale = nodes[2].device_id(); // 端末 2 はまだ何も持っていない
        assert_eq!(as_requester(&mut nodes, 1, |me, net| vaults[1].pull(&ctx(me), net, &stale)), Ok(0));
        assert_eq!(reveal(&mut nodes, &vaults[1], 1).as_deref(), Ok("new-password"));

        // 再起動: 端末 1 の状態を保存して読み込み直しても、同じ端末として動く
        let store = Store::open(&db(1)).unwrap();
        nodes[1].save(&store, &mut OsRng).unwrap();
        let mut reloaded = Node::load(SecureEnclave::new().unwrap(), &store).unwrap().unwrap();
        assert_eq!(reloaded.device_id(), requester);
        assert_eq!(reloaded.group(), nodes[1].group());
        reloaded.attach_store(Store::open(&db(1)).unwrap());
        nodes[1] = reloaded;
        vaults[1].lock();
        assert_eq!(vaults[1].list(&ctx(&nodes[1])), Err(SyncError::Locked));
        vaults[1].unlock(&nodes[1], "test").unwrap();
        assert_eq!(reveal(&mut nodes, &vaults[1], 1).as_deref(), Ok("new-password"));
        // 保存した状態に、鍵断片や署名鍵の種がそのまま入っていない
        let raw = store.header("node").unwrap().unwrap();
        let seed = *nodes[1].identity_seed();
        assert!(!raw.windows(32).any(|w| w == seed));

        vaults[0].delete(&id).unwrap();
        assert_eq!(as_requester(&mut nodes, 1, |me, net| vaults[1].pull(&ctx(me), net, &from)), Ok(1));
        assert!(vaults[1].list(&ctx(&nodes[1])).unwrap().is_empty());
        assert_eq!(reveal(&mut nodes, &vaults[1], 1), Err(SyncError::NotFound));

        // 名簿にない端末は、項目の一覧も取れない
        let outsider = Node::new(SecureEnclave::new().unwrap(), KeyProtection::DeviceOnly, &mut OsRng).unwrap();
        assert_eq!(
            nodes[0].handle(&outsider.device_id(), Request::SyncList, 0, &mut OsRng),
            Response::Refused(Refusal::NotAMember)
        );
        let _ = roster;
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_member_cannot_replace_a_key_that_is_in_use() {
        let Some((mut nodes, roster)) = ready() else { return };
        let hash = roster.hash();
        let group = nodes[0].group().cloned().unwrap();
        let envelope = nodes[0].wrap(&record("github"), b"dek-bytes", &mut OsRng).unwrap();
        let attacker = nodes[2].device_id();

        // 名簿のメンバー（乗っ取られた端末）が、端末 1 に鍵生成をやり直させようとする
        let deal = Request::DkgDeal { roster_hash: hash };
        assert_eq!(nodes[1].handle(&attacker, deal, 0, &mut OsRng), Response::Refused(Refusal::Denied));
        let finalize = Request::DkgFinalize { roster_hash: hash, contributions: Vec::new() };
        assert_eq!(nodes[1].handle(&attacker, finalize, 0, &mut OsRng), Response::Refused(Refusal::Denied));
        let swap = Request::DkgCommit { roster_hash: hash, transcript: [9; 32] };
        assert_eq!(nodes[1].handle(&attacker, swap, 0, &mut OsRng), Response::Refused(Refusal::Denied));
        // 同じ結果の確定をもう一度受けても、同じ返事をするだけで何も変わらない
        let revision = nodes[1].revision();
        let again = Request::DkgCommit { roster_hash: hash, transcript: group.transcript };
        assert_eq!(nodes[1].handle(&attacker, again, 0, &mut OsRng), Response::DkgCommitted);
        assert_eq!(nodes[1].revision(), revision);

        // メンバーが取りまとめ役として鍵生成をやり直しても、鍵は作り直されない
        assert_eq!(as_requester(&mut nodes, 2, |me, net| run_dkg(me, &roster, net, 0, &mut OsRng)).as_ref(), Ok(&group));
        assert!(nodes.iter().all(|n| n.group() == Some(&group)));

        // 前に包んだ項目を、今も開ける
        let requester = nodes[0].device_id();
        nodes[1].set_grant(&requester, grant(&["github"]));
        let peer = nodes[1].device_id();
        let (me, mut network) = split(&mut nodes);
        let share = request_decryption_share(&mut network, &peer, &record("github"), &envelope, None).unwrap();
        assert_eq!(me.unwrap(&record("github"), &envelope, &[share], &mut OsRng).unwrap(), b"dek-bytes");
    }

    /// 決めた種類の要求を、決めた相手に 1 回だけ届けない通信路。
    struct Lossy<'a> {
        inner: LocalNetwork<'a, SecureEnclave, OsRng>,
        to: DeviceId,
        drop: Option<fn(&Request) -> bool>,
    }

    impl Network for Lossy<'_> {
        fn call(&mut self, to: &DeviceId, request: Request) -> Result<Response, SyncError> {
            if to == &self.to && self.drop.is_some_and(|matches| matches(&request)) {
                self.drop = None;
                return Err(SyncError::Unreachable(to.to_hex()));
            }
            self.inner.call(to, request)
        }
    }

    #[test]
    fn setup_resumes_after_a_peer_missed_a_message() {
        let Some(mut nodes) = nodes(3) else { return };
        let roster = roster(&nodes, 2);
        for n in &mut nodes {
            n.approve_roster(roster.clone()).unwrap();
        }
        let last = nodes[2].device_id();
        let unreachable = Err(SyncError::Unreachable(last.to_hex()));

        // 鍵生成: 端末 2 への確定の連絡が届かない。やり直すと、同じ鍵のまま端末 2 も使い始める。
        let (me, inner) = split(&mut nodes);
        let mut network = Lossy { inner, to: last, drop: Some(|r| matches!(r, Request::DkgCommit { .. })) };
        assert_eq!(run_dkg(me, &roster, &mut network, 0, &mut OsRng), unreachable);
        let first = me.group().cloned().expect("the coordinator commits first");
        assert!(network.inner.peers[&last].group().is_none());
        assert_eq!(run_dkg(me, &roster, &mut network, 0, &mut OsRng).as_ref(), Ok(&first));
        assert!(nodes.iter().all(|n| n.group() == Some(&first)));

        // 鍵の配布: 端末 2 に届かない。やり直すと同じ鍵が配られ、受け取り済みの端末も断らない。
        let (me, inner) = split(&mut nodes);
        let mut network = Lossy { inner, to: last, drop: Some(|r| matches!(r, Request::VaultKeys { .. })) };
        assert_eq!(distribute_vault_keys(me, &mut network, &mut OsRng).err(), unreachable.err());
        let installed = me.vault_context().expect("the coordinator installed its keys").index_public;
        assert!(network.inner.peers[&last].vault_context().is_none());
        let (shares, index_secret) = distribute_vault_keys(me, &mut network, &mut OsRng).unwrap();
        assert_eq!(shares.len(), 3);
        assert_eq!(RistrettoPoint::mul_base(&index_secret), installed);
        assert!(nodes.iter().all(|n| n.vault_context().is_some_and(|c| c.index_public == installed)));
        // 配り終えた後は、配りかけの鍵を持ち続けない。別の鍵への差し替えは今までどおり断られる。
        assert!(nodes[0].key_setup.is_none());
        let again = as_requester(&mut nodes, 0, |me, net| distribute_vault_keys(me, net, &mut OsRng));
        assert!(matches!(again, Err(SyncError::Refused { refusal: Refusal::Denied, .. })));
        assert!(nodes[0].key_setup.is_none(), "keys nobody accepted are not kept");
    }

    #[test]
    fn a_proposal_waits_for_the_user_and_cannot_be_replaced() {
        let Some(mut nodes) = nodes(3) else { return };
        let roster = roster(&nodes, 2);
        let (a, b) = (nodes[0].device_id(), nodes[1].device_id());
        let propose = |roster: &Roster| Request::ProposeRoster { roster: roster.clone(), address_book: vec![(a, vec![1])] };

        // 提案が届いただけでは何も承認されない
        assert_eq!(nodes[1].handle(&a, propose(&roster), 0, &mut OsRng), Response::Accepted);
        assert_eq!(nodes[1].proposal().map(|p| p.from), Some(a));
        let deal = Request::DkgDeal { roster_hash: roster.hash() };
        assert_eq!(nodes[1].handle(&a, deal.clone(), 0, &mut OsRng), Response::Refused(Refusal::RosterNotApproved));

        // 確認待ちの提案を、別の提案で上書きできない
        let mut other = roster.clone();
        other.vault_id = "other".into();
        assert_eq!(nodes[1].handle(&a, propose(&other), 0, &mut OsRng), Response::Refused(Refusal::Denied));
        assert_eq!(nodes[1].proposal().unwrap().roster, roster);

        // 名簿に載っていない端末からの提案、宛先の鍵が違う提案は受け付けない
        let outsider = DeviceId([9; 32]);
        assert_eq!(nodes[2].handle(&outsider, propose(&roster), 0, &mut OsRng), Response::Refused(Refusal::BadRequest));
        let mut wrong_key = roster.clone();
        wrong_key.members[2].transport_key = roster.members[0].transport_key.clone();
        assert_eq!(nodes[2].handle(&a, propose(&wrong_key), 0, &mut OsRng), Response::Refused(Refusal::BadRequest));

        // 利用者が承認すると、鍵生成に応じるようになる
        let before = nodes[1].revision();
        assert_eq!(nodes[1].accept_proposal().unwrap(), vec![(a, vec![1])]);
        assert!(nodes[1].revision() > before);
        assert!(matches!(nodes[1].handle(&a, deal, 0, &mut OsRng), Response::DkgContribution(_)));
        let _ = b;
    }

    #[test]
    fn wire_form_round_trips() {
        let request = Request::Decrypt { record: record("github"), envelope: vec![1, 2, 3], purpose: None };
        assert_eq!(decode::<Request>(&encode(&request)), Some(request));
        assert_eq!(decode::<Request>(b"garbage"), None);
    }
}
