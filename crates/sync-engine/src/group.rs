//! 同じ Vault を、どの端末でも単独で開ける同期（端末の名簿・鍵の受け渡し・項目の同期）。
//!
//! 鍵を分けて持つ方式（[`crate::Node`]）とは別のもの。こちらは全端末が Vault 鍵を持つ。
//!
//! - 名簿は署名の鎖（`protocol`）。今の端末が署名したものだけを次の版と認める。
//! - **名簿を変えるには、変える端末の署名に加えて、今の名簿に載っているパスキーの署名も要る。** 各端末が
//!   自分で確かめる。盗んだ端末だけでは、端末もパスキーも足せず、外せない。
//! - 変更は、下書き（[`Draft`]）を作る → 利用者にパスキーを求める（[`Draft::authorize`]）→ 確定する、の順。
//!   確認を待つ間は、Vault も名簿も握らない。その間に名簿が変わっていたら、確定は失敗する。
//! - 端末を足すときは、相手の [`Card`]（署名鍵と受け取り用の鍵）を 6 桁の照合で確かめてから、
//!   [`Group::draft_add`] → 相手の [`accept_add`] → [`Group::finish_add`] → 相手の [`join`]。
//! - 端末を外す（[`Group::draft_remove`] → [`Group::renew`]）と、Vault 鍵と復旧鍵を作り直し、残す端末にだけ渡す。
//! - 2 台が同時に名簿を変えて鎖が分かれたら、自動では選ばず、**その相手との同期だけ**を止める
//!   （[`SyncError::Forked`]）。ほかの端末との同期と、端末を外す操作は続けられる。悪意のある端末が
//!   わざと鎖を分けても、自分を外せなくすることはできない。
//! - 誰が足した端末かは、署名の鎖から分かる（[`Group::brought_by`]）。盗まれた端末を外すときは、
//!   その端末が足した端末も一緒に外せる。
//!
//! 同期の中身は、通信路の暗号に加えて、Vault 鍵から導いた対称鍵でも包む。通信を保存しておき、
//! 将来の量子計算機で通信路の暗号を解いても、中身は読めない。
//!
//! 通信路は「相手が誰か（[`DeviceId`]）を認証済み」であることを前提にする。未監査。

pub mod mailbox;

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;

use crypto_core::{encoding, open, seal, Sealed, NONCE_LEN};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hardware_security::hybrid::{HybridKeys, HybridPublic};
use hardware_security::HardwareKeyProvider;
use protocol::passkey::{Passkey, PasskeyProof, MAX_PASSKEYS};
use protocol::{approve, valid_signers, Approval, ConfigTracker, MembershipConfig, MembershipError, SignedConfig};
use rand_core::{CryptoRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use storage::Store;
use vault_core::sync::{Grant, NextKeys};
use vault_core::{DamagedItem, Vault, VaultError};
use zeroize::Zeroizing;

use crate::{decode, encode, heads_page, row_rank, rows_reply, DeviceId, SyncError, SyncHead, WireRow, MAX_ROWS_PER_REQUEST, SYNC_REPLY_BUDGET};

const STATE_HEADER: &str = "sync_group";
const CARD_DOMAIN: &[u8] = b"nohack/device-card/v1";
/// 1 回の同期で、相手に続きを頼む回数の上限（相手が続きを返し続けても、ここで止める）。
const MAX_PAGES: usize = 256;
/// 名簿に載せられる端末の数の上限。
pub const MAX_MEMBERS: usize = 16;
/// 利用者にまだ見せていない「ほかの端末が名簿を変えた」という知らせを残す数。
const MAX_NOTICES: usize = 64;

fn vault_error(e: VaultError) -> SyncError {
    match e {
        VaultError::Locked => SyncError::Locked,
        other => SyncError::Vault(other.to_string()),
    }
}

/// 確認を待つ間に鍵が変わっていたときは、壊れたのではなく、やり直せばよい。
fn renew_error(e: VaultError) -> SyncError {
    match e {
        VaultError::KeysChanged => SyncError::Outdated,
        e => vault_error(e),
    }
}

fn chain_error(e: MembershipError) -> SyncError {
    match e {
        MembershipError::Fork(_) => SyncError::Forked,
        _ => SyncError::InvalidRoster,
    }
}

/// 端末の名刺。署名鍵（= 端末の識別子）が、受け取り用の鍵を自分のものだと示す。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Card {
    pub device: DeviceId,
    /// 端末が名乗った名前（表示用）。
    pub name: String,
    receive: Vec<u8>,
    signature: Vec<u8>,
}

impl Card {
    pub fn new(me: &SigningKey, keys: &HybridKeys, name: &str) -> Self {
        let name = tidy_name(name);
        let receive = keys.public().to_bytes();
        let signature = me.sign(&encoding::concat(&[CARD_DOMAIN, name.as_bytes(), &receive])).to_bytes().to_vec();
        Self { device: device_id(me), name, receive, signature }
    }

    fn verified(&self) -> Result<HybridPublic, SyncError> {
        const BAD: SyncError = SyncError::InvalidRoster;
        let key = VerifyingKey::from_bytes(&self.device.0).map_err(|_| BAD)?;
        let signature = Signature::from_slice(&self.signature).map_err(|_| BAD)?;
        key.verify_strict(&encoding::concat(&[CARD_DOMAIN, self.name.as_bytes(), &self.receive]), &signature).map_err(|_| BAD)?;
        if tidy_name(&self.name) != self.name {
            return Err(BAD);
        }
        HybridPublic::from_bytes(&self.receive).map_err(|_| BAD)
    }

    /// 照合に使うハッシュ。6 桁の照合は、両方の端末の名刺をこれで結び付けること。
    pub fn hash(&self) -> [u8; 32] {
        use sha2::{Digest, Sha256};
        Sha256::digest(encoding::concat(&[CARD_DOMAIN, &self.device.0, self.name.as_bytes(), &self.receive])).into()
    }
}

/// 名前から、画面を崩す文字と長すぎる分を落とす。
fn tidy_name(name: &str) -> String {
    let kept: String = name.trim().chars().filter(|c| !c.is_control() && !matches!(*c as u32, 0x200b..=0x200f | 0x202a..=0x202e | 0x2066..=0x2069)).take(40).collect();
    kept.trim().to_owned()
}

fn device_id(key: &SigningKey) -> DeviceId {
    DeviceId(key.verifying_key().to_bytes())
}

/// 署名つきの名簿 1 版の、保存と通信の形。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireConfig {
    vault_id: String,
    generation: u64,
    prev_hash: [u8; 32],
    members: Vec<DeviceId>,
    /// 次の版を承認できるパスキー。
    passkeys: Vec<Passkey>,
    key_epoch: u64,
    mailbox: bool,
    vault_public: [u8; 32],
    approvals: Vec<(DeviceId, Vec<u8>)>,
    proof: Option<PasskeyProof>,
}

impl WireConfig {
    fn config(&self) -> MembershipConfig {
        MembershipConfig {
            vault_id: self.vault_id.clone(),
            generation: self.generation,
            prev_hash: self.prev_hash,
            members: self.members.iter().map(|d| protocol::Member { device_id: d.to_hex(), signing_key: d.0 }).collect(),
            passkeys: self.passkeys.clone(),
            // どの端末も単独で名簿を変えられる（1 台しか残っていなくても、失くした端末を外せるように）。
            approval_threshold: 1,
            key_epoch: self.key_epoch,
            mailbox: self.mailbox,
            group_public_key: self.vault_public,
        }
    }

    fn signed(&self) -> Result<SignedConfig, SyncError> {
        let approvals = self
            .approvals
            .iter()
            .map(|(d, s)| Ok(Approval { device_id: d.to_hex(), signature: s.as_slice().try_into().map_err(|_| SyncError::InvalidRoster)? }))
            .collect::<Result<_, SyncError>>()?;
        Ok(SignedConfig { config: self.config(), approvals, proof: self.proof.clone() })
    }

    fn hash(&self) -> [u8; 32] {
        self.config().hash()
    }

    fn sign(&mut self, me: &SigningKey) {
        let id = device_id(me);
        let approval = approve(&self.config(), &id.to_hex(), me);
        self.approvals.push((id, approval.signature.to_vec()));
    }
}

/// 利用者にパスキーを求める手段。OS ごとに違うので、アプリが用意する。
pub trait PasskeyPrompt {
    /// 新しいパスキーを作る。`existing` を持っている認証器には、重ねて作らないこと。
    fn create(&self, existing: &[Passkey]) -> Result<Passkey, SyncError>;
    /// `allowed` のどれかで `challenge` に署名してもらう。本人確認（指紋など）を必ず求めること。
    fn sign(&self, challenge: &[u8; 32], allowed: &[Passkey]) -> Result<PasskeyProof, SyncError>;
}

/// パスキーの確認を待っている、名簿の変更。
pub struct Draft {
    config: WireConfig,
    /// この変更を承認できるパスキー。
    allowed: Vec<Passkey>,
    /// 鍵も作り直すとき。
    keys: Option<NextKeys>,
}

impl Draft {
    /// 利用者にパスキーを求める。Vault や名簿を握ったまま呼ばないこと。
    pub fn authorize(mut self, prompt: &(impl PasskeyPrompt + ?Sized)) -> Result<Authorized, SyncError> {
        let challenge = protocol::passkey::challenge(&self.config.hash());
        self.config.proof = Some(prompt.sign(&challenge, &self.allowed)?);
        protocol::verify_passkey(&self.config.signed()?, &self.allowed).map_err(|_| SyncError::PasskeyUnavailable)?;
        Ok(Authorized(self))
    }
}

/// パスキーの確認が済んだ、名簿の変更。
pub struct Authorized(Draft);

impl Authorized {
    /// 端末を足すときに、相手へ渡して署名してもらうもの。
    pub fn into_config(self) -> WireConfig {
        self.0.config
    }
}

/// `before` の端末のうち、`after` に署名したもの。署名を確かめたものだけを数える（無関係の端末の名前を、
/// 署名なしで混ぜられる）。
fn signers(before: &WireConfig, after: &WireConfig) -> Vec<DeviceId> {
    after.signed().map_or(Vec::new(), |signed| {
        let signers = valid_signers(&signed, &before.config().members);
        before.members.iter().copied().filter(|d| signers.contains(&d.to_hex())).collect()
    })
}

#[cfg(any(test, feature = "insecure-software-passkeys"))]
impl PasskeyPrompt for protocol::passkey::software::SoftwarePasskey {
    fn create(&self, _: &[Passkey]) -> Result<Passkey, SyncError> {
        Ok(self.public())
    }

    fn sign(&self, challenge: &[u8; 32], _: &[Passkey]) -> Result<PasskeyProof, SyncError> {
        Ok(self.sign(challenge))
    }
}

/// パスキーを名簿の決まりどおりに並べる。
fn sorted(mut passkeys: Vec<Passkey>) -> Vec<Passkey> {
    passkeys.sort();
    passkeys.dedup_by(|a, b| a.credential_id == b.credential_id);
    passkeys
}

/// 作り直した鍵の配布分。残す端末ごとに封印してあるので、どの端末が運んでもよい。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Grants {
    /// 鍵を作り直した名簿の版。封印はこの版のハッシュに結び付いている。
    generation: u64,
    sealed: BTreeMap<DeviceId, Vec<u8>>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct State {
    chain: Vec<WireConfig>,
    cards: BTreeMap<DeviceId, Card>,
    grants: Grants,
    /// 名簿の鎖が、この端末のものと分かれている相手。外すまで同期しない。
    split: BTreeSet<DeviceId>,
    notices: Vec<Notice>,
}

/// ほかの端末が名簿を変えたという知らせ。心当たりのない変更に、利用者が気付けるようにする。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Notice {
    /// 足したなら真、外したなら偽。
    pub added: bool,
    /// 変わった端末。パスキーが変わったのなら None。
    pub device: Option<DeviceId>,
    pub name: String,
    /// 変えた端末の名前。
    pub by: String,
}

/// 新しい端末に渡す一式。鍵は宛先の端末だけが開ける。
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Welcome {
    chain: Vec<WireConfig>,
    cards: Vec<Card>,
    grant: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupRequest {
    /// 名簿の、`after` より後の版。`latest` は、こちらが知っている最新の版のハッシュ。
    Chain { after: u64, latest: [u8; 32] },
    /// 項目の見出し（識別子の順、`after` より後）。
    Heads { after: Option<String> },
    Rows { ids: Vec<String> },
    /// 郵便受けのどこまでを、どういう列として見たか。サーバーが端末ごとに違う列を見せると、ここで食い違う。
    Position,
    /// 「項目か名簿が変わった」という知らせ。受け取った端末は、送ってきた端末から取り込む。
    Changed,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GroupResponse {
    Chain(ChainUpdate),
    /// Vault 鍵から導いた鍵で包んだ応答。
    Sealed(Vec<u8>),
    Noted,
    /// この端末は名簿にいない。
    NotAMember,
    /// 起動してから一度も解錠されていないか、鍵の世代が違う。
    NotReady,
    Failed,
}

/// 名簿の差分。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ChainUpdate {
    configs: Vec<WireConfig>,
    cards: Vec<Card>,
    grants: Option<Grants>,
    /// 送り手の最新の版と、そのハッシュ。送り手のほうが短い鎖でも、分かれていることに気付けるように。
    head: (u64, [u8; 32]),
}

#[derive(Serialize, Deserialize)]
struct HeadsPage {
    heads: Vec<SyncHead>,
    more: bool,
}

/// 相手に要求を送る手段。
pub trait GroupNetwork {
    fn call(&mut self, to: &DeviceId, request: GroupRequest) -> Result<GroupResponse, SyncError>;
}

/// Vault と集まりを、短い間だけ借りる手段。アプリごとに持ち方が違うので、ここで受け止める。
pub trait Shared<P: HardwareKeyProvider> {
    /// Vault か集まりがなければ None。`f` の中で通信を待たないこと。
    fn with<R>(&self, f: impl FnOnce(&mut Vault<P>, &mut Group) -> R) -> Option<R>;
}

impl<P: HardwareKeyProvider> Shared<P> for Mutex<(Vault<P>, Group)> {
    fn with<R>(&self, f: impl FnOnce(&mut Vault<P>, &mut Group) -> R) -> Option<R> {
        let (vault, group) = &mut *self.lock().unwrap_or_else(|e| e.into_inner());
        Some(f(vault, group))
    }
}

/// 同期の結果。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Synced {
    pub imported: usize,
    /// 名簿が新しくなった。
    pub roster_changed: bool,
    /// 作り直した鍵を受け取った。
    pub rekeyed: bool,
    /// 新しい鍵へ移せなかった項目。
    pub skipped: Vec<DamagedItem>,
}

/// この端末から見た端末の集まり。
pub struct Group {
    me: SigningKey,
    tracker: ConfigTracker,
    state: State,
    /// 通信の中身を包む鍵（鍵の世代つき）。ここから Vault 鍵は分からない。施錠しても、
    /// アプリを終えるまで持ち続ける（施錠中も、暗号化済みの項目を相手に渡せるように）。
    transport: Option<(u64, Zeroizing<[u8; 32]>)>,
}

fn verified_chain(chain: &[WireConfig]) -> Result<ConfigTracker, SyncError> {
    let (first, rest) = chain.split_first().ok_or(SyncError::InvalidRoster)?;
    let mut tracker = ConfigTracker::new(first.signed()?).map_err(chain_error)?;
    let mut last = first;
    for config in rest {
        extend(&mut tracker, last, config)?;
        last = config;
    }
    Ok(tracker)
}

/// `last` の次の版として受け入れる。署名の鎖に加えて、鍵の世代が飛んでいないことと台数を確かめる
/// （世代を上限まで進めて、以後だれも鍵を作り直せなくする名簿を受け取らない）。
fn extend(tracker: &mut ConfigTracker, last: &WireConfig, next: &WireConfig) -> Result<(), SyncError> {
    if next.key_epoch > last.key_epoch.saturating_add(1) || next.members.len() > MAX_MEMBERS {
        return Err(SyncError::InvalidRoster);
    }
    tracker.offer(next.signed()?).map_err(chain_error)
}

impl Group {
    /// 1 台目の端末で同期を始める名簿の下書き。
    ///
    /// `renew` なら鍵も作り直す（分かれた名簿を捨てて、この端末からやり直すとき。前の相手に、これから先の
    /// 変更を読ませない）。`mailbox` は、中央の郵便受けを使うか。
    pub fn draft_first<P: HardwareKeyProvider>(vault: &Vault<P>, me: &SigningKey, passkeys: Vec<Passkey>, renew: bool, mailbox: bool, rng: &mut (impl RngCore + CryptoRng)) -> Result<Draft, SyncError> {
        let keys = renew.then(|| vault.prepare_rekey(rng)).transpose().map_err(vault_error)?;
        let passkeys = sorted(passkeys);
        let mut config = WireConfig {
            vault_id: vault.vault_id().to_owned(),
            generation: 0,
            prev_hash: [0; 32],
            members: vec![device_id(me)],
            passkeys: passkeys.clone(),
            key_epoch: keys.as_ref().map_or(vault.key_epoch(), NextKeys::key_epoch),
            mailbox,
            vault_public: keys.as_ref().map_or(vault.vault_public(), NextKeys::vault_public),
            approvals: Vec::new(),
            proof: None,
        };
        config.sign(me);
        Ok(Draft { config, allowed: passkeys, keys })
    }

    /// 1 台目の端末で、同期を始める。鍵を作り直したときは、新しい復旧断片と、移せなかった項目も返す。
    pub fn create<P: HardwareKeyProvider, R: RngCore + CryptoRng>(vault: &mut Vault<P>, me: SigningKey, name: &str, first: Authorized, rng: &mut R) -> Result<(Self, Option<Renewed>), SyncError> {
        let Draft { config, keys, .. } = first.0;
        let card = Card::new(&me, &vault.device_keys(rng).map_err(vault_error)?, name);
        let chain = vec![config];
        let tracker = verified_chain(&chain)?;
        let (epoch, public) = (chain[0].key_epoch, chain[0].vault_public);
        let state = State { chain, cards: BTreeMap::from([(card.device, card)]), grants: Grants::default(), split: BTreeSet::new(), notices: Vec::new() };
        let renewed = match keys {
            Some(keys) => {
                let done = vault.rekey_with(keys, rng, |store, _, _| save(store, &state)).map_err(renew_error)?;
                Some((done.shares, done.skipped))
            }
            None if (epoch, public) != (vault.key_epoch(), vault.vault_public()) => return Err(SyncError::Outdated),
            None => {
                save(vault.store(), &state).map_err(vault_error)?;
                None
            }
        };
        let mut group = Self { me, tracker, state, transport: None };
        group.unlocked(vault)?;
        Ok((group, renewed))
    }

    /// 保存してある集まりを読み込む。同期を始めていなければ None。
    pub fn load(store: &Store, me: SigningKey) -> Result<Option<Self>, SyncError> {
        let bytes = store.header(STATE_HEADER).map_err(|e| SyncError::Vault(e.to_string()))?;
        let Some(bytes) = bytes.filter(|b| !b.is_empty()) else { return Ok(None) };
        let state: State = decode(&bytes).ok_or(SyncError::InvalidRoster)?;
        Ok(Some(Self { me, tracker: verified_chain(&state.chain)?, state, transport: None }))
    }

    /// この端末だけの Vault に戻す（復旧して鍵が変わったとき、分かれた名簿からやり直すとき）。
    /// ほかの端末は、足し直すまで同期できない。
    pub fn forget(store: &Store) -> Result<(), SyncError> {
        store.set_header(STATE_HEADER, &[]).map_err(|e| SyncError::Vault(e.to_string()))
    }

    /// 解錠したときに呼ぶ。
    pub fn unlocked<P: HardwareKeyProvider>(&mut self, vault: &Vault<P>) -> Result<(), SyncError> {
        self.transport = Some((vault.key_epoch(), vault.transport_key().map_err(vault_error)?));
        Ok(())
    }

    pub fn me(&self) -> DeviceId {
        device_id(&self.me)
    }

    fn latest(&self) -> &WireConfig {
        self.state.chain.last().expect("a verified chain is not empty")
    }

    /// この端末の名刺。
    pub fn card(&self) -> Option<&Card> {
        self.state.cards.get(&self.me())
    }

    /// 名簿にいる端末の名前。
    pub fn name(&self, device: &DeviceId) -> Option<&str> {
        self.state.cards.get(device).map(|c| c.name.as_str())
    }

    pub fn generation(&self) -> u64 {
        self.latest().generation
    }

    pub fn members(&self) -> &[DeviceId] {
        &self.latest().members
    }

    /// 名簿を変えられるパスキー。
    pub fn passkeys(&self) -> &[Passkey] {
        &self.latest().passkeys
    }

    /// このパスキーを足した端末の名前。分からなければ空。
    pub fn passkey_added_by(&self, passkey: &Passkey) -> &str {
        let has = |c: &WireConfig| c.passkeys.iter().any(|p| p.credential_id == passkey.credential_id);
        let by = match self.state.chain.iter().rposition(|c| !has(c)) {
            None => self.state.chain[0].members.first().copied(),
            Some(at) => self.state.chain.get(at + 1).and_then(|c| signers(&self.state.chain[at], c).first().copied()),
        };
        by.and_then(|d| self.name(&d)).unwrap_or_default()
    }

    /// パスキーを 1 つ失っても困らないか。2 つ以上あるか、別の端末へ同期されるパスキーが使われているか。
    pub fn passkeys_are_safe(&self) -> bool {
        self.passkeys().len() > 1
            || self.state.chain.iter().filter_map(|c| c.proof.as_ref()).any(|p| self.passkeys().iter().any(|k| k.credential_id == p.credential_id) && p.is_backed_up())
    }

    pub fn peers(&self) -> Vec<DeviceId> {
        let me = self.me();
        self.members().iter().copied().filter(|d| *d != me).collect()
    }

    /// この端末が外されていないか。
    pub fn is_member(&self) -> bool {
        self.members().contains(&self.me())
    }

    /// 名簿が分かれている相手がいるか。
    pub fn is_forked(&self) -> bool {
        !self.state.split.is_empty()
    }

    /// この相手と名簿が分かれているか。
    pub fn is_split_from(&self, device: &DeviceId) -> bool {
        self.state.split.contains(device)
    }

    /// 今の名簿にいる `device` を足した端末。1 台目なら空。
    pub fn added_by(&self, device: &DeviceId) -> Vec<DeviceId> {
        let step = self.state.chain.windows(2).rev().find(|w| w[1].members.contains(device) && !w[0].members.contains(device));
        let Some([before, after]) = step else { return Vec::new() };
        signers(before, after)
    }

    /// `device` が足した端末と、その端末がさらに足した端末（この端末は含まない）。
    pub fn brought_by(&self, device: &DeviceId) -> Vec<DeviceId> {
        let parents: Vec<_> = self.peers().into_iter().map(|d| (d, self.added_by(&d))).collect();
        let mut found = BTreeSet::from([*device]);
        loop {
            let more: Vec<_> = parents.iter().filter(|(d, by)| !found.contains(d) && by.iter().any(|b| found.contains(b))).map(|(d, _)| *d).collect();
            if more.is_empty() {
                break;
            }
            found.extend(more);
        }
        found.remove(device);
        found.into_iter().collect()
    }

    pub fn notices(&self) -> &[Notice] {
        &self.state.notices
    }

    /// 知らせを利用者が確かめた。
    pub fn clear_notices(&mut self, store: &Store) -> Result<(), SyncError> {
        self.state.notices.clear();
        save(store, &self.state).map_err(vault_error)
    }

    fn may_change(&self) -> Result<(), SyncError> {
        self.is_member().then_some(()).ok_or(SyncError::NotAMember)
    }

    /// 次の版の下書き。端末は識別子の順に並べる（名簿の決まり）。
    fn next(&self, members: BTreeSet<DeviceId>, key_epoch: u64, vault_public: [u8; 32]) -> WireConfig {
        let latest = self.latest();
        WireConfig {
            vault_id: latest.vault_id.clone(),
            generation: latest.generation + 1,
            prev_hash: latest.hash(),
            members: members.into_iter().collect(),
            passkeys: latest.passkeys.clone(),
            key_epoch,
            mailbox: latest.mailbox,
            vault_public,
            approvals: Vec::new(),
            proof: None,
        }
    }

    fn draft(&self, mut config: WireConfig, keys: Option<NextKeys>) -> Draft {
        config.sign(&self.me);
        Draft { config, allowed: self.passkeys().to_vec(), keys }
    }

    /// 確認を待つ間に、名簿が変わっていないか。
    fn still_next(&self, config: &WireConfig) -> Result<(), SyncError> {
        self.may_change()?;
        (config.prev_hash == self.latest().hash()).then_some(()).ok_or(SyncError::Outdated)
    }

    /// 名簿を変えられるパスキーを差し替える下書き。承認するのは、今のパスキーのどれか。
    pub fn draft_passkeys(&self, passkeys: Vec<Passkey>) -> Result<Draft, SyncError> {
        self.may_change()?;
        let latest = self.latest();
        let passkeys = sorted(passkeys);
        if passkeys.is_empty() || passkeys.len() > MAX_PASSKEYS || passkeys == latest.passkeys {
            return Err(SyncError::InvalidRoster);
        }
        let next = self.next(self.members().iter().copied().collect(), latest.key_epoch, latest.vault_public);
        Ok(self.draft(WireConfig { passkeys, ..next }, None))
    }

    /// 中央の郵便受けを使うかを切り替える下書き。
    pub fn draft_mailbox(&self, on: bool) -> Result<Draft, SyncError> {
        self.may_change()?;
        let latest = self.latest();
        if latest.mailbox == on {
            return Err(SyncError::Outdated);
        }
        let next = self.next(self.members().iter().copied().collect(), latest.key_epoch, latest.vault_public);
        Ok(self.draft(WireConfig { mailbox: on, ..next }, None))
    }

    /// [`Group::draft_passkeys`] か [`Group::draft_mailbox`] を確定する。
    pub fn commit(&mut self, store: &Store, change: Authorized) -> Result<(), SyncError> {
        let config = change.0.config;
        self.still_next(&config)?;
        let mut tracker = self.tracker.clone();
        tracker.offer(config.signed()?).map_err(chain_error)?;
        let mut state = self.state.clone();
        state.chain.push(config);
        save(store, &state).map_err(vault_error)?;
        (self.tracker, self.state) = (tracker, state);
        Ok(())
    }

    /// 端末を足す名簿の下書き。パスキーの確認のあと、相手に渡して署名してもらう。
    ///
    /// 呼ぶ前に、この名刺が目の前の端末のものだと利用者が確かめていること（6 桁の照合）。
    pub fn draft_add(&self, card: &Card) -> Result<Draft, SyncError> {
        self.may_change()?;
        card.verified()?;
        let mut members: BTreeSet<_> = self.members().iter().copied().collect();
        if !members.insert(card.device) || members.len() > MAX_MEMBERS {
            return Err(SyncError::InvalidRoster);
        }
        Ok(self.draft(self.next(members, self.latest().key_epoch, self.latest().vault_public), None))
    }

    /// 確認の済んだ名簿が、今もそのまま次の版になれるか。
    pub fn is_current(&self, config: &WireConfig) -> bool {
        self.still_next(config).is_ok()
    }

    /// 相手の署名を受け取って端末を足し、相手に渡す一式を返す。
    pub fn finish_add<P: HardwareKeyProvider>(&mut self, vault: &Vault<P>, card: &Card, approved: WireConfig, rng: &mut (impl RngCore + CryptoRng)) -> Result<Welcome, SyncError> {
        self.may_change()?;
        let to = card.verified()?;
        // 頼んだとおりの名簿か（相手が別の端末を紛れ込ませていないか）。
        if approved.config() != self.draft_add(card)?.config.config() || vault.key_epoch() != approved.key_epoch {
            return Err(SyncError::InvalidRoster);
        }
        let grant = vault.grant(&to, &approved.hash(), rng).map_err(vault_error)?.to_bytes();
        let mut tracker = self.tracker.clone();
        tracker.offer(approved.signed()?).map_err(chain_error)?;
        let mut state = self.state.clone();
        state.chain.push(approved);
        state.cards.insert(card.device, card.clone());
        save(vault.store(), &state).map_err(vault_error)?;
        (self.tracker, self.state) = (tracker, state);
        Ok(Welcome { chain: self.state.chain.clone(), cards: self.member_cards(), grant })
    }

    fn member_cards(&self) -> Vec<Card> {
        self.members().iter().filter_map(|d| self.state.cards.get(d).cloned()).collect()
    }

    /// 端末を外す（何台でも一度に）下書き。鍵を全て作り直し、残す端末にだけ渡す。
    ///
    /// 外した端末が、その時点までに持っていた中身は守れない。
    pub fn draft_remove<P: HardwareKeyProvider>(&self, vault: &Vault<P>, devices: &[DeviceId], rng: &mut (impl RngCore + CryptoRng)) -> Result<Draft, SyncError> {
        if devices.is_empty() || devices.contains(&self.me()) || !devices.iter().all(|d| self.members().contains(d)) {
            return Err(SyncError::InvalidRoster);
        }
        self.draft_renew(vault, devices, rng)
    }

    /// 端末はそのままで、鍵を全て作り直す下書き（復旧断片を預け直すとき）。
    pub fn draft_rekey<P: HardwareKeyProvider>(&self, vault: &Vault<P>, rng: &mut (impl RngCore + CryptoRng)) -> Result<Draft, SyncError> {
        self.draft_renew(vault, &[], rng)
    }

    fn draft_renew<P: HardwareKeyProvider>(&self, vault: &Vault<P>, without: &[DeviceId], rng: &mut (impl RngCore + CryptoRng)) -> Result<Draft, SyncError> {
        self.may_change()?;
        // 前の作り直しをまだ受け取っていない端末からは、続けて作り直さない。
        if vault.key_epoch() != self.latest().key_epoch {
            return Err(SyncError::NotReady);
        }
        // 正しい名刺のない端末には鍵を渡せないので、残さない。名刺を隠した端末のせいで止まらないようにする。
        let kept = self.peers().into_iter().filter(|d| !without.contains(d) && self.receiver(d).is_some());
        let members = kept.chain([self.me()]).collect();
        let keys = vault.prepare_rekey(rng).map_err(vault_error)?;
        Ok(self.draft(self.next(members, keys.key_epoch(), keys.vault_public()), Some(keys)))
    }

    /// この端末へ鍵を封印するための公開鍵。
    fn receiver(&self, device: &DeviceId) -> Option<HybridPublic> {
        self.state.cards.get(device)?.verified().ok()
    }

    /// 端末を外す、または鍵を作り直すことを確定する。新しい復旧断片と、移せなかった項目を返す。
    pub fn renew<P: HardwareKeyProvider, R: RngCore + CryptoRng>(&mut self, vault: &mut Vault<P>, change: Authorized, rng: &mut R) -> Result<Renewed, SyncError> {
        let grants = self.seal_grants(&change, rng)?;
        self.renew_with(vault, change, grants, rng)
    }

    /// 作り直した鍵を、残す端末（この端末を含む）それぞれへ封印する。この端末の分は、確定の途中で落ちたときに、
    /// 郵便受けから受け取り直すためのもの。
    fn seal_grants(&self, change: &Authorized, rng: &mut (impl RngCore + CryptoRng)) -> Result<Grants, SyncError> {
        let Draft { config, keys, .. } = &change.0;
        self.still_next(config)?;
        let keys = keys.as_ref().ok_or(SyncError::InvalidRoster)?;
        let context = config.hash();
        let mut sealed = BTreeMap::new();
        for device in &config.members {
            let to = self.receiver(device).ok_or(SyncError::Outdated)?;
            sealed.insert(*device, keys.grant(&to, &context, rng).map_err(vault_error)?.to_bytes());
        }
        Ok(Grants { generation: config.generation, sealed })
    }

    fn renew_with<P: HardwareKeyProvider, R: RngCore + CryptoRng>(&mut self, vault: &mut Vault<P>, change: Authorized, grants: Grants, rng: &mut R) -> Result<Renewed, SyncError> {
        let Draft { config, keys, .. } = change.0;
        self.still_next(&config)?;
        let keys = keys.ok_or(SyncError::InvalidRoster)?;
        let this = &*self;
        let outcome = vault
            .rekey_with(keys, rng, |store, _, _| {
                let mut tracker = this.tracker.clone();
                let signed = config.signed().map_err(|_| VaultError::Corrupt("invalid device list"))?;
                tracker.offer(signed).map_err(|_| VaultError::Corrupt("invalid device list"))?;
                let mut state = this.state.clone();
                state.chain.push(config);
                state.grants = grants;
                let kept = state.chain.last().expect("just added").members.clone();
                state.cards.retain(|d, _| kept.contains(d));
                state.split.retain(|d| kept.contains(d));
                save(store, &state)?;
                Ok((tracker, state))
            })
            .map_err(renew_error)?;
        (self.tracker, self.state) = outcome.committed;
        self.unlocked(vault)?;
        Ok((outcome.shares, outcome.skipped))
    }

    /// 相手の要求に応じる。`from` は通信路が認証した相手。施錠中でも応じられる。
    pub fn handle(&self, store: &Store, from: &DeviceId, request: &GroupRequest, rng: &mut (impl RngCore + CryptoRng)) -> GroupResponse {
        let member = self.members().contains(from);
        if let GroupRequest::Chain { after, latest } = request {
            // 外した端末にも、外したことが分かる名簿だけは返す。鍵は渡さない。
            if !member && !self.state.chain.iter().any(|c| c.members.contains(from)) {
                return GroupResponse::NotAMember;
            }
            let mut configs: Vec<_> = self.state.chain.iter().filter(|c| c.generation > *after).cloned().collect();
            // 同じ版なのに中身が違う: 鎖が分かれている。相手が気付けるように、こちらの版を返す。
            if let Some(ours) = self.state.chain.iter().find(|c| c.generation == *after).filter(|c| c.hash() != *latest) {
                configs.insert(0, ours.clone());
            }
            let known = if member { (self.member_cards(), Some(self.state.grants.clone())) } else { (Vec::new(), None) };
            return GroupResponse::Chain(ChainUpdate { configs, cards: known.0, grants: known.1, head: (self.generation(), self.latest().hash()) });
        }
        if !member {
            return GroupResponse::NotAMember;
        }
        if self.is_split_from(from) || self.mailbox_is_stale(store) {
            return GroupResponse::NotReady;
        }
        let body = match request {
            GroupRequest::Heads { after } => heads_page(store, after.as_deref(), SYNC_REPLY_BUDGET).map(|(heads, more)| encode(&HeadsPage { heads, more })),
            GroupRequest::Rows { ids } => rows_reply(store, ids, SYNC_REPLY_BUDGET).map(|rows| encode(&rows)),
            GroupRequest::Position => Ok(encode(&self.mailbox_position(store))),
            GroupRequest::Changed => return GroupResponse::Noted,
            GroupRequest::Chain { .. } => unreachable!("answered above"),
        };
        let Ok(body) = body else { return GroupResponse::Failed };
        let Some((epoch, key)) = self.transport.as_ref().filter(|(e, _)| *e == self.latest().key_epoch) else { return GroupResponse::NotReady };
        match seal(key, &self.reply_aad(*epoch, &self.me(), from, request), &body, rng) {
            Ok(sealed) => GroupResponse::Sealed([&sealed.nonce[..], &sealed.ciphertext].concat()),
            Err(_) => GroupResponse::Failed,
        }
    }

    /// 応答を、送り手・受け手・要求に結び付ける（別の要求への応答とすり替えられないように）。
    fn reply_aad(&self, epoch: u64, from: &DeviceId, to: &DeviceId, request: &GroupRequest) -> Vec<u8> {
        encoding::concat(&[b"nohack/sync-reply/v1", self.latest().vault_id.as_bytes(), &epoch.to_le_bytes(), &from.0, &to.0, &encode(request)])
    }

    fn open_reply<T: DeserializeOwned>(&self, from: &DeviceId, request: &GroupRequest, response: GroupResponse) -> Result<T, SyncError> {
        const BAD: SyncError = SyncError::UnexpectedReply;
        let bytes = match response {
            GroupResponse::Sealed(bytes) => bytes,
            GroupResponse::NotReady => return Err(SyncError::NotReady),
            GroupResponse::NotAMember => return Err(SyncError::NotAMember),
            _ => return Err(BAD),
        };
        let (epoch, key) = self.transport.as_ref().ok_or(SyncError::Locked)?;
        let (nonce, ciphertext) = bytes.split_first_chunk::<NONCE_LEN>().ok_or(BAD)?;
        let sealed = Sealed { nonce: *nonce, ciphertext: ciphertext.to_vec() };
        decode(&open(key, &self.reply_aad(*epoch, from, &self.me(), request), &sealed).map_err(|_| BAD)?).ok_or(BAD)
    }

    /// この相手とは名簿が分かれている。相手との同期だけを止める。
    fn split_from<T>(&mut self, store: &Store, peer: &DeviceId) -> Result<T, SyncError> {
        self.state.split.insert(*peer);
        save(store, &self.state).map_err(vault_error)?;
        Err(SyncError::Forked)
    }

    /// 届いた名簿を確かめて受け入れ、鍵が作り直されていれば受け取る。
    fn apply_chain<P: HardwareKeyProvider>(&mut self, vault: &mut Vault<P>, peer: &DeviceId, update: ChainUpdate, reason: &str, rng: &mut (impl RngCore + CryptoRng)) -> Result<Synced, SyncError> {
        let (mut tracker, mut state) = (self.tracker.clone(), self.state.clone());
        for config in update.configs {
            match state.chain.iter().find(|c| c.generation == config.generation) {
                Some(ours) if ours.hash() == config.hash() => {}
                Some(_) => return self.split_from(vault.store(), peer),
                None => {
                    let last = state.chain.last().expect("not empty");
                    extend(&mut tracker, last, &config)?;
                    notice_change(&mut state.notices, last, &config, &state.cards, &update.cards, &self.me());
                    state.chain.push(config);
                }
            }
        }
        let (generation, hash) = update.head;
        if state.chain.iter().any(|c| c.generation == generation && c.hash() != hash) {
            return self.split_from(vault.store(), peer);
        }
        let latest = state.chain.last().expect("not empty").clone();
        for card in update.cards {
            if latest.members.contains(&card.device) && card.verified().is_ok() {
                state.cards.insert(card.device, card);
            }
        }
        state.cards.retain(|d, _| latest.members.contains(d));
        state.split.retain(|d| latest.members.contains(d));
        // 名刺の足りない名簿は受け取らない（あとで鍵を作り直すときに、渡す相手の鍵が分からなくなる）。
        // 外されたことを伝える名簿には、名刺が付かない。
        if latest.members.contains(&self.me()) && !latest.members.iter().all(|d| state.cards.contains_key(d)) {
            return Err(SyncError::InvalidRoster);
        }
        let mut done = Synced { roster_changed: latest.generation > self.generation(), ..Synced::default() };

        let me = self.me();
        if !latest.members.contains(&me) {
            // この端末は外された。名簿だけを覚えて、同期をやめる。
            save(vault.store(), &state).map_err(vault_error)?;
            (self.tracker, self.state) = (tracker, state);
            return Err(SyncError::NotAMember);
        }
        if latest.key_epoch > vault.key_epoch() {
            let grants = update.grants.ok_or(SyncError::NotReady)?;
            let renewed = state.chain.iter().find(|c| c.generation == grants.generation).ok_or(SyncError::UnexpectedReply)?;
            let grant = Grant::from_bytes(grants.sealed.get(&me).ok_or(SyncError::NotReady)?).map_err(vault_error)?;
            // 渡された鍵が、署名つきの名簿に載っている鍵そのものであること。
            if (grant.key_epoch, grant.vault_public) != (latest.key_epoch, latest.vault_public)
                || (renewed.key_epoch, renewed.vault_public) != (latest.key_epoch, latest.vault_public)
            {
                return Err(SyncError::UnexpectedReply);
            }
            let context = renewed.hash();
            state.grants = grants;
            let ((), skipped) = vault.adopt(&grant, &context, reason, rng, |s| save(s, &state)).map_err(vault_error)?;
            (done.rekeyed, done.skipped) = (true, skipped);
        } else if done.roster_changed || state.cards != self.state.cards {
            save(vault.store(), &state).map_err(vault_error)?;
        }
        (self.tracker, self.state) = (tracker, state);
        self.unlocked(vault)?;
        Ok(done)
    }
}

/// ほかの端末が端末を足した・外したことを、利用者への知らせに残す。
fn notice_change(notices: &mut Vec<Notice>, before: &WireConfig, after: &WireConfig, known: &BTreeMap<DeviceId, Card>, sent: &[Card], me: &DeviceId) {
    let name = |d: &DeviceId| {
        let sent = sent.iter().find(|c| c.device == *d && c.verified().is_ok());
        known.get(d).or(sent).map(|c| c.name.clone()).unwrap_or_default()
    };
    let by = signers(before, after).first().map(&name).unwrap_or_default();
    let added = after.members.iter().filter(|d| !before.members.contains(d)).map(|d| (true, d));
    let removed = before.members.iter().filter(|d| !after.members.contains(d)).map(|d| (false, d));
    for (added, device) in added.chain(removed).filter(|(_, d)| *d != me) {
        notices.push(Notice { added, device: Some(*device), name: name(device), by: by.clone() });
    }
    let added = after.passkeys.iter().filter(|p| !before.passkeys.contains(p)).map(|_| true);
    let removed = before.passkeys.iter().filter(|p| !after.passkeys.contains(p)).map(|_| false);
    for added in added.chain(removed) {
        notices.push(Notice { added, device: None, name: String::new(), by: by.clone() });
    }
    let excess = notices.len().saturating_sub(MAX_NOTICES);
    notices.drain(..excess);
}

/// 新しい復旧断片と、新しい鍵へ移せなかった項目。
pub type Renewed = (Vec<Zeroizing<String>>, Vec<DamagedItem>);

fn save(store: &Store, state: &State) -> Result<(), VaultError> {
    Ok(store.set_header(STATE_HEADER, &encode(state))?)
}

/// 新しい端末が、自分を足す名簿に署名する。`inviter` は、6 桁の照合で確かめた相手。
pub fn accept_add(me: &SigningKey, inviter: &DeviceId, mut proposed: WireConfig) -> Result<WireConfig, SyncError> {
    if !proposed.members.contains(&device_id(me)) || !proposed.members.contains(inviter) {
        return Err(SyncError::InvalidRoster);
    }
    proposed.sign(me);
    Ok(proposed)
}

/// 新しい端末が、渡された一式で Vault を作る。項目は、このあとの同期で取り込む。
#[allow(clippy::too_many_arguments)]
pub fn join<P: HardwareKeyProvider>(path: &Path, provider: P, keys: &HybridKeys, me: SigningKey, inviter: &DeviceId, welcome: Welcome, reason: &str, rng: &mut (impl RngCore + CryptoRng)) -> Result<(Vault<P>, Group), SyncError> {
    let tracker = verified_chain(&welcome.chain)?;
    let latest = welcome.chain.last().ok_or(SyncError::InvalidRoster)?.clone();
    let grant = Grant::from_bytes(&welcome.grant).map_err(vault_error)?;
    let cards: BTreeMap<_, _> = welcome.cards.into_iter().filter(|c| c.verified().is_ok()).map(|c| (c.device, c)).collect();
    let sound = latest.members.contains(inviter)
        && latest.members.contains(&device_id(&me))
        && latest.approvals.iter().any(|(d, _)| d == inviter)
        && latest.members.iter().all(|d| cards.contains_key(d))
        && (grant.key_epoch, grant.vault_public) == (latest.key_epoch, latest.vault_public);
    if !sound {
        return Err(SyncError::InvalidRoster);
    }
    let vault = Vault::join(path, provider, keys, &latest.vault_id, &grant, &latest.hash(), reason, rng).map_err(vault_error)?;
    let state = State { chain: welcome.chain, cards, grants: Grants::default(), split: BTreeSet::new(), notices: Vec::new() };
    save(vault.store(), &state).map_err(vault_error)?;
    let mut group = Group { me, tracker, state, transport: None };
    group.unlocked(&vault)?;
    Ok((vault, group))
}

/// 相手の端末と同期する（名簿 → 作り直した鍵 → 項目の順）。
///
/// `shared` を握るのは、手元を読み書きする間だけ。相手の応答を待つ間は握らない。
/// 鍵を受け取るときは、この端末の本人確認の画面が出る（`reason` はその説明）。
pub fn sync<P: HardwareKeyProvider>(shared: &impl Shared<P>, network: &mut impl GroupNetwork, peer: &DeviceId, reason: &str, rng: &mut (impl RngCore + CryptoRng)) -> Result<Synced, SyncError> {
    const GONE: SyncError = SyncError::Locked;
    let request = shared
        .with(|vault, group| {
            if !vault.is_unlocked() {
                return Err(SyncError::Locked);
            }
            group.may_change()?;
            if !group.peers().contains(peer) {
                return Err(SyncError::NotAMember);
            }
            if group.is_split_from(peer) {
                return Err(SyncError::Forked);
            }
            Ok(GroupRequest::Chain { after: group.generation(), latest: group.latest().hash() })
        })
        .ok_or(GONE)??;
    let mut done = match network.call(peer, request)? {
        GroupResponse::Chain(update) => shared.with(|vault, group| group.apply_chain(vault, peer, update, reason, rng)).ok_or(GONE)??,
        // 相手がまだ、この端末を足した名簿を受け取っていない。
        GroupResponse::NotAMember => return Err(SyncError::NotReady),
        _ => return Err(SyncError::UnexpectedReply),
    };
    if !shared.with(|_, group| group.peers().contains(peer)).ok_or(GONE)? {
        return Ok(done);
    }
    if shared.with(|vault, group| group.mailbox_is_stale(vault.store())).ok_or(GONE)? {
        return Err(SyncError::MailboxStale);
    }
    if shared.with(|_, group| group.uses_mailbox()).ok_or(GONE)? {
        let response = network.call(peer, GroupRequest::Position)?;
        shared
            .with(|vault, group| {
                let theirs = group.open_reply(peer, &GroupRequest::Position, response)?;
                group.compare_position(vault.store(), theirs)
            })
            .ok_or(GONE)??;
    }

    // 見出しを比べて、相手のほうが新しい項目を洗い出す。
    let mut wanted = Vec::new();
    let mut after: Option<String> = None;
    for _ in 0..MAX_PAGES {
        let request = GroupRequest::Heads { after: after.clone() };
        let response = network.call(peer, request.clone())?;
        let page = shared
            .with(|vault, group| {
                let page: HeadsPage = group.open_reply(peer, &request, response)?;
                for head in &page.heads {
                    let local = vault.store().record(&head.id).map_err(|e| SyncError::Vault(e.to_string()))?;
                    if local.is_none_or(|local| head.rank() > row_rank(&local)) {
                        wanted.push(head.id.clone());
                    }
                }
                Ok::<_, SyncError>(page)
            })
            .ok_or(GONE)??;
        match page.heads.last() {
            Some(last) if page.more && after.as_ref().is_none_or(|a| *a < last.id) => after = Some(last.id.clone()),
            _ => break,
        }
    }

    for _ in 0..MAX_PAGES {
        if wanted.is_empty() {
            break;
        }
        let asked: Vec<String> = wanted.iter().take(MAX_ROWS_PER_REQUEST).cloned().collect();
        let request = GroupRequest::Rows { ids: asked.clone() };
        let response = network.call(peer, request.clone())?;
        done.imported += shared
            .with(|vault, group| {
                let rows: Vec<WireRow> = group.open_reply(peer, &request, response)?;
                // 頼んだ順に入る分だけ返ってくる。最後に届いたものの次から頼み直す。
                let last = rows.iter().filter_map(|r| asked.iter().position(|id| *id == r.id)).max();
                wanted.drain(..last.map_or(asked.len(), |at| at + 1));
                let rows = rows.into_iter().filter(|r| asked.contains(&r.id)).map(Into::into).collect();
                vault.import(rows, |a, b| row_rank(a) > row_rank(b), rng).map_err(vault_error)
            })
            .ok_or(GONE)??;
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hardware_security::{InsecureSoftwareKeys, KeyProtection};
    use protocol::passkey::software::SoftwarePasskey;
    use rand_core::OsRng;
    use std::cell::RefCell;
    use std::rc::Rc;
    use vault_core::sync::new_device_keys;
    use vault_core::ItemInput;

    const AUTO: KeyProtection = KeyProtection::DeviceOnly;
    pub(super) type Device = Rc<Mutex<(Vault<InsecureSoftwareKeys>, Group)>>;

    /// 利用者のパスキー。
    pub(super) fn owner() -> &'static SoftwarePasskey {
        static OWNER: std::sync::OnceLock<SoftwarePasskey> = std::sync::OnceLock::new();
        OWNER.get_or_init(|| SoftwarePasskey::new(&mut OsRng))
    }

    fn remove_in(vault: &mut Vault<InsecureSoftwareKeys>, group: &mut Group, gone: &[DeviceId]) -> Result<Renewed, SyncError> {
        let draft = group.draft_remove(vault, gone, &mut OsRng)?.authorize(owner())?;
        group.renew(vault, draft, &mut OsRng)
    }

    fn rekey_in(vault: &mut Vault<InsecureSoftwareKeys>, group: &mut Group) {
        let draft = group.draft_rekey(vault, &mut OsRng).unwrap().authorize(owner()).unwrap();
        group.renew(vault, draft, &mut OsRng).unwrap();
    }

    fn proposal(group: &Group, card: &Card) -> WireConfig {
        group.draft_add(card).unwrap().authorize(owner()).unwrap().into_config()
    }

    pub(super) struct Dir(pub(super) std::path::PathBuf);
    impl Dir {
        pub(super) fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("nohack-group-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    /// 認証済みの通信路の代わり。`from` は偽れない。流れた応答を記録する。
    struct Net<'a> {
        from: DeviceId,
        devices: &'a [&'a Device],
        seen: RefCell<Vec<u8>>,
    }
    impl GroupNetwork for Net<'_> {
        fn call(&mut self, to: &DeviceId, request: GroupRequest) -> Result<GroupResponse, SyncError> {
            let peer = self.devices.iter().find(|d| d.lock().unwrap().1.me() == *to).ok_or(SyncError::Unreachable(to.to_hex()))?;
            let (vault, group) = &*peer.lock().unwrap();
            let request = decode(&encode(&request)).unwrap();
            let response = group.handle(vault.store(), &self.from, &request, &mut OsRng);
            self.seen.borrow_mut().extend(encode(&response));
            Ok(decode(&encode(&response)).unwrap())
        }
    }

    pub(super) fn id(d: &Device) -> DeviceId {
        d.lock().unwrap().1.me()
    }

    pub(super) fn pull(to: &Device, from: &Device) -> Result<Synced, SyncError> {
        let mut net = Net { from: id(to), devices: &[from], seen: RefCell::default() };
        sync(&**to, &mut net, &id(from), "t", &mut OsRng)
    }

    pub(super) fn item(title: &str, password: &str) -> ItemInput {
        let mut i = ItemInput::default();
        (i.title, i.password, i.url) = (title.into(), password.into(), format!("https://{title}.example"));
        i
    }

    pub(super) fn add(d: &Device, title: &str, password: &str) -> String {
        d.lock().unwrap().0.add(&item(title, password), &mut OsRng).unwrap()
    }

    pub(super) fn password(d: &Device, id: &str) -> Option<String> {
        d.lock().unwrap().0.reveal(id).ok().map(|s| s.password.clone())
    }

    pub(super) fn first(dir: &Dir) -> Device {
        let (mut vault, _) = Vault::create(&dir.0.join("a"), InsecureSoftwareKeys, AUTO, &mut OsRng).unwrap();
        let me = SigningKey::generate(&mut OsRng);
        let first = Group::draft_first(&vault, &me, vec![owner().public()], false, false, &mut OsRng).unwrap().authorize(owner()).unwrap();
        let (group, renewed) = Group::create(&mut vault, me, "a", first, &mut OsRng).unwrap();
        assert!(renewed.is_none());
        Rc::new(Mutex::new((vault, group)))
    }

    pub(super) fn invite(dir: &Dir, name: &str, from: &Device) -> Device {
        let me = SigningKey::generate(&mut OsRng);
        let keys = new_device_keys(&InsecureSoftwareKeys, AUTO, &mut OsRng).unwrap();
        let card = Card::new(&me, &keys, "device");
        let inviter = id(from);
        let (vault, group) = &mut *from.lock().unwrap();
        let approved = accept_add(&me, &inviter, proposal(group, &card)).unwrap();
        let welcome = group.finish_add(vault, &card, approved, &mut OsRng).unwrap();
        let welcome = decode(&encode(&welcome)).unwrap();
        Rc::new(Mutex::new(join(&dir.0.join(name), InsecureSoftwareKeys, &keys, me, &inviter, welcome, "t", &mut OsRng).unwrap()))
    }

    #[test]
    fn devices_converge_and_open_alone() {
        let dir = Dir::new("converge");
        let a = first(&dir);
        let ids: Vec<_> = (0..450).map(|i| add(&a, &format!("s{i}"), &format!("p{i}"))).collect();
        let b = invite(&dir, "b", &a);
        assert_eq!(pull(&b, &a).unwrap().imported, 450, "more than one request's worth");
        // 同時に同じ項目を変えても、同じ中身に落ち着く。
        a.lock().unwrap().0.update(&ids[0], &item("s0", "from-a"), &mut OsRng).unwrap();
        b.lock().unwrap().0.update(&ids[0], &item("s0", "from-b"), &mut OsRng).unwrap();
        b.lock().unwrap().0.delete(&ids[1]).unwrap();
        pull(&a, &b).unwrap();
        pull(&b, &a).unwrap();
        pull(&a, &b).unwrap();
        assert_eq!(password(&a, &ids[0]), password(&b, &ids[0]));
        assert_eq!(password(&a, &ids[1]), None);
        assert_eq!(password(&b, &ids[449]).as_deref(), Some("p449"));
        assert_eq!(pull(&a, &b).unwrap(), Synced::default(), "nothing is left to do");
    }

    #[test]
    fn a_removed_device_gets_no_keys_and_others_follow() {
        let dir = Dir::new("remove");
        let a = first(&dir);
        let old = add(&a, "mail", "p1");
        let (b, lost) = (invite(&dir, "b", &a), invite(&dir, "lost", &a));
        pull(&b, &a).unwrap();
        pull(&lost, &a).unwrap();
        let offline = add(&b, "offline", "p2");
        {
            let (vault, group) = &mut *a.lock().unwrap();
            let (shares, skipped) = remove_in(vault, group, &[id(&lost)]).unwrap();
            assert_eq!((shares.len(), skipped.len()), (3, 0));
        }
        let new = add(&a, "new", "after");

        assert_eq!(pull(&lost, &a), Err(SyncError::NotAMember));
        assert!(!lost.lock().unwrap().1.is_member());
        assert_eq!(password(&lost, &new), None);
        // 外した端末からは、何も取り込まない。
        assert_eq!(pull(&a, &lost), Err(SyncError::NotAMember));

        let done = pull(&b, &a).unwrap();
        assert!(done.rekeyed && done.roster_changed && done.skipped.is_empty());
        pull(&a, &b).unwrap();
        for d in [&a, &b] {
            assert_eq!(password(d, &old).as_deref(), Some("p1"));
            assert_eq!(password(d, &new).as_deref(), Some("after"));
            assert_eq!(password(d, &offline).as_deref(), Some("p2"));
        }
    }

    /// 2 回続けて鍵を作り直す間ずっとつながらなかった端末も、別の端末経由で追いつく。
    #[test]
    fn a_long_absent_device_catches_up_through_another() {
        let dir = Dir::new("absent");
        let a = first(&dir);
        let (b, c) = (invite(&dir, "b", &a), invite(&dir, "c", &a));
        pull(&b, &a).unwrap();
        for _ in 0..2 {
            let (vault, group) = &mut *a.lock().unwrap();
            rekey_in(vault, group);
        }
        let id = add(&a, "mail", "p1");
        pull(&c, &a).unwrap();
        assert!(pull(&b, &c).unwrap().rekeyed);
        assert_eq!(password(&b, &id).as_deref(), Some("p1"));
    }

    #[test]
    fn two_simultaneous_changes_stop_the_sync() {
        let dir = Dir::new("fork");
        let a = first(&dir);
        let (b, c) = (invite(&dir, "b", &a), invite(&dir, "c", &a));
        pull(&b, &a).unwrap();
        for (d, gone) in [(&a, &b), (&b, &a)] {
            let gone = id(gone);
            let (vault, group) = &mut *d.lock().unwrap();
            remove_in(vault, group, &[gone]).unwrap();
        }
        pull(&c, &a).unwrap();
        assert_eq!(pull(&c, &b), Err(SyncError::NotAMember), "b is no longer trusted by c");
        assert_eq!(pull(&a, &b), Err(SyncError::NotAMember));

        let dir = Dir::new("fork2");
        let a = first(&dir);
        let (b, c) = (invite(&dir, "b", &a), invite(&dir, "c", &a));
        pull(&b, &a).unwrap();
        for d in [&a, &b] {
            let (vault, group) = &mut *d.lock().unwrap();
            remove_in(vault, group, &[id(&c)]).unwrap();
        }
        assert_eq!(pull(&a, &b), Err(SyncError::Forked));
        assert!(a.lock().unwrap().1.is_forked());
        assert_eq!(pull(&a, &b), Err(SyncError::Forked), "it stays stopped");
    }

    #[test]
    fn a_locked_device_serves_but_does_not_import() {
        let dir = Dir::new("locked");
        let a = first(&dir);
        let b = invite(&dir, "b", &a);
        let id = add(&a, "mail", "p1");
        a.lock().unwrap().0.lock();
        assert_eq!(pull(&b, &a).unwrap().imported, 1);
        assert_eq!(password(&b, &id).as_deref(), Some("p1"));
        assert_eq!(pull(&a, &b), Err(SyncError::Locked));
        // 開き直して、まだ一度も解錠していない端末は応じない。
        let seed = a.lock().unwrap().1.me.clone();
        let vault = Vault::open(&dir.0.join("a"), InsecureSoftwareKeys).unwrap();
        let group = Group::load(vault.store(), seed).unwrap().unwrap();
        assert_eq!(pull(&b, &Rc::new(Mutex::new((vault, group)))), Err(SyncError::NotReady));
    }

    #[test]
    fn strangers_and_swapped_cards_are_refused() {
        let dir = Dir::new("stranger");
        let a = first(&dir);
        add(&a, "mail", "p1");
        let stranger = DeviceId(SigningKey::generate(&mut OsRng).verifying_key().to_bytes());
        let (vault, group) = &mut *a.lock().unwrap();
        for request in [GroupRequest::Chain { after: 0, latest: [0; 32] }, GroupRequest::Heads { after: None }, GroupRequest::Rows { ids: vec![] }] {
            assert_eq!(group.handle(vault.store(), &stranger, &request, &mut OsRng), GroupResponse::NotAMember);
        }
        // 受け取り用の鍵だけをすり替えた名刺。
        let make = || {
            let me = SigningKey::generate(&mut OsRng);
            let keys = new_device_keys(&InsecureSoftwareKeys, AUTO, &mut OsRng).unwrap();
            (Card::new(&me, &keys, "device"), me)
        };
        let ((good, me), (evil, _)) = (make(), make());
        let swapped = Card { receive: evil.receive.clone(), ..good.clone() };
        assert_eq!(group.draft_add(&swapped).err(), Some(SyncError::InvalidRoster));
        // 頼んだ名簿に、相手が別の端末を紛れ込ませる。
        let inviter = group.me();
        let mut padded = proposal(group, &good);
        padded.members.push(evil.device);
        padded.members.sort();
        let padded = accept_add(&me, &inviter, padded).unwrap();
        assert!(group.finish_add(vault, &good, padded, &mut OsRng).is_err());
        // 相手の署名がない名簿。
        let unsigned = proposal(group, &good);
        assert!(group.finish_add(vault, &good, unsigned, &mut OsRng).is_err());
        assert_eq!(group.members().len(), 1);
    }

    /// 通信路の暗号が解かれても、項目の行も見出しも出てこない。
    #[test]
    fn recorded_traffic_shows_no_rows() {
        let dir = Dir::new("traffic");
        let a = first(&dir);
        let b = invite(&dir, "b", &a);
        let item = add(&a, "mail", "p1");
        let mut net = Net { from: id(&b), devices: &[&a], seen: RefCell::default() };
        sync(&*b, &mut net, &id(&a), "t", &mut OsRng).unwrap();
        let row = a.lock().unwrap().0.store().record(&item).unwrap().unwrap();
        let seen = net.seen.into_inner();
        assert!(seen.len() > row.secret.len());
        for needle in [item.as_bytes(), &row.secret[..32], &row.meta[..32]] {
            assert!(!seen.windows(needle.len()).any(|w| w == needle));
        }
    }

    /// 全員が同じ中身になるまで、互いに取り込む。
    fn settle(devices: &[&Device]) {
        for round in 0.. {
            assert!(round < 12, "the devices never settle");
            let mut moved = 0;
            for to in devices {
                for from in devices.iter().filter(|d| !Rc::ptr_eq(d, to)) {
                    moved += pull(to, from).unwrap().imported;
                }
            }
            if moved == 0 {
                return;
            }
        }
    }

    /// 今の値と以前の値を合わせた、その項目に残っている全てのパスワード。
    fn passwords(d: &Device, id: &str) -> BTreeSet<String> {
        let secret = d.lock().unwrap().0.reveal(id).unwrap();
        let past = secret.history.iter().filter(|p| p.field == vault_core::PastField::Password).map(|p| p.value.clone());
        past.chain([secret.password.clone()]).collect()
    }

    fn update(d: &Device, id: &str, password: &str) {
        d.lock().unwrap().0.update(id, &item("mail", password), &mut OsRng).unwrap();
    }

    /// 編集回数の多い端末が、あとから変えた新しいパスワードを消さない。
    #[test]
    fn the_later_password_wins_and_the_other_is_kept() {
        let dir = Dir::new("later");
        let a = first(&dir);
        let id = add(&a, "mail", "p0");
        let b = invite(&dir, "b", &a);
        settle(&[&a, &b]);
        for n in 1..=5 {
            update(&a, &id, &format!("a{n}"));
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
        update(&b, &id, "newest");
        // アイコンの取得は、パスワードの新しさに影響しない。
        a.lock().unwrap().0.set_icon(&id, b"\x89PNG\r\n\x1a\nicon", &mut OsRng).unwrap();
        settle(&[&a, &b]);
        for d in [&a, &b] {
            assert_eq!(password(d, &id).as_deref(), Some("newest"));
            assert_eq!(passwords(d, &id), ["a1", "a2", "a3", "a4", "a5", "newest", "p0"].map(String::from).into());
            assert!(!d.lock().unwrap().0.list().unwrap()[0].icon.is_empty(), "the icon is merged too");
        }
    }

    /// 別々の欄を変えたら、両方の変更が残る。
    #[test]
    fn changes_to_different_fields_are_both_kept() {
        let dir = Dir::new("fields");
        let a = first(&dir);
        let id = add(&a, "mail", "p0");
        let b = invite(&dir, "b", &a);
        settle(&[&a, &b]);
        update(&a, &id, "from-a");
        let mut noted = item("mail", "p0");
        noted.notes = "from-b".into();
        noted.totp = "JBSWY3DPEHPK3PXP".into();
        b.lock().unwrap().0.update(&id, &noted, &mut OsRng).unwrap();
        settle(&[&a, &b]);
        for d in [&a, &b] {
            let secret = d.lock().unwrap().0.reveal(&id).unwrap();
            assert_eq!((secret.password.as_str(), secret.notes.as_str(), secret.totp.as_str()), ("from-a", "from-b", "JBSWY3DPEHPK3PXP"));
            assert!(d.lock().unwrap().0.list().unwrap()[0].has_totp);
        }
    }

    /// どの順で変えて取り込んでも、3 台が同じ中身に落ち着き、入力したパスワードは 1 つも消えない。
    #[test]
    fn random_edits_on_three_devices_lose_nothing() {
        let dir = Dir::new("random");
        let a = first(&dir);
        let ids: Vec<_> = (0..3).map(|i| add(&a, &format!("s{i}"), "start")).collect();
        let (b, c) = (invite(&dir, "b", &a), invite(&dir, "c", &a));
        // 足したばかりの端末のことを、全員が知るところから始める。
        settle_roster(&[&a, &b, &c]);
        let devices = [&a, &b, &c];
        let mut typed: BTreeMap<&String, BTreeSet<String>> = ids.iter().map(|id| (id, BTreeSet::from(["start".to_owned()]))).collect();
        settle(&devices);
        for step in 0..45 {
            let mut r = [0u8; 3];
            OsRng.fill_bytes(&mut r);
            let (d, id) = (devices[r[0] as usize % 3], &ids[r[1] as usize % 3]);
            if r[2] % 3 == 0 {
                pull(d, devices[(r[0] as usize + 1) % 3]).unwrap();
            } else {
                let new = format!("p{step}");
                update(d, id, &new);
                typed.get_mut(id).unwrap().insert(new);
            }
        }
        settle(&devices);
        for id in &ids {
            assert_eq!(password(&a, id), password(&b, id));
            assert_eq!(password(&b, id), password(&c, id));
            let (seen_a, seen_b, seen_c) = (passwords(&a, id), passwords(&b, id), passwords(&c, id));
            assert!(seen_a == seen_b && seen_b == seen_c);
            // 残すのは欄ごとに新しい 20 個まで。
            let expected = typed[id].len();
            assert!(if expected <= 20 { seen_a == typed[id] } else { seen_a.len() >= 20 }, "{seen_a:?} {:?}", typed[id]);
        }
    }

    fn settle_roster(devices: &[&Device]) {
        for to in devices {
            for from in devices.iter().filter(|d| !Rc::ptr_eq(d, to)) {
                let _ = pull(to, from);
            }
        }
    }

    #[test]
    fn deleting_and_editing_apart_keeps_what_was_done_last() {
        let dir = Dir::new("delete");
        let a = first(&dir);
        let (kept, gone) = (add(&a, "mail", "p0"), add(&a, "old", "p0"));
        let b = invite(&dir, "b", &a);
        settle(&[&a, &b]);
        let pause = || std::thread::sleep(std::time::Duration::from_millis(1100));
        // a が何度も変えて消したあとに、b が変えた。
        (1..=3).for_each(|n| update(&a, &kept, &format!("a{n}")));
        a.lock().unwrap().0.delete(&kept).unwrap();
        b.lock().unwrap().0.update(&gone, &item("old", "b1"), &mut OsRng).unwrap();
        pause();
        update(&b, &kept, "after");
        a.lock().unwrap().0.delete(&gone).unwrap();
        // アイコンの取得は、削除を取り消さない。
        pause();
        for n in 0..3u8 {
            b.lock().unwrap().0.set_icon(&gone, &[b"\x89PNG\r\n\x1a\n".as_slice(), &[n]].concat(), &mut OsRng).unwrap();
        }
        settle(&[&a, &b]);
        for d in [&a, &b] {
            assert_eq!(password(d, &kept).as_deref(), Some("after"), "edited after it was deleted");
            assert_eq!(password(d, &gone), None, "deleted after it was edited");
        }
    }

    fn forge(d: &Device, row: storage::RecordRow) {
        d.lock().unwrap().0.store().put_record(&row).unwrap();
    }

    fn remove(d: &Device, gone: &[DeviceId]) -> Result<(), SyncError> {
        let (vault, group) = &mut *d.lock().unwrap();
        remove_in(vault, group, gone).map(|_| ())
    }

    /// 悪意のある端末が、大きすぎる値を付けた行を送っても、外せるし、項目も変えられる。
    #[test]
    fn poisoned_rows_cannot_block_removal_or_edits() {
        let dir = Dir::new("poison");
        let a = first(&dir);
        let id = add(&a, "mail", "p1");
        let evil = invite(&dir, "evil", &a);
        settle(&[&a, &evil]);
        let high = i64::MAX as u64 - 1;
        let tomb = |id: &str, version, key_epoch, updated_at| storage::RecordRow { id: id.into(), version, key_epoch, deleted: true, meta: vec![], secret: vec![], updated_at };
        for row in [tomb("epoch", 1, high, 1), tomb("version", high, 1, 1), tomb("time", 1, 1, high), tomb(&"x".repeat(5000), 1, 1, 1), tomb(&id, high, 1, 1), tomb("", 1, 1, 1)] {
            forge(&evil, row);
        }
        assert_eq!(pull(&a, &evil).unwrap().imported, 0);
        // 以前の版で既に取り込んでいても、外せる。
        forge(&a, tomb("already-here", 1, high, 1));
        remove(&a, &[id_of(&evil)]).unwrap();
        update(&a, &id, "p2");
        assert_eq!(password(&a, &id).as_deref(), Some("p2"));
        assert_eq!(a.lock().unwrap().0.key_epoch(), 2);
    }

    fn id_of(d: &Device) -> DeviceId {
        id(d)
    }

    /// 応答の中の名簿を書き換える、悪意のある端末。
    struct Tampering<'a, F>(Net<'a>, F);
    impl<F: Fn(&mut ChainUpdate)> GroupNetwork for Tampering<'_, F> {
        fn call(&mut self, to: &DeviceId, request: GroupRequest) -> Result<GroupResponse, SyncError> {
            let mut response = self.0.call(to, request)?;
            if let GroupResponse::Chain(update) = &mut response {
                (self.1)(update);
            }
            Ok(response)
        }
    }

    /// 端末だけでなくパスキーも盗んだ `evil` が、次の名簿を作る。
    fn sign_next(evil: &Device, change: impl Fn(&mut WireConfig)) {
        forge_next(evil, change, |next| Some(owner().sign(&protocol::passkey::challenge(&next.hash()))));
    }

    fn forge_next(evil: &Device, change: impl Fn(&mut WireConfig), proof: impl Fn(&WireConfig) -> Option<PasskeyProof>) {
        let (vault, group) = &mut *evil.lock().unwrap();
        let members = group.members().iter().copied().collect();
        let (epoch, public) = (group.latest().key_epoch, group.latest().vault_public);
        let mut next = group.next(members, epoch, public);
        change(&mut next);
        next.sign(&group.me);
        next.proof = proof(&next);
        group.state.chain.push(next);
        group.tracker = verified_chain(&group.state.chain[..1]).unwrap();
        save(vault.store(), &group.state).unwrap();
    }

    #[test]
    fn a_hidden_card_or_a_jumped_epoch_cannot_block_removal() {
        let dir = Dir::new("cards");
        let a = first(&dir);
        let evil = invite(&dir, "evil", &a);
        invite(&dir, "planted", &evil);
        let hide = |u: &mut ChainUpdate| u.cards.clear();
        let mut net = Tampering(Net { from: id(&a), devices: &[&evil], seen: RefCell::default() }, hide);
        assert_eq!(sync(&*a, &mut net, &id(&evil), "t", &mut OsRng), Err(SyncError::InvalidRoster));
        remove(&a, &[id(&evil)]).unwrap();
        assert!(a.lock().unwrap().1.peers().is_empty());

        let dir = Dir::new("jump");
        let a = first(&dir);
        let evil = invite(&dir, "evil", &a);
        sign_next(&evil, |c| c.key_epoch = i64::MAX as u64 - 1);
        assert_eq!(pull(&a, &evil), Err(SyncError::InvalidRoster));
        remove(&a, &[id(&evil)]).unwrap();
        assert!(a.lock().unwrap().1.peers().is_empty());
    }

    /// わざと名簿を分けた端末だけが孤立し、残りの端末は同期も取り外しも続けられる。
    #[test]
    fn a_device_that_forks_the_list_only_cuts_itself_off() {
        let dir = Dir::new("evilfork");
        let a = first(&dir);
        let (b, evil) = (invite(&dir, "b", &a), invite(&dir, "evil", &a));
        settle_roster(&[&a, &b, &evil]);
        let mail = add(&a, "mail", "p1");
        // evil と a が、同じ版から別々の名簿を作る。
        sign_next(&evil, |_| {});
        let c = invite(&dir, "c", &a);
        assert_eq!(pull(&a, &evil), Err(SyncError::Forked));
        assert_eq!(pull(&evil, &a), Err(SyncError::Forked));
        for d in [&b, &c] {
            pull(d, &a).unwrap();
            assert_eq!(password(d, &mail).as_deref(), Some("p1"));
        }
        remove(&a, &[id(&evil)]).unwrap();
        assert!(!a.lock().unwrap().1.is_forked());
        let new = add(&a, "new", "secret");
        for d in [&b, &c] {
            pull(d, &a).unwrap();
            assert_eq!(password(d, &new).as_deref(), Some("secret"));
        }
        assert_eq!(pull(&a, &evil), Err(SyncError::NotAMember));
        assert!(pull(&evil, &a).is_err());
        assert_eq!(password(&evil, &new), None);
    }

    /// 相手の鎖のほうが短くても、分かれていることに気付く。
    #[test]
    fn a_shorter_branch_is_noticed_too() {
        let dir = Dir::new("short");
        let a = first(&dir);
        let b = invite(&dir, "b", &a);
        sign_next(&b, |_| {});
        for _ in 0..2 {
            let (vault, group) = &mut *a.lock().unwrap();
            rekey_in(vault, group);
        }
        assert_eq!(pull(&a, &b), Err(SyncError::Forked));
    }

    /// 盗まれた端末が足した端末は、誰が足したかが分かり、一緒に外せる。
    #[test]
    fn devices_planted_by_a_stolen_one_are_found_and_removed() {
        let dir = Dir::new("planted");
        let a = first(&dir);
        let (b, stolen) = (invite(&dir, "b", &a), invite(&dir, "stolen", &a));
        let planted = invite(&dir, "planted", &stolen);
        let deeper = invite(&dir, "deeper", &planted);
        pull(&a, &deeper).unwrap_err();
        pull(&a, &stolen).unwrap();
        assert!(a.lock().unwrap().1.peers().contains(&id(&planted)));
        pull(&stolen, &planted).unwrap();
        pull(&a, &stolen).unwrap();
        {
            let first = id(&a);
            let group = &a.lock().unwrap().1;
            let mut brought = group.brought_by(&id(&stolen));
            let mut expected = vec![id(&planted), id(&deeper)];
            brought.sort();
            expected.sort();
            assert_eq!(brought, expected);
            assert_eq!(group.added_by(&id(&stolen)), [first]);
            assert!(group.added_by(&first).is_empty());
            assert_eq!(group.notices().iter().map(|n| (n.added, n.device.unwrap())).collect::<Vec<_>>(), [(true, id(&planted)), (true, id(&deeper))]);
        }
        let all = [id(&stolen), id(&planted), id(&deeper)];
        remove(&a, &all).unwrap();
        let new = add(&a, "new", "secret");
        assert_eq!(a.lock().unwrap().1.peers(), [id(&b)]);
        for d in [&stolen, &planted, &deeper] {
            assert!(pull(d, &a).is_err());
            assert_eq!(password(d, &new), None);
        }
        pull(&b, &a).unwrap();
        assert_eq!(password(&b, &new).as_deref(), Some("secret"));
        assert!(b.lock().unwrap().1.notices().iter().any(|n| !n.added && n.device == Some(id(&stolen))));
        let (vault, group) = &mut *a.lock().unwrap();
        group.clear_notices(vault.store()).unwrap();
        assert!(Group::load(vault.store(), group.me.clone()).unwrap().unwrap().notices().is_empty());
    }

    /// 端末だけを盗んでも、外すことも、足すことも、パスキーを替えることもできない。作った名簿は誰も受け取らない。
    #[test]
    fn a_stolen_device_without_the_passkey_changes_nothing() {
        let dir = Dir::new("nopasskey");
        let a = first(&dir);
        let mail = add(&a, "mail", "p1");
        let (b, stolen) = (invite(&dir, "b", &a), invite(&dir, "stolen", &a));
        settle_roster(&[&a, &b, &stolen]);
        let thief = SoftwarePasskey::new(&mut OsRng);
        {
            let (vault, group) = &mut *stolen.lock().unwrap();
            let refused = |draft: Result<Draft, SyncError>| assert_eq!(draft.unwrap().authorize(&thief).err(), Some(SyncError::PasskeyUnavailable));
            refused(group.draft_remove(vault, &[id(&a)], &mut OsRng));
            refused(group.draft_rekey(vault, &mut OsRng));
            refused(group.draft_passkeys(vec![thief.public()]));
            let keys = new_device_keys(&InsecureSoftwareKeys, AUTO, &mut OsRng).unwrap();
            refused(group.draft_add(&Card::new(&SigningKey::generate(&mut OsRng), &keys, "x")));
        }
        // アプリを書き換えて、確認を飛ばした名簿を配る。
        let gone = id(&a);
        type Change<'a> = Box<dyn Fn(&mut WireConfig) + 'a>;
        let changes: [Change; 3] = [Box::new(|c| c.members.retain(|d| *d != gone)), Box::new(|c| c.passkeys = vec![thief.public()]), Box::new(|c| c.passkeys = sorted(vec![owner().public(), thief.public()]))];
        let old = a.lock().unwrap().1.latest().proof.clone();
        let own = |next: &WireConfig| Some(thief.sign(&protocol::passkey::challenge(&next.hash())));
        let saved = stolen.lock().unwrap().1.state.clone();
        for change in &changes {
            for how in 0..3 {
                forge_next(&stolen, change, |next| [None, old.clone(), own(next)][how].clone());
                for d in [&a, &b] {
                    let before = d.lock().unwrap().1.generation();
                    assert_eq!(pull(d, &stolen), Err(SyncError::InvalidRoster));
                    assert_eq!(d.lock().unwrap().1.generation(), before);
                }
                stolen.lock().unwrap().1.state = saved.clone();
            }
        }
        // 手元の端末は、盗まれた端末を外せる。
        remove(&a, &[id(&stolen)]).unwrap();
        pull(&b, &a).unwrap();
        assert_eq!(password(&b, &mail).as_deref(), Some("p1"));
        assert!(pull(&stolen, &a).is_err());
    }

    #[test]
    fn passkeys_can_be_added_and_replaced_everywhere() {
        let dir = Dir::new("passkeys");
        let a = first(&dir);
        let b = invite(&dir, "b", &a);
        pull(&b, &a).unwrap();
        let second = SoftwarePasskey::new(&mut OsRng);
        {
            let (vault, group) = &mut *b.lock().unwrap();
            assert!(!group.passkeys_are_safe());
            assert_eq!(group.draft_passkeys(vec![]).err(), Some(SyncError::InvalidRoster), "the last one stays");
            // 新しいパスキーが、自分自身を足すことは承認できない。
            let both = vec![owner().public(), second.public()];
            assert_eq!(group.draft_passkeys(both.clone()).unwrap().authorize(&second).err(), Some(SyncError::PasskeyUnavailable));
            let change = group.draft_passkeys(both).unwrap().authorize(owner()).unwrap();
            group.commit(vault.store(), change).unwrap();
            assert!(group.passkeys_are_safe());
            assert_eq!(group.passkey_added_by(&second.public()), "device");
            assert_eq!(group.passkey_added_by(&owner().public()), "a");
        }
        pull(&a, &b).unwrap();
        {
            let (vault, group) = &mut *a.lock().unwrap();
            assert_eq!(group.notices().iter().map(|n| (n.added, n.device, n.by.as_str())).collect::<Vec<_>>(), [(true, None, "device")]);
            // 残したほうだけで、失くしたほうを外せる。外したパスキーでは、もう何も変えられない。
            let change = group.draft_passkeys(vec![second.public()]).unwrap().authorize(&second).unwrap();
            group.commit(vault.store(), change).unwrap();
            assert_eq!(group.draft_rekey(vault, &mut OsRng).unwrap().authorize(owner()).err(), Some(SyncError::PasskeyUnavailable));
        }
        assert!(pull(&b, &a).unwrap().roster_changed);
        assert_eq!(b.lock().unwrap().1.passkeys(), [second.public()]);
    }

    /// パスキーの確認を待つ間に名簿や鍵が変わったら、古い下書きは確定できない。
    #[test]
    fn a_draft_does_not_survive_another_change() {
        let dir = Dir::new("outdated");
        let a = first(&dir);
        let b = invite(&dir, "b", &a);
        let (vault, group) = &mut *a.lock().unwrap();
        let ok = |d: Draft| d.authorize(owner()).unwrap();
        let (one, two) = (group.draft_remove(vault, &[id(&b)], &mut OsRng).unwrap(), group.draft_rekey(vault, &mut OsRng).unwrap());
        let extra = group.draft_passkeys(vec![owner().public(), SoftwarePasskey::new(&mut OsRng).public()]).unwrap();
        group.renew(vault, ok(two), &mut OsRng).unwrap();
        assert_eq!(group.renew(vault, ok(one), &mut OsRng).err(), Some(SyncError::Outdated));
        assert_eq!(group.commit(vault.store(), ok(extra)), Err(SyncError::Outdated));
        assert_eq!((vault.key_epoch(), group.peers().len()), (2, 1));
    }

    /// 手元の端末を正としてやり直すと、鍵も替わり、前の相手は続きを読めない。
    #[test]
    fn starting_over_renews_the_keys() {
        let dir = Dir::new("over");
        let a = first(&dir);
        let mail = add(&a, "mail", "p1");
        let old = invite(&dir, "old", &a);
        pull(&old, &a).unwrap();
        {
            let (vault, group) = &mut *a.lock().unwrap();
            let me = group.me.clone();
            let draft = Group::draft_first(vault, &me, group.passkeys().to_vec(), true, group.uses_mailbox(), &mut OsRng).unwrap().authorize(owner()).unwrap();
            let (fresh, renewed) = Group::create(vault, me, "a", draft, &mut OsRng).unwrap();
            assert_eq!(renewed.unwrap().0.len(), 3);
            *group = fresh;
            assert_eq!(vault.key_epoch(), 2);
        }
        assert_eq!(password(&a, &mail).as_deref(), Some("p1"));
        assert_eq!(pull(&old, &a), Err(SyncError::NotReady));
        let new = invite(&dir, "new", &a);
        pull(&new, &a).unwrap();
        assert_eq!(password(&new, &mail).as_deref(), Some("p1"));
    }
}
