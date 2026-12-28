//! 同じ Vault を、どの端末でも単独で開ける同期（端末の名簿・鍵の受け渡し・項目の同期）。
//!
//! 鍵を分けて持つ方式（[`crate::Node`]）とは別のもの。こちらは全端末が Vault 鍵を持つ。
//!
//! - 名簿は署名の鎖（`protocol`）。今の端末が署名したものだけを次の版と認める。
//! - 端末を足すときは、相手の [`Card`]（署名鍵と受け取り用の鍵）を 6 桁の照合で確かめてから、
//!   [`Group::propose_add`] → 相手の [`accept_add`] → [`Group::finish_add`] → 相手の [`join`]。
//! - 端末を外す（[`Group::remove`]）と、Vault 鍵と復旧鍵を作り直し、残す端末にだけ渡す。
//! - 2 台が同時に名簿を変えて鎖が分かれたら、自動では選ばずに同期を止める（[`SyncError::Forked`]）。
//!
//! 同期の中身は、通信路の暗号に加えて、Vault 鍵から導いた対称鍵でも包む。通信を保存しておき、
//! 将来の量子計算機で通信路の暗号を解いても、中身は読めない。
//!
//! 通信路は「相手が誰か（[`DeviceId`]）を認証済み」であることを前提にする。未監査。

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;

use crypto_core::{encoding, open, seal, Sealed, NONCE_LEN};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use hardware_security::hybrid::{HybridKeys, HybridPublic};
use hardware_security::HardwareKeyProvider;
use protocol::{approve, Approval, ConfigTracker, MembershipConfig, MembershipError, SignedConfig};
use rand_core::{CryptoRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use storage::Store;
use vault_core::sync::Grant;
use vault_core::{DamagedItem, Vault, VaultError};
use zeroize::Zeroizing;

use crate::{decode, encode, heads_page, row_rank, rows_reply, DeviceId, SyncError, SyncHead, WireRow, MAX_ROWS_PER_REQUEST, SYNC_REPLY_BUDGET};

const STATE_HEADER: &str = "sync_group";
const CARD_DOMAIN: &[u8] = b"nohack/device-card/v1";
/// 1 回の同期で、相手に続きを頼む回数の上限（相手が続きを返し続けても、ここで止める）。
const MAX_PAGES: usize = 256;
/// 名簿に載せられる端末の数の上限。
pub const MAX_MEMBERS: usize = 16;

fn vault_error(e: VaultError) -> SyncError {
    match e {
        VaultError::Locked => SyncError::Locked,
        other => SyncError::Vault(other.to_string()),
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
    key_epoch: u64,
    vault_public: [u8; 32],
    approvals: Vec<(DeviceId, Vec<u8>)>,
}

impl WireConfig {
    fn config(&self) -> MembershipConfig {
        MembershipConfig {
            vault_id: self.vault_id.clone(),
            generation: self.generation,
            prev_hash: self.prev_hash,
            members: self.members.iter().map(|d| protocol::Member { device_id: d.to_hex(), signing_key: d.0 }).collect(),
            // どの端末も単独で名簿を変えられる（1 台しか残っていなくても、失くした端末を外せるように）。
            approval_threshold: 1,
            key_epoch: self.key_epoch,
            group_public_key: self.vault_public,
        }
    }

    fn signed(&self) -> Result<SignedConfig, SyncError> {
        let approvals = self
            .approvals
            .iter()
            .map(|(d, s)| Ok(Approval { device_id: d.to_hex(), signature: s.as_slice().try_into().map_err(|_| SyncError::InvalidRoster)? }))
            .collect::<Result<_, SyncError>>()?;
        Ok(SignedConfig { config: self.config(), approvals })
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
    /// 鎖が分かれているのを見つけた。利用者が決めるまで同期しない。
    forked: bool,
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
    for config in rest {
        tracker.offer(config.signed()?).map_err(chain_error)?;
    }
    Ok(tracker)
}

impl Group {
    /// 1 台目の端末で、同期を始める。
    pub fn create<P: HardwareKeyProvider>(vault: &Vault<P>, me: SigningKey, name: &str, rng: &mut (impl RngCore + CryptoRng)) -> Result<Self, SyncError> {
        let transport = vault.transport_key().map_err(vault_error)?;
        let card = Card::new(&me, &vault.device_keys(rng).map_err(vault_error)?, name);
        let mut first = WireConfig {
            vault_id: vault.vault_id().to_owned(),
            generation: 0,
            prev_hash: [0; 32],
            members: vec![card.device],
            key_epoch: vault.key_epoch(),
            vault_public: vault.vault_public(),
            approvals: Vec::new(),
        };
        first.sign(&me);
        let state = State { chain: vec![first], cards: BTreeMap::from([(card.device, card)]), grants: Grants::default(), forked: false };
        let group = Self { me, tracker: verified_chain(&state.chain)?, state, transport: Some((vault.key_epoch(), transport)) };
        save(vault.store(), &group.state).map_err(vault_error)?;
        Ok(group)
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

    pub fn peers(&self) -> Vec<DeviceId> {
        let me = self.me();
        self.members().iter().copied().filter(|d| *d != me).collect()
    }

    /// この端末が外されていないか。
    pub fn is_member(&self) -> bool {
        self.members().contains(&self.me())
    }

    pub fn is_forked(&self) -> bool {
        self.state.forked
    }

    fn may_change(&self) -> Result<(), SyncError> {
        if self.state.forked {
            return Err(SyncError::Forked);
        }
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
            key_epoch,
            vault_public,
            approvals: Vec::new(),
        }
    }

    /// 端末を足す名簿を作る。相手に渡して署名してもらう。
    ///
    /// 呼ぶ前に、この名刺が目の前の端末のものだと利用者が確かめていること（6 桁の照合）。
    pub fn propose_add(&self, card: &Card) -> Result<WireConfig, SyncError> {
        self.may_change()?;
        card.verified()?;
        let mut members: BTreeSet<_> = self.members().iter().copied().collect();
        if !members.insert(card.device) || members.len() > MAX_MEMBERS {
            return Err(SyncError::InvalidRoster);
        }
        let mut next = self.next(members, self.latest().key_epoch, self.latest().vault_public);
        next.sign(&self.me);
        Ok(next)
    }

    /// 相手の署名を受け取って端末を足し、相手に渡す一式を返す。
    pub fn finish_add<P: HardwareKeyProvider>(&mut self, vault: &Vault<P>, card: &Card, approved: WireConfig, rng: &mut (impl RngCore + CryptoRng)) -> Result<Welcome, SyncError> {
        self.may_change()?;
        let to = card.verified()?;
        // 頼んだとおりの名簿か（相手が別の端末を紛れ込ませていないか）。
        if approved.config() != self.propose_add(card)?.config() || vault.key_epoch() != approved.key_epoch {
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

    /// 端末を外す。鍵を全て作り直し、残す端末にだけ渡す分を用意する。新しい復旧断片を返す。
    ///
    /// 外した端末が、その時点までに持っていた中身は守れない。
    pub fn remove<P: HardwareKeyProvider, R: RngCore + CryptoRng>(&mut self, vault: &mut Vault<P>, device: &DeviceId, rng: &mut R) -> Result<(Vec<Zeroizing<String>>, Vec<DamagedItem>), SyncError> {
        if *device == self.me() || !self.members().contains(device) {
            return Err(SyncError::InvalidRoster);
        }
        self.renew(vault, Some(device), rng)
    }

    /// 端末はそのままで、鍵を全て作り直す（復旧断片を預け直すとき）。
    pub fn rekey<P: HardwareKeyProvider, R: RngCore + CryptoRng>(&mut self, vault: &mut Vault<P>, rng: &mut R) -> Result<(Vec<Zeroizing<String>>, Vec<DamagedItem>), SyncError> {
        self.renew(vault, None, rng)
    }

    fn renew<P: HardwareKeyProvider, R: RngCore + CryptoRng>(&mut self, vault: &mut Vault<P>, without: Option<&DeviceId>, rng: &mut R) -> Result<(Vec<Zeroizing<String>>, Vec<DamagedItem>), SyncError> {
        self.may_change()?;
        // 前の作り直しをまだ受け取っていない端末からは、続けて作り直さない。
        if vault.key_epoch() != self.latest().key_epoch {
            return Err(SyncError::NotReady);
        }
        let me = self.me();
        let members: BTreeSet<_> = self.members().iter().copied().filter(|d| Some(d) != without).collect();
        let mut receivers = Vec::new();
        for device in members.iter().filter(|d| **d != me) {
            receivers.push((*device, self.state.cards.get(device).ok_or(SyncError::InvalidRoster)?.verified()?));
        }
        let this = &*self;
        let outcome = vault
            .rekey(rng, |store, new, rng| {
                let mut config = this.next(members, new.key_epoch(), new.vault_public());
                config.sign(&this.me);
                let mut tracker = this.tracker.clone();
                let signed = config.signed().map_err(|_| VaultError::Corrupt("invalid device list"))?;
                tracker.offer(signed).map_err(|_| VaultError::Corrupt("invalid device list"))?;
                let (generation, context) = (config.generation, config.hash());
                let mut sealed = BTreeMap::new();
                for (device, to) in &receivers {
                    sealed.insert(*device, new.grant(to, &context, rng)?.to_bytes());
                }
                let mut state = this.state.clone();
                state.chain.push(config);
                state.grants = Grants { generation, sealed };
                state.cards.retain(|d, _| Some(d) != without);
                save(store, &state)?;
                Ok((tracker, state))
            })
            .map_err(vault_error)?;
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
            return GroupResponse::Chain(ChainUpdate { configs, cards: known.0, grants: known.1 });
        }
        if !member {
            return GroupResponse::NotAMember;
        }
        if self.state.forked {
            return GroupResponse::NotReady;
        }
        let body = match request {
            GroupRequest::Heads { after } => heads_page(store, after.as_deref(), SYNC_REPLY_BUDGET).map(|(heads, more)| encode(&HeadsPage { heads, more })),
            GroupRequest::Rows { ids } => rows_reply(store, ids, SYNC_REPLY_BUDGET).map(|rows| encode(&rows)),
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

    /// 届いた名簿を確かめて受け入れ、鍵が作り直されていれば受け取る。
    fn apply_chain<P: HardwareKeyProvider>(&mut self, vault: &mut Vault<P>, update: ChainUpdate, reason: &str, rng: &mut (impl RngCore + CryptoRng)) -> Result<Synced, SyncError> {
        let (mut tracker, mut state) = (self.tracker.clone(), self.state.clone());
        for config in update.configs {
            let known = state.chain.last().map_or(0, |c| c.generation);
            match tracker.offer(config.signed()?) {
                Ok(()) if config.generation > known => state.chain.push(config),
                Ok(()) => {}
                Err(MembershipError::Fork(_)) => {
                    self.state.forked = true;
                    save(vault.store(), &self.state).map_err(vault_error)?;
                    return Err(SyncError::Forked);
                }
                Err(MembershipError::Rollback { .. }) => {
                    // もっと前の版から分かれていた。
                    if state.chain.iter().any(|c| c.generation == config.generation && c.hash() != config.hash()) {
                        return Err(SyncError::Forked);
                    }
                }
                Err(e) => return Err(chain_error(e)),
            }
        }
        let latest = state.chain.last().expect("not empty").clone();
        for card in update.cards {
            if latest.members.contains(&card.device) && card.verified().is_ok() {
                state.cards.insert(card.device, card);
            }
        }
        state.cards.retain(|d, _| latest.members.contains(d));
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
    let state = State { chain: welcome.chain, cards, grants: Grants::default(), forked: false };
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
            Ok(GroupRequest::Chain { after: group.generation(), latest: group.latest().hash() })
        })
        .ok_or(GONE)??;
    let mut done = match network.call(peer, request)? {
        GroupResponse::Chain(update) => shared.with(|vault, group| group.apply_chain(vault, update, reason, rng)).ok_or(GONE)??,
        // 相手がまだ、この端末を足した名簿を受け取っていない。
        GroupResponse::NotAMember => return Err(SyncError::NotReady),
        _ => return Err(SyncError::UnexpectedReply),
    };
    if !shared.with(|_, group| group.peers().contains(peer)).ok_or(GONE)? {
        return Ok(done);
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
                vault.import(rows, |new, local| row_rank(new) > row_rank(local)).map_err(vault_error)
            })
            .ok_or(GONE)??;
    }
    Ok(done)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hardware_security::{InsecureSoftwareKeys, KeyProtection};
    use rand_core::OsRng;
    use std::cell::RefCell;
    use std::rc::Rc;
    use vault_core::sync::new_device_keys;
    use vault_core::ItemInput;

    const AUTO: KeyProtection = KeyProtection::DeviceOnly;
    type Device = Rc<Mutex<(Vault<InsecureSoftwareKeys>, Group)>>;

    struct Dir(std::path::PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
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

    fn id(d: &Device) -> DeviceId {
        d.lock().unwrap().1.me()
    }

    fn pull(to: &Device, from: &Device) -> Result<Synced, SyncError> {
        let mut net = Net { from: id(to), devices: &[from], seen: RefCell::default() };
        sync(&**to, &mut net, &id(from), "t", &mut OsRng)
    }

    fn item(title: &str, password: &str) -> ItemInput {
        let mut i = ItemInput::default();
        (i.title, i.password, i.url) = (title.into(), password.into(), format!("https://{title}.example"));
        i
    }

    fn add(d: &Device, title: &str, password: &str) -> String {
        d.lock().unwrap().0.add(&item(title, password), &mut OsRng).unwrap()
    }

    fn password(d: &Device, id: &str) -> Option<String> {
        d.lock().unwrap().0.reveal(id).ok().map(|s| s.password.clone())
    }

    fn first(dir: &Dir) -> Device {
        let (vault, _) = Vault::create(&dir.0.join("a"), InsecureSoftwareKeys, AUTO, &mut OsRng).unwrap();
        let group = Group::create(&vault, SigningKey::generate(&mut OsRng), "a", &mut OsRng).unwrap();
        Rc::new(Mutex::new((vault, group)))
    }

    fn invite(dir: &Dir, name: &str, from: &Device) -> Device {
        let me = SigningKey::generate(&mut OsRng);
        let keys = new_device_keys(&InsecureSoftwareKeys, AUTO, &mut OsRng).unwrap();
        let card = Card::new(&me, &keys, "device");
        let inviter = id(from);
        let (vault, group) = &mut *from.lock().unwrap();
        let approved = accept_add(&me, &inviter, group.propose_add(&card).unwrap()).unwrap();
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
            let (shares, skipped) = group.remove(vault, &id(&lost), &mut OsRng).unwrap();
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
            group.rekey(vault, &mut OsRng).unwrap();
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
            group.remove(vault, &gone, &mut OsRng).unwrap();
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
            group.remove(vault, &id(&c), &mut OsRng).unwrap();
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
        assert_eq!(group.propose_add(&swapped), Err(SyncError::InvalidRoster));
        // 頼んだ名簿に、相手が別の端末を紛れ込ませる。
        let inviter = group.me();
        let mut padded = group.propose_add(&good).unwrap();
        padded.members.push(evil.device);
        padded.members.sort();
        let padded = accept_add(&me, &inviter, padded).unwrap();
        assert!(group.finish_add(vault, &good, padded, &mut OsRng).is_err());
        // 相手の署名がない名簿。
        let unsigned = group.propose_add(&good).unwrap();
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
}
