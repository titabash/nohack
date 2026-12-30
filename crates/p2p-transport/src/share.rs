//! どの端末でも単独で開ける同期（`sync_engine::group`）の通信と、端末を足す手順。
//!
//! # 端末を足す手順
//!
//! 1. 今の端末が招待のコード（接続先と 1 回限りの合い言葉）を出し、新しい端末に入力してもらう。
//! 2. 新しい端末は名刺と、乱数のハッシュ（約束）を送る。今の端末は名刺と自分の乱数を返す。
//!    そのあとで新しい端末が乱数を明かす。両方の画面に、名刺と乱数から作った 6 桁が出る。
//! 3. 利用者が両方の画面で 6 桁を見比べて確かめ、今の端末でパスキーを使うと、名簿の署名と鍵の受け渡しに進む。
//!
//! 間に入った者は、相手の乱数を見る前に自分の値を決めなければならないので、6 桁が揃う見込みは
//! 1 回の招待につき 100 万分の 1 しかない。1 つの招待は、1 台にしか応じない。
//!
//! 未監査。

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use iroh::endpoint::{presets, Connection};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{Endpoint, EndpointAddr, PublicKey, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use sync_engine::group::mailbox::{Change, Changed, Mailbox};
use sync_engine::group::{accept_add, Card, GroupNetwork, GroupRequest, GroupResponse, Shared, Welcome, WireConfig};
use sync_engine::{decode, encode, DeviceId, HardwareKeyProvider, OsRng, SyncError};

use crate::{Changes, Connectivity, TransportError, CALL_TIMEOUT, NOTIFY_TIMEOUT};

const SYNC_ALPN: &[u8] = b"nohack/share/1";
const JOIN_ALPN: &[u8] = b"nohack/join/1";
const MAX_BYTES: usize = 4 * 1024 * 1024;
const MAX_JOIN_REQUEST: usize = 64 * 1024;
/// 招待のコードが使える時間。
pub const INVITE_SECS: u64 = 10 * 60;
const CODE_PREFIX: &str = "nhs1-";
/// つながらない相手を待つ時間。電源の切れた端末があっても、ほかの端末との同期を長く止めない。
const CONNECT_TIMEOUT: Duration = Duration::from_secs(6);
const POLL: Duration = Duration::from_millis(700);

fn random<const N: usize>() -> [u8; N] {
    use rand_core::RngCore;
    let mut bytes = [0u8; N];
    OsRng.fill_bytes(&mut bytes);
    bytes
}

fn digest(domain: &str, parts: &[&[u8]]) -> [u8; 32] {
    let mut hash = Sha256::new();
    for part in std::iter::once(&domain.as_bytes()).chain(parts) {
        hash.update((part.len() as u64).to_le_bytes());
        hash.update(part);
    }
    hash.finalize().into()
}

/// 両方の画面に出す 6 桁。
fn check_code(secret: &[u8; 32], inviter: &Card, guest: &Card, inviter_nonce: &[u8; 32], guest_nonce: &[u8; 32]) -> String {
    let hash = digest("nohack/join/check/v1", &[secret, &inviter.hash(), &guest.hash(), inviter_nonce, guest_nonce]);
    format!("{:06}", u64::from_le_bytes(hash[..8].try_into().expect("8 bytes")) % 1_000_000)
}

fn commitment(nonce: &[u8; 32]) -> [u8; 32] {
    digest("nohack/join/commit/v1", &[nonce])
}

#[derive(Serialize, Deserialize)]
struct Code {
    addr: EndpointAddr,
    /// 直接の通信だけを使う（中継や名前解決のサーバーに、IP アドレスを見せない）。
    direct: bool,
    secret: [u8; 32],
}

/// 同期の要求。接続先は起動のたびに変わるので、今のものを毎回伝える。
#[derive(Serialize, Deserialize)]
struct Call {
    addr: EndpointAddr,
    request: GroupRequest,
}

#[derive(Serialize, Deserialize)]
enum JoinRequest {
    Hello { secret: [u8; 32], card: Card, addr: EndpointAddr, commitment: [u8; 32] },
    Reveal { nonce: [u8; 32] },
    /// 今の端末の利用者が確かめたかを尋ねる。
    Poll,
    Approve(WireConfig),
}

#[derive(Serialize, Deserialize)]
enum JoinReply {
    Hello { card: Card, nonce: [u8; 32] },
    Revealed,
    Waiting,
    Proposed(WireConfig),
    Welcome(Box<Welcome>),
    Refused,
}

struct Guest {
    id: DeviceId,
    card: Card,
    addr: EndpointAddr,
    commitment: [u8; 32],
    nonce: [u8; 32],
    check: Option<String>,
    /// 利用者が 6 桁とパスキーで確かめた名簿。
    approved: Option<WireConfig>,
    /// 応答が途中で失われても、同じものを渡し直せるように残す。
    welcome: Option<Welcome>,
}

struct Invite {
    secret: [u8; 32],
    until: Instant,
    guest: Option<Guest>,
}

/// 招待の様子（画面用）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum InviteView {
    /// 新しい端末を待っている。
    Waiting,
    /// 6 桁を見比べてもらう。
    Check { name: String, code: String },
    /// 利用者が確かめた。相手の側の確認を待っている。
    Confirmed { name: String },
    Joined { device: DeviceId, name: String },
}

/// 足した端末。
#[derive(Clone, Debug)]
pub struct Joined {
    pub device: DeviceId,
    pub name: String,
    pub addr: EndpointAddr,
}

type SyncHandler = dyn Fn(&DeviceId, &Call) -> GroupResponse + Send + Sync;
type JoinHandler = dyn Fn(&DeviceId, JoinRequest) -> JoinReply + Send + Sync;

#[derive(Clone)]
struct SyncProtocol(Arc<SyncHandler>);
#[derive(Clone)]
struct JoinProtocol(Arc<JoinHandler>);

impl std::fmt::Debug for SyncProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("nohack share handler")
    }
}
impl std::fmt::Debug for JoinProtocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("nohack join handler")
    }
}

/// 要求 1 つにつきストリーム 1 本で応じる。相手の識別子は、接続の確立時に検証された鍵から取る。
async fn serve(connection: Connection, limit: usize, answer: impl Fn(DeviceId, Vec<u8>) -> Option<Vec<u8>> + Clone + Send + 'static) {
    let from = DeviceId(*connection.remote_id().as_bytes());
    while let Ok((mut send, mut recv)) = connection.accept_bi().await {
        let Ok(bytes) = recv.read_to_end(limit).await else { break };
        let answer = answer.clone();
        let Ok(Some(reply)) = tokio::task::spawn_blocking(move || answer(from, bytes)).await else { break };
        if send.write_all(&reply).await.is_err() || send.finish().is_err() {
            break;
        }
    }
}

impl ProtocolHandler for SyncProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let handler = Arc::clone(&self.0);
        serve(connection, MAX_JOIN_REQUEST, move |from, bytes| Some(encode(&handler(&from, &decode(&bytes)?)))).await;
        Ok(())
    }
}

impl ProtocolHandler for JoinProtocol {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        let handler = Arc::clone(&self.0);
        serve(connection, MAX_JOIN_REQUEST, move |from, bytes| Some(encode(&handler(&from, decode(&bytes)?)))).await;
        Ok(())
    }
}

async fn bind(seed: &[u8; 32], connectivity: Connectivity) -> Result<Endpoint, TransportError> {
    let builder = match connectivity {
        Connectivity::DirectOnly => Endpoint::builder(presets::Minimal),
        Connectivity::PublicRelays => Endpoint::builder(presets::N0),
    };
    builder.secret_key(SecretKey::from_bytes(seed)).bind().await.map_err(|e| TransportError::Bind(e.to_string()))
}

async fn exchange(endpoint: &Endpoint, addr: EndpointAddr, alpn: &[u8], request: Vec<u8>) -> Option<Vec<u8>> {
    let connection = tokio::time::timeout(CONNECT_TIMEOUT, endpoint.connect(addr, alpn)).await.ok()?.ok()?;
    let (mut send, mut recv) = connection.open_bi().await.ok()?;
    send.write_all(&request).await.ok()?;
    send.finish().ok()?;
    let reply = recv.read_to_end(MAX_BYTES).await.ok();
    connection.close(0u32.into(), b"done");
    reply
}

struct Common {
    invite: Mutex<Option<Invite>>,
    joined: Mutex<Vec<Joined>>,
    /// 名簿の端末が、前に尋ねてから伝えてきた接続先。
    heard: Mutex<BTreeMap<DeviceId, EndpointAddr>>,
    changes: Changes,
}

impl Common {
    /// 有効な招待だけを貸し出す。
    fn invite(&self) -> MutexGuard<'_, Option<Invite>> {
        let mut invite = self.invite.lock().unwrap_or_else(|e| e.into_inner());
        if invite.as_ref().is_some_and(|i| i.until <= Instant::now()) {
            *invite = None;
        }
        invite
    }
}

/// 同期につながった端末 1 台。
pub struct ShareNode {
    router: Router,
    common: Arc<Common>,
    direct: bool,
}

impl ShareNode {
    /// `seed` は、`Group` に渡した署名鍵と同じ値。
    pub async fn spawn<P, S>(shared: Arc<S>, seed: &[u8; 32], connectivity: Connectivity, mailbox: Mailbox) -> Result<Self, TransportError>
    where
        P: HardwareKeyProvider + 'static,
        S: Shared<P> + Send + Sync + 'static,
    {
        let endpoint = bind(seed, connectivity).await?;
        if shared.with(|_, group| group.me().0) != Some(*endpoint.id().as_bytes()) {
            return Err(TransportError::IdentityMismatch);
        }
        let common = Arc::new(Common { invite: Mutex::new(None), joined: Mutex::default(), heard: Mutex::default(), changes: Changes::default() });
        let (sync_shared, sync_common) = (Arc::clone(&shared), Arc::clone(&common));
        let sync = SyncProtocol(Arc::new(move |from, call| {
            let answered = sync_shared.with(|vault, group| (group.members().contains(from), group.handle(vault.store(), from, &call.request, &mut OsRng)));
            let (member, reply) = answered.unwrap_or((false, GroupResponse::NotReady));
            if member && call.addr.id.as_bytes() == &from.0 {
                sync_common.heard.lock().unwrap_or_else(|e| e.into_inner()).insert(*from, call.addr.clone());
            }
            if reply == GroupResponse::Noted {
                sync_common.changes.push(*from);
            }
            reply
        }));
        let join_common = Arc::clone(&common);
        let join = JoinProtocol(Arc::new(move |from, request| answer_join(&*shared, &join_common, &mailbox, from, request).unwrap_or(JoinReply::Refused)));
        let router = Router::builder(endpoint).accept(SYNC_ALPN, sync).accept(JOIN_ALPN, join).spawn();
        Ok(Self { router, common, direct: connectivity == Connectivity::DirectOnly })
    }

    pub fn addr(&self) -> EndpointAddr {
        self.router.endpoint().addr()
    }

    /// 端末を足すための招待を始め、コードを返す。前の招待は無効になる。
    pub fn start_invite(&self) -> String {
        let secret = random();
        let until = Instant::now() + Duration::from_secs(INVITE_SECS);
        *self.common.invite() = Some(Invite { secret, until, guest: None });
        format!("{CODE_PREFIX}{}", hex::encode(encode(&Code { addr: self.addr(), direct: self.direct, secret })))
    }

    pub fn invite_view(&self) -> Option<InviteView> {
        let invite = self.common.invite();
        let Some(guest) = invite.as_ref()?.guest.as_ref() else { return Some(InviteView::Waiting) };
        let name = guest.card.name.clone();
        Some(match &guest.check {
            _ if guest.welcome.is_some() => InviteView::Joined { device: guest.id, name },
            _ if guest.approved.is_some() => InviteView::Confirmed { name },
            Some(code) => InviteView::Check { name, code: code.clone() },
            None => InviteView::Waiting,
        })
    }

    /// 画面に `code` を出している相手の名刺。
    pub fn guest(&self, code: &str) -> Option<Card> {
        self.common.invite().as_ref()?.guest.as_ref().filter(|g| g.check.as_deref() == Some(code)).map(|g| g.card.clone())
    }

    /// 利用者が、画面の 6 桁と相手の画面が同じだと確かめ、パスキーで承認した。`code` は画面に出していたもの。
    pub fn confirm_invite(&self, code: &str, approved: WireConfig) -> bool {
        let mut invite = self.common.invite();
        let guest = invite.as_mut().and_then(|i| i.guest.as_mut()).filter(|g| g.check.as_deref() == Some(code));
        guest.map(|g| g.approved = Some(approved)).is_some()
    }

    pub fn cancel_invite(&self) {
        *self.common.invite() = None;
    }

    /// 前に尋ねてから足した端末（接続先を覚えておくため）。
    pub fn take_joined(&self) -> Vec<Joined> {
        std::mem::take(&mut *self.common.joined.lock().unwrap_or_else(|e| e.into_inner()))
    }

    /// 前に尋ねてから、ほかの端末が伝えてきた今の接続先。
    pub fn take_heard(&self) -> Vec<EndpointAddr> {
        std::mem::take(&mut *self.common.heard.lock().unwrap_or_else(|e| e.into_inner())).into_values().collect()
    }

    /// 他の端末から「変わった」が届くまで待つ。非同期ランタイムの外から呼ぶこと。
    pub fn wait_for_changes(&self, timeout: Duration) -> Vec<DeviceId> {
        self.common.changes.wait(timeout)
    }

    /// 他の端末へ要求を送る手段。`known` にない端末は、識別子だけで探す（名前解決を使うとき）。
    pub fn network(&self, runtime: tokio::runtime::Handle, known: impl IntoIterator<Item = EndpointAddr>) -> ShareNetwork {
        let known = known.into_iter().map(|a| (DeviceId(*a.id.as_bytes()), a)).collect();
        ShareNetwork { endpoint: self.router.endpoint().clone(), known, runtime }
    }

    pub async fn shutdown(&self) {
        let _ = self.router.shutdown().await;
    }
}

/// 端末を足す側の応答。
fn answer_join<P: HardwareKeyProvider>(shared: &impl Shared<P>, common: &Common, mailbox: &Mailbox, from: &DeviceId, request: JoinRequest) -> Option<JoinReply> {
    if let JoinRequest::Hello { secret, card, addr, commitment } = request {
        let mine = shared.with(|_, group| group.card().cloned())??;
        let mut slot = common.invite();
        let invite = slot.as_mut().filter(|i| i.secret == secret && i.guest.is_none())?;
        if card.device != *from || addr.id.as_bytes() != &from.0 {
            return None;
        }
        let nonce = random();
        invite.guest = Some(Guest { id: *from, card, addr, commitment, nonce, check: None, approved: None, welcome: None });
        return Some(JoinReply::Hello { card: mine, nonce });
    }
    let mine = shared.with(|_, group| group.card().cloned())??;
    let mut slot = common.invite();
    let invite = slot.as_mut()?;
    let secret = invite.secret;
    let guest = invite.guest.as_mut().filter(|g| g.id == *from)?;
    match request {
        JoinRequest::Hello { .. } => None,
        JoinRequest::Reveal { nonce } => {
            if guest.check.is_some() || self::commitment(&nonce) != guest.commitment {
                return None;
            }
            guest.check = Some(check_code(&secret, &mine, &guest.card, &guest.nonce, &nonce));
            Some(JoinReply::Revealed)
        }
        JoinRequest::Poll => {
            if let Some(welcome) = &guest.welcome {
                return Some(JoinReply::Welcome(Box::new(welcome.clone())));
            }
            let Some(approved) = guest.approved.clone() else { return Some(JoinReply::Waiting) };
            if shared.with(|_, group| group.is_current(&approved))? {
                return Some(JoinReply::Proposed(approved));
            }
            // 確認のあとで名簿が変わった。もう一度確かめてもらう。
            guest.approved = None;
            Some(JoinReply::Waiting)
        }
        JoinRequest::Approve(_) if guest.approved.is_none() => None,
        JoinRequest::Approve(approved) => {
            if guest.welcome.is_none() {
                // 郵便受けとの通信を待つ間は、画面が招待の様子を見られるように放しておく。
                let card = guest.card.clone();
                drop(slot);
                let changed = mailbox.change(shared, Change::Add { card: &card, approved }, &mut OsRng);
                // 施錠中などで進めなければ、相手はもう一度尋ねる。
                let Ok(Changed::Added(welcome)) = changed else { return Some(JoinReply::Waiting) };
                slot = common.invite();
                let guest = slot.as_mut()?.guest.as_mut().filter(|g| g.id == *from)?;
                guest.welcome = Some(*welcome.clone());
                let joined = Joined { device: guest.id, name: guest.card.name.clone(), addr: guest.addr.clone() };
                common.joined.lock().unwrap_or_else(|e| e.into_inner()).push(joined);
                return Some(JoinReply::Welcome(welcome));
            }
            guest.welcome.clone().map(|w| JoinReply::Welcome(Box::new(w)))
        }
    }
}

/// 他の端末へ要求を送る。非同期ランタイムのスレッドの外から使う。
pub struct ShareNetwork {
    endpoint: Endpoint,
    known: BTreeMap<DeviceId, EndpointAddr>,
    runtime: tokio::runtime::Handle,
}

impl GroupNetwork for ShareNetwork {
    fn call(&mut self, to: &DeviceId, request: GroupRequest) -> Result<GroupResponse, SyncError> {
        let unreachable = || SyncError::Unreachable(to.to_hex());
        let id = PublicKey::from_bytes(&to.0).map_err(|_| unreachable())?;
        let addr = self.known.get(to).cloned().unwrap_or_else(|| id.into());
        let limit = if request == GroupRequest::Changed { NOTIFY_TIMEOUT } else { CALL_TIMEOUT };
        let send = exchange(&self.endpoint, addr, SYNC_ALPN, encode(&Call { addr: self.endpoint.addr(), request }));
        let bytes = self.runtime.block_on(async { tokio::time::timeout(limit, send).await }).ok().flatten().ok_or_else(unreachable)?;
        decode(&bytes).ok_or(SyncError::UnexpectedReply)
    }
}

/// 新しい端末の側。6 桁を利用者が確かめてから [`Joining::finish`] を呼ぶ。
pub struct Joining {
    endpoint: Endpoint,
    addr: EndpointAddr,
    signing: ed25519_dalek::SigningKey,
    pub inviter: DeviceId,
    pub inviter_name: String,
    /// 画面に出す 6 桁。
    pub check: String,
}

/// 招待のコードか（形だけを見る）。
pub fn is_invite_code(text: &str) -> bool {
    text.trim().starts_with(CODE_PREFIX)
}

impl Joining {
    pub async fn start(code: &str, seed: &[u8; 32], card: Card, connectivity: Connectivity) -> Result<Self, SyncError> {
        const BAD: SyncError = SyncError::UnexpectedReply;
        let code: Code = code.trim().strip_prefix(CODE_PREFIX).and_then(|h| hex::decode(h).ok()).and_then(|b| decode(&b)).ok_or(SyncError::NotFound)?;
        let inviter = DeviceId(*code.addr.id.as_bytes());
        let connectivity = if code.direct { Connectivity::DirectOnly } else { connectivity };
        let endpoint = bind(seed, connectivity).await.map_err(|_| SyncError::Unreachable(inviter.to_hex()))?;
        let mut this = Self {
            addr: code.addr,
            signing: ed25519_dalek::SigningKey::from_bytes(seed),
            inviter,
            inviter_name: String::new(),
            check: String::new(),
            endpoint,
        };
        let nonce = random();
        let hello = JoinRequest::Hello { secret: code.secret, card: card.clone(), addr: this.endpoint.addr(), commitment: commitment(&nonce) };
        let JoinReply::Hello { card: theirs, nonce: their_nonce } = this.ask(hello).await? else { return Err(BAD) };
        if theirs.device != inviter {
            return Err(BAD);
        }
        (this.inviter_name, this.check) = (theirs.name.clone(), check_code(&code.secret, &theirs, &card, &their_nonce, &nonce));
        match this.ask(JoinRequest::Reveal { nonce }).await? {
            JoinReply::Revealed => Ok(this),
            _ => Err(BAD),
        }
    }

    async fn ask(&self, request: JoinRequest) -> Result<JoinReply, SyncError> {
        let send = exchange(&self.endpoint, self.addr.clone(), JOIN_ALPN, encode(&request));
        let bytes = tokio::time::timeout(CALL_TIMEOUT, send).await.ok().flatten();
        match decode(&bytes.ok_or_else(|| SyncError::Unreachable(self.inviter.to_hex()))?) {
            Some(JoinReply::Refused) => Err(SyncError::NotAMember),
            Some(reply) => Ok(reply),
            None => Err(SyncError::UnexpectedReply),
        }
    }

    /// 利用者がこの端末でも 6 桁を確かめたあとに呼ぶ。今の端末の確認を待ち、鍵を含む一式を受け取る。
    /// 受け取ったら [`sync_engine::group::join`] で Vault を作る。
    pub async fn finish(&self) -> Result<Welcome, SyncError> {
        let until = Instant::now() + Duration::from_secs(INVITE_SECS);
        while Instant::now() < until {
            let mut reply = self.ask(JoinRequest::Poll).await?;
            if let JoinReply::Proposed(proposed) = reply {
                // 今の端末が郵便受けとやり取りする間に時間切れになっても、もう一度尋ねれば受け取れる。
                reply = match self.ask(JoinRequest::Approve(accept_add(&self.signing, &self.inviter, proposed)?)).await {
                    Err(SyncError::Unreachable(_)) => JoinReply::Waiting,
                    other => other?,
                };
            }
            match reply {
                JoinReply::Welcome(welcome) => return Ok(*welcome),
                JoinReply::Waiting => tokio::time::sleep(POLL).await,
                _ => return Err(SyncError::UnexpectedReply),
            }
        }
        Err(SyncError::NotReady)
    }

    pub fn inviter_addr(&self) -> EndpointAddr {
        self.addr.clone()
    }

    pub async fn close(self) {
        self.endpoint.close().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::SigningKey;
    use hardware_security::{InsecureSoftwareKeys, KeyProtection};
    use protocol::passkey::software::SoftwarePasskey;
    use sync_engine::group::{join, sync, Group};
    use vault_core::sync::new_device_keys;
    use vault_core::{ItemInput, Vault};

    type Held = Arc<Mutex<(Vault<InsecureSoftwareKeys>, Group)>>;
    const AUTO: KeyProtection = KeyProtection::DeviceOnly;
    const DIRECT: Connectivity = Connectivity::DirectOnly;

    fn dir(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("nohack-share-{}-{name}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    async fn first(dir: &std::path::Path) -> (Held, ShareNode, SoftwarePasskey) {
        let seed = random();
        let owner = SoftwarePasskey::new(&mut OsRng);
        let (mut vault, _) = Vault::create(&dir.join("a"), InsecureSoftwareKeys, AUTO, &mut OsRng).unwrap();
        let mut item = ItemInput::default();
        (item.title, item.password) = ("site".into(), "from-a".into());
        vault.add(&item, &mut OsRng).unwrap();
        let me = SigningKey::from_bytes(&seed);
        let first = Group::draft_first(&vault, &me, vec![owner.public()], false, false, &mut OsRng).unwrap().authorize(&owner).unwrap();
        let (group, _) = Group::create(&mut vault, me, "Mac\nStudio", first, &mut OsRng).unwrap();
        let held = Arc::new(Mutex::new((vault, group)));
        let node = ShareNode::spawn(Arc::clone(&held), &seed, DIRECT, Mailbox::default()).await.unwrap();
        (held, node, owner)
    }

    async fn pull(to: &Held, node: &ShareNode, from: &ShareNode) -> Result<usize, SyncError> {
        let mut network = node.network(tokio::runtime::Handle::current(), [from.addr()]);
        let (to, peer) = (Arc::clone(to), DeviceId(*from.addr().id.as_bytes()));
        tokio::task::spawn_blocking(move || sync(&*to, &mut network, &peer, "t", &mut OsRng).map(|s| s.imported)).await.unwrap()
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_device_joins_over_the_network_and_syncs() {
        let dir = dir("join");
        let (a, node_a, owner) = first(&dir).await;
        let code = node_a.start_invite();
        assert_eq!(node_a.invite_view(), Some(InviteView::Waiting));
        let seed: [u8; 32] = random();
        let keys = new_device_keys(&InsecureSoftwareKeys, AUTO, &mut OsRng).unwrap();
        let card = Card::new(&SigningKey::from_bytes(&seed), &keys, "phone");
        let joining = Joining::start(&code, &seed, card.clone(), DIRECT).await.unwrap();
        assert_eq!(joining.inviter_name, "MacStudio");
        // 両方の画面に同じ 6 桁が出る。
        assert_eq!(node_a.invite_view(), Some(InviteView::Check { name: "phone".into(), code: joining.check.clone() }));

        // 1 つの招待は 1 台だけ。確かめる前には、鍵は渡らない。
        let other: [u8; 32] = random();
        let other_card = Card::new(&SigningKey::from_bytes(&other), &keys, "thief");
        assert!(Joining::start(&code, &other, other_card, DIRECT).await.is_err());
        assert!(tokio::time::timeout(Duration::from_millis(1500), joining.finish()).await.is_err());
        let approve = |card: &Card| a.lock().unwrap().1.draft_add(card).unwrap().authorize(&owner).unwrap().into_config();
        assert!(node_a.guest("not it").is_none());
        assert!(!node_a.confirm_invite("not it", approve(&card)));

        // 確かめたあとで名簿が変わると、確認からやり直しになる。
        let guest = node_a.guest(&joining.check).unwrap();
        assert!(node_a.confirm_invite(&joining.check, approve(&guest)));
        {
            let (vault, group) = &mut *a.lock().unwrap();
            let change = group.draft_rekey(vault, &mut OsRng).unwrap().authorize(&owner).unwrap();
            group.renew(vault, change, &mut OsRng).unwrap();
        }
        assert!(tokio::time::timeout(Duration::from_millis(1500), joining.finish()).await.is_err());
        assert!(matches!(node_a.invite_view(), Some(InviteView::Check { .. })));

        assert!(node_a.confirm_invite(&joining.check, approve(&guest)));
        let welcome = joining.finish().await.unwrap();
        assert_eq!(node_a.take_joined()[0].name, "phone");
        let inviter = joining.inviter;
        joining.close().await;
        let b = join(&dir.join("b"), InsecureSoftwareKeys, &keys, SigningKey::from_bytes(&seed), &inviter, welcome, "t", &mut OsRng).unwrap();
        let b: Held = Arc::new(Mutex::new(b));
        let node_b = ShareNode::spawn(Arc::clone(&b), &seed, DIRECT, Mailbox::default()).await.unwrap();
        assert_eq!(pull(&b, &node_b, &node_a).await, Ok(1));
        {
            let vault = &b.lock().unwrap().0;
            let id = vault.list().unwrap()[0].id.clone();
            assert_eq!(vault.reveal(&id).unwrap().password, "from-a");
        }

        // 「変わった」の知らせ。
        let mut network = node_b.network(tokio::runtime::Handle::current(), [node_a.addr()]);
        let (b_id, node_a) = (b.lock().unwrap().1.me(), Arc::new(node_a));
        let waiting = Arc::clone(&node_a);
        let heard = tokio::task::spawn_blocking(move || waiting.wait_for_changes(Duration::from_secs(10)));
        tokio::task::spawn_blocking(move || network.call(&inviter, GroupRequest::Changed)).await.unwrap().unwrap();
        assert_eq!(heard.await.unwrap(), [b_id]);

        // 外すと、もう取り込めない。
        {
            let (vault, group) = &mut *a.lock().unwrap();
            let change = group.draft_remove(vault, &[b_id], &mut OsRng).unwrap().authorize(&owner).unwrap();
            group.renew(vault, change, &mut OsRng).unwrap();
        }
        assert_eq!(pull(&b, &node_b, &node_a).await, Err(SyncError::NotAMember));
        node_a.shutdown().await;
        node_b.shutdown().await;
        let _ = std::fs::remove_dir_all(&dir); // Windows では、開いているファイルは消せない。
    }

    /// 間に入って名刺か乱数をすり替えると、6 桁が変わる。約束と違う乱数は受け付けない。
    #[test]
    fn the_check_code_binds_everything() {
        let card = || {
            let keys = new_device_keys(&InsecureSoftwareKeys, AUTO, &mut OsRng).unwrap();
            Card::new(&SigningKey::generate(&mut OsRng), &keys, "x")
        };
        let (a, b, swapped) = (card(), card(), card());
        let (s, x, y) = ([1; 32], [2; 32], [3; 32]);
        let codes = [
            check_code(&s, &a, &b, &x, &y),
            check_code(&s, &a, &swapped, &x, &y),
            check_code(&s, &swapped, &b, &x, &y),
            check_code(&s, &a, &b, &y, &y),
            check_code(&s, &a, &b, &x, &x),
        ];
        let distinct: std::collections::BTreeSet<_> = codes.iter().collect();
        assert_eq!(distinct.len(), codes.len());
        assert_ne!(commitment(&x), commitment(&y));
    }
}
