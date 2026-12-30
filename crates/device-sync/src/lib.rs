//! 端末間の同期の、アプリ共通の部分（通信の開始、招待と参加、見回り、端末の一覧）。
//!
//! デスクトップと、スマートフォンの共通部（`mobile-core`）が使う。画面の文言は持たない。
//! ここの関数は通信を待つ。画面のスレッドから直接呼ばないこと。未監査。

#![forbid(unsafe_code)]

mod authenticator;
mod post;

pub use post::HttpCourier;
pub use authenticator::{passkeys_ready, Authenticator, DevicePrompt};

use std::collections::BTreeMap;
use std::marker::PhantomData;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ed25519_dalek::SigningKey;
use hardware_security::hybrid::HybridKeys;
use hardware_security::{HardwareKeyProvider, KeyProtection};
pub use p2p_transport::share::{is_invite_code, InviteView, Joined};
pub use p2p_transport::Connectivity;
use p2p_transport::share::{Joining, ShareNode};
use p2p_transport::{addr_from_bytes, addr_to_bytes, EndpointAddr};
pub use protocol::passkey::{base64url, Passkey, PasskeyProof, RP_ID};
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
pub use sync_engine::group::{Authorized, Draft, Group, PasskeyPrompt, Shared};
use sync_engine::group::mailbox::{Change, Changed, Courier, Mailbox};
use sync_engine::group::{self, Card, GroupNetwork, GroupRequest};
pub use sync_engine::{DeviceId, SyncError};
use tokio::runtime::Runtime;
use vault_core::sync::new_device_keys;
use vault_core::{DamagedItem, Vault};
use zeroize::Zeroizing;

const BOOK_FILE: &str = "sync-devices.json";

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// 通信の処理を、呼び出し元の非同期ランタイムの外で実行する。
fn off_runtime<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| scope.spawn(f).join().expect("worker thread panicked"))
}

fn runtime() -> Result<Runtime, SyncError> {
    tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(|_| SyncError::NotReady)
}

/// 端末ごとの接続先と、最後に同期した時刻。秘密は含まない。
#[derive(Default, Serialize, Deserialize)]
struct Book {
    #[serde(default)]
    addrs: BTreeMap<String, String>,
    #[serde(default)]
    synced: BTreeMap<String, u64>,
}

impl Book {
    fn load(dir: &Path) -> Self {
        std::fs::read(dir.join(BOOK_FILE)).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
    }

    fn save(&self, dir: &Path) {
        // 失くしても、端末の識別子から探し直せる。保存の失敗で同期は止めない。
        let temp = dir.join(format!(".{BOOK_FILE}.tmp"));
        if let Ok(json) = serde_json::to_vec(self) {
            let _ = std::fs::write(&temp, json).and_then(|()| std::fs::rename(&temp, dir.join(BOOK_FILE)));
        }
    }

    fn remember(&mut self, addr: &EndpointAddr) {
        self.addrs.insert(hex::encode(addr.id.as_bytes()), hex::encode(addr_to_bytes(addr)));
    }
}

/// 同期の相手 1 台（画面用）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Peer {
    pub id: String,
    pub name: String,
    /// 最後に同期できた時刻（UNIX 秒）。
    pub synced_at: Option<u64>,
    /// この端末を足した端末の名前。1 台目なら空。
    pub added_by: String,
    /// この端末が足した端末（その先も含む）。盗まれた端末を外すときは、一緒に外すか利用者に聞くこと。
    pub brought: Vec<Brought>,
    /// 名簿が食い違っていて、同期を止めている。
    pub split: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Brought {
    pub id: String,
    pub name: String,
}

/// ほかの端末が、端末を足した・外したという知らせ（画面用）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Notice {
    pub added: bool,
    /// 端末ではなく、パスキーが変わった。`name` は空。
    pub passkey: bool,
    pub name: String,
    pub by: String,
}

/// まだ利用者に確かめてもらっていない知らせ。
pub fn notices(group: &Group) -> Vec<Notice> {
    group.notices().iter().map(|n| Notice { added: n.added, passkey: n.device.is_none(), name: n.name.clone(), by: n.by.clone() }).collect()
}

/// 端末の一覧を変えられるパスキー（画面用）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct PasskeyView {
    pub id: String,
    /// 足した端末の名前。もう一覧にいなければ空。
    pub added_by: String,
}

/// 登録済みのパスキー。
pub fn passkeys(group: &Group) -> Vec<PasskeyView> {
    group.passkeys().iter().map(|p| PasskeyView { id: hex::encode(&p.credential_id), added_by: group.passkey_added_by(p).to_owned() }).collect()
}

/// 全ての相手と同期した結果。
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub imported: usize,
    pub reached: usize,
    /// 別の端末が鍵を作り直し、この端末も受け取った。
    pub rekeyed: bool,
    pub skipped: usize,
    /// 名簿が食い違っていて、同期できなかった相手の数。
    pub split: usize,
    /// 郵便受けを使う集まりなのに、今は使えなかった。
    pub mailbox: Option<SyncError>,
    /// 大きすぎて、郵便受けに入れられない項目の数。
    pub too_big: usize,
}

/// 端末を外した（鍵を作り直した）結果。
pub struct Renewed {
    /// 新しい復旧断片。預け直すこと。
    pub shares: Vec<Zeroizing<String>>,
    pub skipped: Vec<DamagedItem>,
}

/// 保存用の文字列から、端末の署名鍵の種を読む。
pub fn parse_seed(text: &str) -> Option<[u8; 32]> {
    hex::decode(text).ok()?.try_into().ok()
}

/// 端末の署名鍵の種を新しく作る。端末のハードウェア鍵で封印して保存すること。
pub fn new_seed() -> (Zeroizing<[u8; 32]>, Zeroizing<String>) {
    let seed = Zeroizing::new(SigningKey::generate(&mut OsRng).to_bytes());
    let text = Zeroizing::new(hex::encode(*seed));
    (seed, text)
}

/// この端末を 1 台目として同期を始める下書き。[`Draft::authorize`] のあと [`create_group`] に渡す。
///
/// `renew` なら、鍵も作り直す（今の一覧を捨てて、この端末からやり直すとき）。
/// `mailbox` なら、中央の郵便受けも使う。
pub fn draft_first<P: HardwareKeyProvider>(vault: &Vault<P>, seed: &[u8; 32], passkeys: Vec<Passkey>, renew: bool, mailbox: bool) -> Result<Draft, SyncError> {
    Group::draft_first(vault, &SigningKey::from_bytes(seed), passkeys, renew, mailbox, &mut OsRng)
}

/// この端末を 1 台目として同期を始める。鍵を作り直したときは、新しい復旧断片も返す。
pub fn create_group<P: HardwareKeyProvider>(vault: &mut Vault<P>, seed: &[u8; 32], name: &str, first: Authorized) -> Result<(Group, Option<Renewed>), SyncError> {
    let (group, renewed) = Group::create(vault, SigningKey::from_bytes(seed), name, first, &mut OsRng)?;
    Ok((group, renewed.map(|(shares, skipped)| Renewed { shares, skipped })))
}

/// 解錠した Vault に保存してある同期の状態を読む。なければ None。
pub fn load_group<P: HardwareKeyProvider>(vault: &Vault<P>, seed: &[u8; 32]) -> Result<Option<Group>, SyncError> {
    let Some(mut group) = Group::load(vault.store(), SigningKey::from_bytes(seed))? else { return Ok(None) };
    group.unlocked(vault)?;
    Ok(Some(group))
}

/// 郵便受けを用意する。`origin` は、アプリに組み込まれたサーバーの住所。
pub fn mailbox(origin: Option<&str>, reason: &str) -> Mailbox {
    Mailbox::new(origin.and_then(HttpCourier::new).map(|c| Arc::new(c) as Arc<dyn Courier>), reason)
}

/// 郵便受けの様子（画面用）。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum MailboxState {
    /// 使っていない。
    Off,
    On,
    /// 長い間つながっていない。端末どうしの同期も止めている。
    Stale,
    /// 一杯。鍵を作り直すと、空の郵便受けに移る。
    Full,
}

/// 郵便受けの様子と、サーバーか端末が怪しい動きをしたか。
pub fn mailbox_state<P: HardwareKeyProvider>(vault: &Vault<P>, group: &Group) -> (MailboxState, bool) {
    let store = vault.store();
    let state = match () {
        () if !group.uses_mailbox() => MailboxState::Off,
        () if group.mailbox_is_full(store) => MailboxState::Full,
        () if group.mailbox_is_stale(store) => MailboxState::Stale,
        () => MailboxState::On,
    };
    (state, group.mailbox_is_doubtful(store))
}

/// 動いている同期。
pub struct Engine<P, S> {
    shared: Arc<S>,
    /// 終えるときに取り出す（[`Drop`]）。使っている間は必ずある。
    runtime: Option<Runtime>,
    node: ShareNode,
    dir: PathBuf,
    book: Mutex<Book>,
    /// 見回りと手動の同期を、同時に走らせない。
    running: Mutex<()>,
    mailbox: Mailbox,
    /// 頼まれたつなぎ方と、始めたときに郵便受けを使っていたか。
    wanted: Connectivity,
    used_mailbox: bool,
    provider: PhantomData<fn() -> P>,
}

impl<P, S> Engine<P, S>
where
    P: HardwareKeyProvider + 'static,
    S: Shared<P> + Send + Sync + 'static,
{
    /// `shared` には、Vault と集まり（[`Group`]）が既に入っていること。
    ///
    /// 郵便受けを使う集まりでは、端末どうしは同じネットワークの中だけで直接つなぐ。外の中継や名前解決の
    /// サーバーに、IP アドレスと端末の結び付きを見せないため。
    pub fn start(shared: Arc<S>, seed: &[u8; 32], wanted: Connectivity, mailbox: Mailbox, dir: &Path) -> Result<Self, SyncError> {
        let used_mailbox = shared.with(|_, group| group.uses_mailbox()).ok_or(SyncError::Locked)?;
        let connectivity = if used_mailbox { Connectivity::DirectOnly } else { wanted };
        off_runtime(|| {
            let runtime = runtime()?;
            let node = runtime.block_on(ShareNode::spawn(Arc::clone(&shared), seed, connectivity, mailbox.clone())).map_err(|_| SyncError::NotReady)?;
            Ok(Self { shared, runtime: Some(runtime), node, dir: dir.to_owned(), book: Mutex::new(Book::load(dir)), running: Mutex::new(()), mailbox, wanted, used_mailbox, provider: PhantomData })
        })
    }

    /// 郵便受けを使うかが変わり、つなぎ方を変えるために始め直す必要があるか。
    pub fn needs_restart(&self) -> bool {
        self.wanted != Connectivity::DirectOnly && self.shared.with(|_, group| group.uses_mailbox()).is_some_and(|now| now != self.used_mailbox)
    }

    fn change(&self, change: Change<'_>) -> Result<Changed, SyncError> {
        let _running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        off_runtime(|| self.mailbox.change(&*self.shared, change, &mut OsRng))
    }

    /// 中央の郵便受けを使うか・やめるか。パスキーを求める。
    pub fn use_mailbox(&self, on: bool, prompt: &dyn PasskeyPrompt) -> Result<(), SyncError> {
        let draft = self.shared.with(|_, group| group.draft_mailbox(on)).ok_or(SyncError::Locked)??;
        self.change(Change::Settings(draft.authorize(prompt)?)).map(|_| ())
    }

    fn runtime(&self) -> &Runtime {
        self.runtime.as_ref().expect("the runtime lives as long as the engine")
    }

    fn book(&self) -> MutexGuard<'_, Book> {
        self.book.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn start_invite(&self) -> String {
        self.node.start_invite()
    }

    pub fn invite_view(&self) -> Option<InviteView> {
        self.learn_addresses();
        self.node.invite_view()
    }

    /// 利用者が 6 桁を確かめたあとに呼ぶ。パスキーを求めて、端末を足すことを認める。
    /// `code` の相手がもういなければ偽。
    pub fn confirm_invite(&self, code: &str, prompt: &dyn PasskeyPrompt) -> Result<bool, SyncError> {
        let Some(card) = self.node.guest(code) else { return Ok(false) };
        let draft = self.shared.with(|_, group| group.draft_add(&card)).ok_or(SyncError::Locked)??;
        let approved = draft.authorize(prompt)?.into_config();
        Ok(self.node.confirm_invite(code, approved))
    }

    /// パスキーを足す。新しいものを作ってもらい、今あるもので承認してもらう。
    pub fn add_passkey(&self, prompt: &dyn PasskeyPrompt) -> Result<(), SyncError> {
        let existing = self.shared.with(|_, group| group.passkeys().to_vec()).ok_or(SyncError::Locked)?;
        let new = prompt.create(&existing)?;
        self.change_passkeys(prompt, |passkeys| passkeys.push(new))
    }

    /// パスキーを外す。最後の 1 つは外せない。
    pub fn remove_passkey(&self, id: &str, prompt: &dyn PasskeyPrompt) -> Result<(), SyncError> {
        let id = hex::decode(id).map_err(|_| SyncError::NotFound)?;
        self.change_passkeys(prompt, |passkeys| passkeys.retain(|p| p.credential_id != id))
    }

    fn change_passkeys(&self, prompt: &dyn PasskeyPrompt, change: impl FnOnce(&mut Vec<Passkey>)) -> Result<(), SyncError> {
        let draft = self
            .shared
            .with(|_, group| {
                let mut passkeys = group.passkeys().to_vec();
                change(&mut passkeys);
                group.draft_passkeys(passkeys)
            })
            .ok_or(SyncError::Locked)??;
        let change = draft.authorize(prompt)?;
        self.change(Change::Settings(change)).map(|_| ())
    }

    pub fn cancel_invite(&self) {
        self.node.cancel_invite();
    }

    /// 相手から聞いた今の住所を覚える（止める前にも呼ぶ。忘れると、次に開いたときに相手を探し直しになる）。
    pub fn learn_addresses(&self) {
        let mut addrs: Vec<_> = self.node.take_joined().into_iter().map(|j| j.addr).collect();
        addrs.extend(self.node.take_heard());
        if !addrs.is_empty() {
            let mut book = self.book();
            addrs.iter().for_each(|addr| book.remember(addr));
            book.save(&self.dir);
        }
    }

    pub fn peers(&self) -> Vec<Peer> {
        let book = self.book();
        self.shared
            .with(|_, group| {
                let peer = |d: DeviceId| {
                    let id = d.to_hex();
                    let name = |d: &DeviceId| group.name(d).unwrap_or_default().to_owned();
                    let by: Vec<_> = group.added_by(&d).iter().map(name).filter(|n| !n.is_empty()).collect();
                    Peer {
                        name: name(&d),
                        synced_at: book.synced.get(&id).copied(),
                        added_by: by.join(", "),
                        brought: group.brought_by(&d).iter().map(|b| Brought { id: b.to_hex(), name: name(b) }).collect(),
                        split: group.is_split_from(&d),
                        id,
                    }
                };
                group.peers().into_iter().map(peer).collect()
            })
            .unwrap_or_default()
    }

    fn network(&self) -> p2p_transport::share::ShareNetwork {
        self.learn_addresses();
        let known: Vec<_> = self.book().addrs.values().filter_map(|a| addr_from_bytes(&hex::decode(a).ok()?)).collect();
        self.node.network(self.runtime().handle().clone(), known)
    }

    /// 全ての相手から取り込む。つながらない相手は飛ばす。
    ///
    /// この端末が外されたときは、その失敗を返す。名簿が食い違った相手は、数だけを返して飛ばす。`reason` は、作り直された鍵を
    /// 受け取るときの本人確認の説明。
    pub fn sync_all(&self, reason: &str) -> Result<Report, SyncError> {
        let _running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let peers = self.shared.with(|_, group| group.peers()).ok_or(SyncError::Locked)?;
        let (got, posted) = off_runtime(|| self.mailbox.sync(&*self.shared, &mut OsRng));
        let mut report = Report { imported: got.imported, rekeyed: got.rekeyed, skipped: got.skipped.len(), too_big: got.too_big, ..Report::default() };
        self.synced(&got.writers);
        match posted {
            Ok(()) => {}
            Err(e @ SyncError::Locked) if !report.rekeyed => return Err(e),
            Err(SyncError::NotAMember) => return Err(SyncError::NotAMember),
            Err(e) => report.mailbox = Some(e),
        }
        for peer in peers {
            let result = off_runtime(|| group::sync(&*self.shared, &mut self.network(), &peer, reason, &mut OsRng));
            match result {
                Ok(done) => {
                    report.imported += done.imported;
                    report.reached += 1;
                    report.rekeyed |= done.rekeyed;
                    report.skipped += done.skipped.len();
                    self.synced([&peer]);
                }
                Err(e @ SyncError::Locked) if !report.rekeyed => return Err(e),
                Err(SyncError::Forked) => report.split += 1,
                // 途中で名簿が変わり、もう相手ではなくなっていることもある。自分が外されたときだけ知らせる。
                Err(SyncError::NotAMember) if !self.shared.with(|_, g| g.is_member()).unwrap_or(true) => return Err(SyncError::NotAMember),
                Err(_) => {}
            }
        }
        Ok(report)
    }

    fn synced<'a>(&self, peers: impl IntoIterator<Item = &'a DeviceId>) {
        let mut book = self.book();
        let mut any = false;
        for peer in peers {
            book.synced.insert(peer.to_hex(), now());
            any = true;
        }
        if any {
            book.save(&self.dir);
        }
    }

    /// 変更を郵便受けに入れ、「変わった」を全ての相手に知らせる。届かなくても、見回りで追いつく。
    pub fn announce(&self) {
        off_runtime(|| self.mailbox.push(&*self.shared, &mut OsRng));
        let peers = self.shared.with(|_, group| group.peers()).unwrap_or_default();
        std::thread::scope(|scope| {
            for peer in peers {
                scope.spawn(move || self.network().call(&peer, GroupRequest::Changed));
            }
        });
    }

    /// 相手からの「変わった」を待つ。届いたら真。
    pub fn wait_for_changes(&self, timeout: Duration) -> bool {
        !self.node.wait_for_changes(timeout).is_empty()
    }

    /// 端末を外す（何台でも一度に）。空なら、端末はそのままで鍵だけを作り直す。パスキーを求める。
    pub fn renew(&self, without: &[String], prompt: &dyn PasskeyPrompt) -> Result<Renewed, SyncError> {
        let devices = without.iter().map(|id| parse_seed(id).map(DeviceId)).collect::<Option<Vec<_>>>().ok_or(SyncError::NotFound)?;
        let draft = self
            .shared
            .with(|vault, group| match devices.as_slice() {
                [] => group.draft_rekey(vault, &mut OsRng),
                gone => group.draft_remove(vault, gone, &mut OsRng),
            })
            .ok_or(SyncError::Locked)??;
        // 利用者を待つ間は、Vault も同期も止めない。その間に一覧が変わっていたら、次の確定が失敗する。
        let change = draft.authorize(prompt)?;
        let Changed::Renewed((shares, skipped)) = self.change(Change::Renew(change))? else { return Err(SyncError::InvalidRoster) };
        if !without.is_empty() {
            let mut book = self.book();
            for id in without {
                book.addrs.remove(id);
                book.synced.remove(id);
            }
            book.save(&self.dir);
        }
        Ok(Renewed { shares, skipped })
    }

    pub fn stop(&self) {
        self.learn_addresses();
        off_runtime(|| self.runtime().block_on(self.node.shutdown()));
    }
}

impl<P, S> Drop for Engine<P, S> {
    fn drop(&mut self) {
        // 最後の持ち主が非同期の処理の中にいることもある。そこで待つと落ちるので、待たずに終える。
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

/// 参加の途中の、新しい端末。
pub struct Join {
    runtime: Option<Runtime>,
    joining: Option<Joining>,
    seed: Zeroizing<[u8; 32]>,
    keys: HybridKeys,
    pub inviter_name: String,
    /// 両方の画面で見比べる 6 桁。
    pub check: String,
}

impl Join {
    pub fn start<P: HardwareKeyProvider + Sync>(provider: &P, protection: KeyProtection, code: &str, seed: &[u8; 32], name: &str, connectivity: Connectivity) -> Result<Self, SyncError> {
        let keys = new_device_keys(provider, protection, &mut OsRng).map_err(|_| SyncError::Hardware)?;
        let card = Card::new(&SigningKey::from_bytes(seed), &keys, name);
        off_runtime(|| {
            let runtime = runtime()?;
            let joining = runtime.block_on(Joining::start(code, seed, card, connectivity))?;
            Ok(Self {
                inviter_name: joining.inviter_name.clone(),
                check: joining.check.clone(),
                runtime: Some(runtime),
                joining: Some(joining),
                seed: Zeroizing::new(*seed),
                keys,
            })
        })
    }

    /// 利用者が 6 桁を確かめたあとに呼ぶ。相手の確認を待って、`path` に Vault を作る。
    pub fn finish<P: HardwareKeyProvider>(mut self, path: &Path, provider: P, reason: &str) -> Result<(Vault<P>, Group), SyncError> {
        let (runtime, joining) = (self.runtime.take().ok_or(SyncError::NotReady)?, self.joining.take().ok_or(SyncError::NotReady)?);
        let (inviter, addr) = (joining.inviter, joining.inviter_addr());
        let welcome = off_runtime(move || {
            let welcome = runtime.block_on(async {
                let welcome = joining.finish().await;
                joining.close().await;
                welcome
            });
            runtime.shutdown_background();
            welcome
        })?;
        let made = group::join(path, provider, &self.keys, SigningKey::from_bytes(&self.seed), &inviter, welcome, reason, &mut OsRng)?;
        if let Some(dir) = path.parent() {
            let mut book = Book::default();
            book.remember(&addr);
            book.save(dir);
        }
        Ok(made)
    }
}

impl Drop for Join {
    fn drop(&mut self) {
        // 非同期ランタイムの中で捨てられても止まらないように、待たずに終える。
        self.joining = None;
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hardware_security::InsecureSoftwareKeys;
    use protocol::passkey::software::SoftwarePasskey;
    use vault_core::ItemInput;

    const AUTO: KeyProtection = KeyProtection::DeviceOnly;
    const DIRECT: Connectivity = Connectivity::DirectOnly;
    type Held = Mutex<(Vault<InsecureSoftwareKeys>, Group)>;
    type TestEngine = Engine<InsecureSoftwareKeys, Held>;

    struct Device {
        held: Arc<Held>,
        engine: TestEngine,
    }

    fn dir(root: &Path, name: &str) -> PathBuf {
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn device(pair: (Vault<InsecureSoftwareKeys>, Group), seed: &[u8; 32], dir: &Path) -> Device {
        let held = Arc::new(Mutex::new(pair));
        Device { engine: Engine::start(Arc::clone(&held), seed, DIRECT, Mailbox::default(), dir).unwrap(), held }
    }

    fn owner() -> &'static SoftwarePasskey {
        static OWNER: std::sync::OnceLock<SoftwarePasskey> = std::sync::OnceLock::new();
        OWNER.get_or_init(|| SoftwarePasskey::new(&mut OsRng))
    }

    /// 利用者がパスキーの画面を閉じた。
    struct Closed;
    impl PasskeyPrompt for Closed {
        fn create(&self, _: &[Passkey]) -> Result<Passkey, SyncError> {
            Err(SyncError::PasskeyCanceled)
        }
        fn sign(&self, _: &[u8; 32], _: &[Passkey]) -> Result<PasskeyProof, SyncError> {
            Err(SyncError::PasskeyCanceled)
        }
    }

    fn join(root: &Path, name: &str, from: &Device) -> Device {
        let (seed, _) = new_seed();
        let join = Join::start(&InsecureSoftwareKeys, AUTO, &from.engine.start_invite(), &seed, name, DIRECT).unwrap();
        assert_eq!(from.engine.invite_view(), Some(InviteView::Check { name: name.into(), code: join.check.clone() }));
        assert_eq!(from.engine.confirm_invite(&join.check, &Closed), Err(SyncError::PasskeyCanceled));
        assert!(matches!(from.engine.invite_view(), Some(InviteView::Check { .. })));
        assert_eq!(from.engine.confirm_invite(&join.check, owner()), Ok(true));
        let dir = dir(root, name);
        let made = join.finish(&dir.join("vault.db"), InsecureSoftwareKeys, "t").unwrap();
        assert!(matches!(from.engine.invite_view(), Some(InviteView::Joined { .. })));
        device(made, &seed, &dir)
    }

    fn add(d: &Device, title: &str) {
        let mut item = ItemInput::default();
        (item.title, item.password) = (title.into(), format!("pw-{title}"));
        d.held.lock().unwrap().0.add(&item, &mut OsRng).unwrap();
    }

    fn titles(d: &Device) -> Vec<String> {
        let mut titles: Vec<_> = d.held.lock().unwrap().0.list().unwrap().into_iter().map(|i| i.title).collect();
        titles.sort();
        titles
    }

    /// 3 台で、足す・同期する・外すを、本物の通信で通す。
    #[test]
    fn three_devices_share_and_one_is_removed() {
        let root = std::env::temp_dir().join(format!("nohack-device-sync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = dir(&root, "mac");
        let (mut vault, _) = Vault::create(&home.join("vault.db"), InsecureSoftwareKeys, AUTO, &mut OsRng).unwrap();
        let (seed, text) = new_seed();
        assert_eq!(parse_seed(&text), Some(*seed));
        let first = draft_first(&vault, &seed, vec![owner().create(&[]).unwrap()], false, false).unwrap().authorize(owner()).unwrap();
        let (group, _) = create_group(&mut vault, &seed, "Mac", first).unwrap();
        let mac = device((vault, group), &seed, &home);
        add(&mac, "one");

        let phone = join(&root, "phone", &mac);
        assert_eq!(phone.engine.sync_all("t").unwrap().imported, 1);
        add(&phone, "two");
        let pc = join(&root, "pc", &mac);
        // 参加したばかりの端末が一度つなぐと、相手は今の接続先を覚える。
        pc.engine.sync_all("t").unwrap();
        let report = mac.engine.sync_all("t").unwrap();
        assert_eq!((report.imported, report.reached), (1, 2));
        pc.engine.sync_all("t").unwrap();
        assert_eq!(titles(&pc), ["one", "two"]);
        let names: Vec<_> = mac.engine.peers().into_iter().map(|p| (p.name, p.synced_at.is_some())).collect();
        assert!(names.contains(&("phone".into(), true)) && names.contains(&("pc".into(), true)));

        // 知らせが届く。
        std::thread::scope(|s| {
            let heard = s.spawn(|| mac.engine.wait_for_changes(Duration::from_secs(10)));
            pc.engine.announce();
            assert!(heard.join().unwrap());
        });

        // 外した端末は、以後の変更を受け取れない。残した端末は続けられる。
        let lost = phone.held.lock().unwrap().1.me().to_hex();
        assert_eq!(mac.engine.renew(std::slice::from_ref(&lost), &Closed).err(), Some(SyncError::PasskeyCanceled));
        assert_eq!(mac.engine.peers().len(), 2);
        let spare = SoftwarePasskey::new(&mut OsRng);
        assert_eq!(mac.engine.add_passkey(&spare), Err(SyncError::PasskeyUnavailable), "the new one cannot approve itself");
        let renewed = mac.engine.renew(std::slice::from_ref(&lost), owner()).unwrap();
        assert_eq!((renewed.shares.len(), renewed.skipped.len()), (3, 0));
        add(&mac, "three");
        assert_eq!(phone.engine.sync_all("t"), Err(SyncError::NotAMember));
        assert_eq!(titles(&phone), ["one", "two"]);
        let report = pc.engine.sync_all("t").unwrap();
        assert!(report.rekeyed);
        assert_eq!(titles(&pc), ["one", "three", "two"]);
        assert_eq!(mac.engine.peers().len(), 1);
        for d in [&mac, &phone, &pc] {
            d.engine.stop();
        }
        // Windows では、開いているファイルのあるフォルダーは消せない。先に閉じる。
        drop((mac, phone, pc));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 手元で動かした本物の郵便受けのサーバー。
    struct Server {
        origin: String,
        db: PathBuf,
        runtime: Option<Runtime>,
    }

    impl Server {
        fn start(dir: &Path) -> Self {
            let db = dir.join("mailbox.db");
            let room = Arc::new(::mailbox::Mailroom::open(Some(&db)).unwrap());
            let runtime = runtime().unwrap();
            let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
            let origin = format!("http://{}", listener.local_addr().unwrap());
            runtime.spawn(::mailbox::serve(listener, room));
            Self { origin, db, runtime: Some(runtime) }
        }

        fn stop(&mut self) {
            if let Some(runtime) = self.runtime.take() {
                runtime.shutdown_timeout(Duration::from_secs(2));
            }
        }
    }

    fn posted_device(pair: (Vault<InsecureSoftwareKeys>, Group), seed: &[u8; 32], dir: &Path, server: &Server) -> Device {
        let held = Arc::new(Mutex::new(pair));
        let mailbox = super::mailbox(Some(&server.origin), "t");
        Device { engine: Engine::start(Arc::clone(&held), seed, DIRECT, mailbox, dir).unwrap(), held }
    }

    fn posted_join(root: &Path, name: &str, from: &Device, server: &Server) -> Device {
        let (seed, _) = new_seed();
        let join = Join::start(&InsecureSoftwareKeys, AUTO, &from.engine.start_invite(), &seed, name, DIRECT).unwrap();
        assert_eq!(from.engine.confirm_invite(&join.check, owner()), Ok(true));
        let dir = dir(root, name);
        let made = join.finish(&dir.join("vault.db"), InsecureSoftwareKeys, "t").unwrap();
        posted_device(made, &seed, &dir, server)
    }

    /// 端末どうしがつながらなくても、郵便受けだけで、足す・同期する・外すが全員に届く。
    #[test]
    fn devices_that_never_meet_share_through_the_mailbox() {
        let root = std::env::temp_dir().join(format!("nohack-device-mailbox-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let home = dir(&root, "mac");
        let mut server = Server::start(&root);
        let (mut vault, _) = Vault::create(&home.join("vault.db"), InsecureSoftwareKeys, AUTO, &mut OsRng).unwrap();
        let (seed, _) = new_seed();
        let first = draft_first(&vault, &seed, vec![owner().create(&[]).unwrap()], false, true).unwrap().authorize(owner()).unwrap();
        let (group, _) = create_group(&mut vault, &seed, "Mac", first).unwrap();
        let mac = posted_device((vault, group), &seed, &home, &server);
        add(&mac, "MARK-one");
        assert_eq!(mac.engine.sync_all("t").unwrap().mailbox, None);
        let phone = posted_join(&root, "phone", &mac, &server);
        let pc = posted_join(&root, "pc", &mac, &server);
        // 足したあとは、どの端末も、ほかの端末から直接はつながらない。
        for d in [&mac, &phone, &pc] {
            d.engine.stop();
        }
        // 相手が開いていない間の変更。
        add(&phone, "MARK-two");
        phone.engine.announce();
        let report = pc.engine.sync_all("t").unwrap();
        assert_eq!((report.reached, report.mailbox), (0, None));
        assert_eq!(titles(&pc), ["MARK-one", "MARK-two"]);
        assert!(pc.engine.peers().iter().any(|p| p.name == "phone" && p.synced_at.is_some()));

        let lost = phone.held.lock().unwrap().1.me().to_hex();
        mac.engine.renew(std::slice::from_ref(&lost), owner()).unwrap();
        add(&mac, "MARK-three");
        mac.engine.announce();
        assert_eq!(phone.engine.sync_all("t"), Err(SyncError::NotAMember));
        assert_eq!(titles(&phone), ["MARK-one", "MARK-two"]);
        assert!(pc.engine.sync_all("t").unwrap().rekeyed);
        assert_eq!(titles(&pc), ["MARK-one", "MARK-three", "MARK-two"]);

        // サーバーが止まっても、単独で開けて、使い続けられる。
        server.stop();
        assert_eq!(pc.engine.sync_all("t").unwrap().mailbox, Some(SyncError::MailboxUnreachable));
        assert_eq!(mac.engine.renew(&[], owner()).err(), Some(SyncError::MailboxUnreachable));
        mac.engine.use_mailbox(false, owner()).unwrap();
        {
            let (vault, group) = &*mac.held.lock().unwrap();
            assert_eq!(mailbox_state(vault, group), (MailboxState::Off, false));
        }

        // サーバーに残ったファイルに、見分けのつくものが何もない。
        let mut stored = std::fs::read(&server.db).unwrap();
        stored.extend(std::fs::read(server.db.with_extension("db-wal")).unwrap_or_default());
        for mark in ["MARK-", "phone", "Mac", "127.0.0.1", lost.as_str(), RP_ID] {
            assert!(!stored.windows(mark.len()).any(|w| w == mark.as_bytes()), "leaked {mark}");
        }
        drop((mac, phone, pc));
        let _ = std::fs::remove_dir_all(&root);
    }
}
