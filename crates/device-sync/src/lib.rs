//! 端末間の同期の、アプリ共通の部分（通信の開始、招待と参加、見回り、端末の一覧）。
//!
//! デスクトップと、スマートフォンの共通部（`mobile-core`）が使う。画面の文言は持たない。
//! ここの関数は通信を待つ。画面のスレッドから直接呼ばないこと。未監査。

#![forbid(unsafe_code)]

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
use rand_core::OsRng;
use serde::{Deserialize, Serialize};
pub use sync_engine::group::{Group, Shared};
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
}

/// 全ての相手と同期した結果。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Report {
    pub imported: usize,
    pub reached: usize,
    /// 別の端末が鍵を作り直し、この端末も受け取った。
    pub rekeyed: bool,
    pub skipped: usize,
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

/// この端末の Vault で同期を始める（まだ始めていなければ）。
pub fn open_group<P: HardwareKeyProvider>(vault: &Vault<P>, seed: &[u8; 32], name: &str) -> Result<Group, SyncError> {
    match load_group(vault, seed)? {
        Some(group) => Ok(group),
        None => Group::create(vault, SigningKey::from_bytes(seed), name, &mut OsRng),
    }
}

/// 解錠した Vault に保存してある同期の状態を読む。なければ None。
pub fn load_group<P: HardwareKeyProvider>(vault: &Vault<P>, seed: &[u8; 32]) -> Result<Option<Group>, SyncError> {
    let Some(mut group) = Group::load(vault.store(), SigningKey::from_bytes(seed))? else { return Ok(None) };
    group.unlocked(vault)?;
    Ok(Some(group))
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
    provider: PhantomData<fn() -> P>,
}

impl<P, S> Engine<P, S>
where
    P: HardwareKeyProvider + 'static,
    S: Shared<P> + Send + Sync + 'static,
{
    /// `shared` には、Vault と集まり（[`Group`]）が既に入っていること。
    pub fn start(shared: Arc<S>, seed: &[u8; 32], connectivity: Connectivity, dir: &Path) -> Result<Self, SyncError> {
        off_runtime(|| {
            let runtime = runtime()?;
            let node = runtime.block_on(ShareNode::spawn(Arc::clone(&shared), seed, connectivity)).map_err(|_| SyncError::NotReady)?;
            Ok(Self { shared, runtime: Some(runtime), node, dir: dir.to_owned(), book: Mutex::new(Book::load(dir)), running: Mutex::new(()), provider: PhantomData })
        })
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

    pub fn confirm_invite(&self, code: &str) -> bool {
        self.node.confirm_invite(code)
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
                    Peer { name: group.name(&d).unwrap_or_default().to_owned(), synced_at: book.synced.get(&id).copied(), id }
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
    /// 名簿が分かれたとき・この端末が外されたときは、その失敗を返す。`reason` は、作り直された鍵を
    /// 受け取るときの本人確認の説明。
    pub fn sync_all(&self, reason: &str) -> Result<Report, SyncError> {
        let _running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let peers = self.shared.with(|_, group| group.peers()).ok_or(SyncError::Locked)?;
        let mut report = Report::default();
        for peer in peers {
            let result = off_runtime(|| group::sync(&*self.shared, &mut self.network(), &peer, reason, &mut OsRng));
            match result {
                Ok(done) => {
                    report.imported += done.imported;
                    report.reached += 1;
                    report.rekeyed |= done.rekeyed;
                    report.skipped += done.skipped.len();
                    let mut book = self.book();
                    book.synced.insert(peer.to_hex(), now());
                    book.save(&self.dir);
                }
                Err(e @ (SyncError::Locked | SyncError::Forked)) => return Err(e),
                // 途中で名簿が変わり、もう相手ではなくなっていることもある。自分が外されたときだけ知らせる。
                Err(SyncError::NotAMember) if !self.shared.with(|_, g| g.is_member()).unwrap_or(true) => return Err(SyncError::NotAMember),
                Err(_) => {}
            }
        }
        Ok(report)
    }

    /// 「変わった」を全ての相手に知らせる。届かなくても、相手の見回りで追いつく。
    pub fn announce(&self) {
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

    /// 端末を外す。`None` なら、端末はそのままで鍵だけを作り直す。
    pub fn renew(&self, without: Option<&str>) -> Result<Renewed, SyncError> {
        let device = match without {
            Some(id) => Some(DeviceId(parse_seed(id).ok_or(SyncError::NotFound)?)),
            None => None,
        };
        // 相手の新しい変更を先に取り込む（作り直しと行き違わないように）。失敗しても続ける。
        let _running = self.running.lock().unwrap_or_else(|e| e.into_inner());
        let (shares, skipped) = self
            .shared
            .with(|vault, group| match &device {
                Some(device) => group.remove(vault, device, &mut OsRng),
                None => group.rekey(vault, &mut OsRng),
            })
            .ok_or(SyncError::Locked)??;
        if let Some(id) = without {
            let mut book = self.book();
            book.addrs.remove(id);
            book.synced.remove(id);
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
        Device { engine: Engine::start(Arc::clone(&held), seed, DIRECT, dir).unwrap(), held }
    }

    fn join(root: &Path, name: &str, from: &Device) -> Device {
        let (seed, _) = new_seed();
        let join = Join::start(&InsecureSoftwareKeys, AUTO, &from.engine.start_invite(), &seed, name, DIRECT).unwrap();
        assert_eq!(from.engine.invite_view(), Some(InviteView::Check { name: name.into(), code: join.check.clone() }));
        assert!(from.engine.confirm_invite(&join.check));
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
        let (vault, _) = Vault::create(&home.join("vault.db"), InsecureSoftwareKeys, AUTO, &mut OsRng).unwrap();
        let (seed, text) = new_seed();
        assert_eq!(parse_seed(&text), Some(*seed));
        let group = open_group(&vault, &seed, "Mac").unwrap();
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
        let renewed = mac.engine.renew(Some(&lost)).unwrap();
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
}
