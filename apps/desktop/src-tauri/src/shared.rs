//! 分散モード（複数の端末で 1 つの Vault を共有する）。
//!
//! 端末の状態（`sync-engine` の `Node`）、P2P 通信、分散 Vault をまとめて持つ。
//! 通信を伴う処理は、非同期ランタイムの外のスレッドで実行する。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};

use hardware_security::{KeyProtection, PlatformKeys};
use i18n::tr;
use p2p_transport::{
    addr_from_bytes, addr_to_bytes, parse_pairing_code, Connectivity, EndpointAddr, IrohNetwork, P2pNode,
};
use policy_engine::{Grant, ALL_RECORDS};
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use storage::Store;
use sync_engine::shared::SharedVault;
use sync_engine::{
    decode, distribute_vault_keys, encode, run_dkg, DeviceId, Member, Network, Node, Purpose, RecordRef, Refusal,
    Request, Response, Roster, SyncError, VaultContext,
};
use zeroize::Zeroizing;
use vault_core::{ItemInput, ItemSummary};

use crate::bridge::ItemSource;

const ADDRESS_BOOK_KEY: &str = "address-book";
/// 無人で動かす端末の印。解錠用の鍵は本人確認なしで使えるように作ってある。
const UNATTENDED_KEY: &str = "unattended";

/// 開いた項目の秘密。落とすときに消える。
pub struct Opened {
    pub password: Zeroizing<String>,
    pub notes: Zeroizing<String>,
    /// 確認コード（TOTP）の設定。なければ空。
    pub totp: Zeroizing<String>,
}
fn unlock_reason() -> &'static str {
    tr!("Vault のロックを解除", "unlock your vault")
}

/// 画面に出す構成の提案。
#[derive(Clone, Serialize)]
pub struct ProposalView {
    /// 全員の端末で一致するはずの確認コード。
    pub fingerprint: String,
    pub devices: usize,
    pub threshold: u16,
    /// この端末が構成を作った（鍵の作成を始める役）か。
    pub can_create: bool,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// 通信を伴う処理を、非同期ランタイムの外のスレッドで実行する。
fn off_runtime<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| scope.spawn(f).join().expect("worker thread panicked"))
}

fn message(e: SyncError) -> String {
    match e {
        SyncError::Locked => "locked".into(),
        SyncError::NotFound => tr!("項目が見つかりません。", "Item not found.").into(),
        SyncError::NoPeerAgreed => {
            tr!(
                "他の端末の協力を得られませんでした。もう 1 台の端末で NoHack が起動しているか確かめてください。",
                "Couldn't get help from your other devices. Make sure NoHack is running on at least one other device."
            )
            .into()
        }
        SyncError::Unreachable(_) => tr!(
            "他の端末に接続できませんでした。相手の端末で NoHack が起動しているか確かめてください。",
            "Couldn't reach your other device. Make sure NoHack is running on it."
        )
        .into(),
        SyncError::Refused { refusal: Refusal::RosterNotApproved, .. } => {
            tr!(
                "他の端末がまだこの構成を承認していません。各端末で確認コードを確かめて「承認」を押してください。",
                "Your other devices haven't approved this setup yet. Check the code on each device and click Approve."
            )
            .into()
        }
        SyncError::Refused { refusal: Refusal::Denied, .. } => tr!("他の端末が要求を拒否しました。", "Your other device denied the request.").into(),
        SyncError::Refused { .. } => tr!("他の端末が要求を受け付けませんでした。", "Your other device didn't accept the request.").into(),
        SyncError::TranscriptMismatch => tr!(
            "端末の間で鍵の作成結果が一致しませんでした。最初からやり直してください。",
            "Your devices didn't end up with matching keys. Please start over."
        )
        .into(),
        SyncError::InvalidRoster | SyncError::NotInRoster => tr!("端末の構成が正しくありません。", "The device setup isn't valid.").into(),
        SyncError::Hardware => tr!(
            "本人確認が完了しなかったか、{store} の操作に失敗しました。",
            "Verification wasn't completed, or the {store} failed.",
            store = crate::platform::KEY_STORE
        ),
        SyncError::NotReady => tr!("まだ準備ができていません。", "Not ready yet.").into(),
        _ => tr!("処理に失敗しました。", "Something went wrong.").into(),
    }
}

/// ペアリング完了時に、他のメンバーへ与える既定の許可。
/// 全項目が対象だが、1 分あたりの回数と、取り出せる項目の種類数に上限を付ける。
fn default_grant() -> Grant {
    Grant {
        records: [ALL_RECORDS.to_string()].into(),
        max_per_window: 20,
        window_secs: 60,
        max_distinct_records: 50,
        expires_at: u64::MAX,
    }
}

pub struct SharedMode {
    p2p: P2pNode<PlatformKeys>,
    /// 通信用のランタイム。Drop で必ず `shutdown_background` を通すため Option にしている。
    runtime: Option<tokio::runtime::Runtime>,
    node: Arc<Mutex<Node<PlatformKeys>>>,
    db_path: PathBuf,
    addrs: Mutex<BTreeMap<DeviceId, EndpointAddr>>,
    vault: Mutex<SharedVault>,
    saved_revision: AtomicU64,
    /// この端末が構成を提案したか。鍵の作成を始めるのは提案した端末だけにする。
    proposed_here: std::sync::atomic::AtomicBool,
}

impl SharedMode {
    /// 分散モードの状態が保存されているか。
    pub fn exists(db_path: &Path) -> bool {
        db_path.exists() && Store::open(db_path).ok().and_then(|s| s.header("node").ok().flatten()).is_some()
    }

    /// 端末の状態を読み込み（なければ作り）、通信を始める。
    pub fn start(db_path: &Path, protection: KeyProtection, connectivity: Connectivity) -> Result<Self, String> {
        let fail = |what: &str| tr!("分散モードを開始できませんでした（{what}）。", "Couldn't start multi-device mode ({what}).", what = what);
        let provider = || {
            PlatformKeys::new().map_err(|_| {
                fail(&tr!("{store} が使えません", "{store} unavailable", store = crate::platform::KEY_STORE))
            })
        };
        let database = || fail(tr!("データベース", "database"));
        let store = Store::open(db_path).map_err(|_| database())?;
        let mut node = match Node::load(provider()?, &store).map_err(|_| fail(tr!("保存された状態を読めません", "can't read saved state")))? {
            Some(node) => node,
            None => {
                let node = Node::new(provider()?, protection, &mut OsRng).map_err(|_| fail(tr!("鍵の作成", "creating keys")))?;
                node.save(&store, &mut OsRng).map_err(|_| fail(tr!("状態の保存", "saving state")))?;
                node
            }
        };
        node.attach_store(Store::open(db_path).map_err(|_| database())?);
        let seed = *node.identity_seed();
        let revision = node.revision();

        let addrs = store
            .header(ADDRESS_BOOK_KEY)
            .ok()
            .flatten()
            .and_then(|bytes| decode::<Vec<(DeviceId, Vec<u8>)>>(&bytes))
            .unwrap_or_default()
            .into_iter()
            .filter_map(|(device, bytes)| Some((device, addr_from_bytes(&bytes)?)))
            .collect();

        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| fail(tr!("通信の準備", "preparing the network")))?;
        let p2p = match off_runtime(|| runtime.block_on(P2pNode::spawn(node, &seed, connectivity))) {
            Ok(p2p) => p2p,
            Err(_) => {
                runtime.shutdown_background();
                return Err(fail(tr!("通信の開始", "starting the network")));
            }
        };
        Ok(Self {
            node: p2p.node(),
            p2p,
            runtime: Some(runtime),
            db_path: db_path.to_owned(),
            addrs: Mutex::new(addrs),
            vault: Mutex::new(SharedVault::new(store)),
            saved_revision: AtomicU64::new(revision),
            proposed_here: std::sync::atomic::AtomicBool::new(false),
        })
    }

    fn network(&self) -> IrohNetwork {
        let handle = self.runtime.as_ref().expect("runtime lives as long as self").handle().clone();
        self.p2p.network_on(handle, lock(&self.addrs).values().cloned())
    }

    fn context(&self) -> Result<VaultContext, String> {
        lock(&self.node).vault_context().ok_or_else(|| message(SyncError::NotReady))
    }

    fn remember_addrs(&self, book: impl IntoIterator<Item = (DeviceId, EndpointAddr)>) {
        let me = self.p2p.device_id();
        let mut addrs = lock(&self.addrs);
        addrs.extend(book.into_iter().filter(|(device, _)| device != &me));
        let saved: Vec<(DeviceId, Vec<u8>)> = addrs.iter().map(|(d, a)| (*d, addr_to_bytes(a))).collect();
        if let Ok(store) = Store::open(&self.db_path) {
            let _ = store.set_header(ADDRESS_BOOK_KEY, &encode(&saved));
        }
    }

    /// 端末の状態に変更があれば保存する。定期的に呼ぶ。
    pub fn persist_if_changed(&self) {
        let mut node = lock(&self.node);
        // 鍵ができたら、他のメンバーへの既定の許可を入れる。
        node.ensure_default_grants(&default_grant());
        let revision = node.revision();
        if self.saved_revision.load(Ordering::SeqCst) != revision {
            if let Ok(store) = Store::open(&self.db_path) {
                if node.save(&store, &mut OsRng).is_ok() {
                    self.saved_revision.store(revision, Ordering::SeqCst);
                }
            }
        }
    }

    /// 鍵の作成と一覧用の鍵の配布まで済んでいるか。
    pub fn is_ready(&self) -> bool {
        lock(&self.node).vault_context().is_some()
    }

    /// 他の端末に渡す、この端末のコード。
    pub fn pairing_code(&self) -> String {
        self.p2p.pairing_code()
    }

    /// この端末が承認済みの構成（鍵の作成待ち）。
    pub fn approved_view(&self) -> Option<ProposalView> {
        let node = lock(&self.node);
        node.approved_roster().map(|r| view(r, self.proposed_here.load(Ordering::SeqCst)))
    }

    /// 他の端末から届いて、確認を待っている構成。
    pub fn proposal_view(&self) -> Option<ProposalView> {
        lock(&self.node).proposal().map(|p| view(&p.roster, false))
    }

    /// 取りまとめ役として構成を作り、他の端末に提案する。確認コードを返す。
    pub fn propose(&self, codes: &[String]) -> Result<String, String> {
        let others: Vec<_> = codes
            .iter()
            .map(|c| {
                parse_pairing_code(c).ok_or(
                    tr!("端末コードの形式が正しくありません。コピーし直してください。", "That device code isn't valid. Copy it again.")
                        .to_string(),
                )
            })
            .collect::<Result<_, _>>()?;
        if others.is_empty() || others.len() > 4 {
            return Err(tr!("他の端末のコードを 1〜4 個入力してください。", "Enter 1 to 4 codes from your other devices.").into());
        }
        let me = self.p2p.device_id();
        if others.iter().any(|o| o.device == me) {
            return Err(tr!(
                "この端末自身のコードが含まれています。他の端末のコードを入力してください。",
                "That's this device's own code. Enter codes from your other devices."
            )
            .into());
        }
        let mut vault_id = [0u8; 16];
        OsRng.fill_bytes(&mut vault_id);
        let mut members = vec![lock(&self.node).member(1)];
        for (i, other) in others.iter().enumerate() {
            members.push(Member { device: other.device, participant: i as u16 + 2, transport_key: other.transport_key.clone(), guarded: other.guarded });
        }
        let roster = Roster { vault_id: hex::encode(vault_id), key_epoch: 1, threshold: 2, members };
        lock(&self.node).approve_roster(roster.clone()).map_err(message)?;
        self.remember_addrs(others.iter().map(|o| (o.device, o.addr.clone())));

        let mut address_book: Vec<(DeviceId, Vec<u8>)> =
            others.iter().map(|o| (o.device, addr_to_bytes(&o.addr))).collect();
        address_book.push((me, addr_to_bytes(&self.p2p.addr())));
        let mut network = self.network();
        off_runtime(|| {
            for other in &others {
                let request = Request::ProposeRoster { roster: roster.clone(), address_book: address_book.clone() };
                match network.call(&other.device, request).map_err(message)? {
                    Response::Accepted => {}
                    // 既に同じ提案を受け取っている端末は「拒否」を返すが、やり直しとしては問題ない。
                    Response::Refused(Refusal::Denied) => {}
                    _ => return Err(tr!("他の端末が提案を受け取れませんでした。", "Your other device couldn't receive the setup.").to_string()),
                }
            }
            Ok(())
        })?;
        self.proposed_here.store(true, Ordering::SeqCst);
        self.persist_if_changed();
        Ok(roster.fingerprint())
    }

    /// 届いた構成を、この端末の利用者が承認する。
    pub fn accept_proposal(&self) -> Result<(), String> {
        let book = lock(&self.node).accept_proposal().map_err(message)?;
        self.remember_addrs(book.into_iter().filter_map(|(device, bytes)| Some((device, addr_from_bytes(&bytes)?))));
        self.persist_if_changed();
        Ok(())
    }

    pub fn reject_proposal(&self) {
        lock(&self.node).reject_proposal();
    }

    /// 取りまとめ役として鍵を作り、一覧用の鍵と復旧鍵を配る。復旧断片を返す。
    pub fn create_keys(&self) -> Result<Vec<String>, String> {
        let roster = lock(&self.node).approved_roster().cloned().ok_or_else(|| message(SyncError::NotReady))?;
        let mut network = self.network();
        let (shares, index_secret) = off_runtime(|| {
            let mut node = lock(&self.node);
            if node.group().is_none() {
                run_dkg(&mut node, &roster, &mut network, 0, &mut OsRng)?;
            }
            distribute_vault_keys(&mut node, &mut network, &mut OsRng)
        })
        .map_err(message)?;
        self.persist_if_changed();
        // 作った直後は、この端末では解錠済みにする（鍵は手元にあるので、本人確認は求めない）。
        lock(&self.vault).unlock_with(index_secret);
        Ok(shares.iter().map(|s| s.to_string()).collect())
    }

    /// この端末を、人がいない状態で動かす端末にする（鍵を作る前に、端末の鍵を本人確認なしで作ったときだけ呼ぶ）。
    pub fn mark_unattended(&self) -> Result<(), String> {
        let failed = |_| tr!("設定を保存できませんでした。", "Couldn't save the setting.").to_string();
        let store = Store::open(&self.db_path).map_err(failed)?;
        store.set_header(UNATTENDED_KEY, &[1]).map_err(failed)
    }

    /// 人がいない状態で動かす端末か。
    pub fn is_unattended(&self) -> bool {
        Store::open(&self.db_path).ok().and_then(|s| s.header(UNATTENDED_KEY).ok().flatten()).is_some()
    }

    /// 無人の端末なら、一覧を開いておく（本人確認は出ない）。秘密を開くには、他の端末の協力が要るまま。
    pub fn ensure_open(&self) {
        if self.is_ready() && !self.is_unlocked() && self.is_unattended() {
            // 失敗は 1 度だけ記録する（2 秒ごとに呼ばれるため）。
            static WARNED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
            if let Err(e) = self.unlock() {
                if !WARNED.swap(true, Ordering::Relaxed) {
                    eprintln!("couldn't open the unattended vault: {e}");
                }
            }
        }
    }

    /// 復号に応じる前に、その端末の利用者の確認を求める端末（スマートフォン）がメンバーにいるか。
    pub fn has_confirming_device(&self) -> bool {
        self.context().is_ok_and(|ctx| !ctx.guarded_peers.is_empty())
    }

    /// 分散 Vault の識別子。
    pub fn vault_id(&self) -> Option<String> {
        lock(&self.node).vault_context().map(|c| c.vault_id)
    }

    pub fn is_unlocked(&self) -> bool {
        lock(&self.vault).is_unlocked()
    }

    pub fn unlock(&self) -> Result<(), String> {
        // 鍵の操作に必要な値だけを取り出してから確認画面を出す。
        // 本人確認を待つ間は端末の状態を握らないので、他の端末からの要求には応じ続けられる。
        let opener = lock(&self.node).index_secret_opener().map_err(message)?;
        let provider = PlatformKeys::new().map_err(|_| message(SyncError::Hardware))?;
        let secret = opener.open(&provider, unlock_reason()).map_err(message)?;
        lock(&self.vault).unlock_with(secret);
        Ok(())
    }

    pub fn lock(&self) {
        lock(&self.vault).lock();
    }

    pub fn list(&self) -> Result<Vec<ItemSummary>, String> {
        let ctx = self.context()?;
        lock(&self.vault).list(&ctx).map_err(message)
    }

    pub fn save_item(&self, id: Option<&str>, input: &ItemInput) -> Result<(), String> {
        let ctx = self.context()?;
        let vault = lock(&self.vault);
        match id {
            Some(id) => vault.update(&ctx, id, input, &mut OsRng),
            None => vault.add(&ctx, input, &mut OsRng).map(|_| ()),
        }
        .map_err(message)
    }

    pub fn delete_item(&self, id: &str) -> Result<(), String> {
        lock(&self.vault).delete(id).map_err(message)
    }

    /// パスワードとメモを開く。他の端末 1 台の協力が要る。
    pub fn reveal(&self, id: &str) -> Result<(String, String), String> {
        let opened = self.open(id, None, false)?;
        Ok((opened.password.to_string(), opened.notes.to_string()))
    }

    /// 項目の秘密を開く。他の端末 1 台の協力が要る。
    ///
    /// `purpose` は、相手の端末の確認画面に出る説明。`confirmed` なら、利用者の確認を求める端末だけに頼む
    /// （その端末で利用者が認めたことが、この操作の許可になる）。
    pub fn open(&self, id: &str, purpose: Option<&Purpose>, confirmed: bool) -> Result<Opened, String> {
        let ctx = self.context()?;
        let mut network = self.network();
        off_runtime(|| {
            // 自分の鍵断片を使うときだけ、端末の状態を短く握る（通信の待ち時間には握らない）。
            let unwrap = |record: &RecordRef, envelope: &[u8], share: Vec<u8>| {
                lock(&self.node).unwrap(record, envelope, &[share], &mut OsRng)
            };
            let peers = if confirmed { &ctx.guarded_peers } else { &ctx.peers };
            // 一覧の鍵は握ったままにしない（相手の確認を待つ間も、画面の一覧は動かす）。
            let secret = lock(&self.vault).reveal_from(&ctx, &mut network, &unwrap, id, peers, purpose)?;
            Ok(Opened {
                password: Zeroizing::new(secret.password.clone()),
                notes: Zeroizing::new(secret.notes.clone()),
                totp: Zeroizing::new(secret.totp.clone()),
            })
        })
        .map_err(message)
    }

    /// 他の端末から新しい項目を取り込む。取り込んだ件数を返す。
    pub fn sync_once(&self) -> usize {
        let Ok(ctx) = self.context() else { return 0 };
        if !self.is_unlocked() {
            return 0;
        }
        let mut network = self.network();
        off_runtime(|| {
            let mut imported = 0;
            for peer in &ctx.peers {
                imported += lock(&self.vault).pull(&ctx, &mut network, peer).unwrap_or(0);
            }
            imported
        })
    }
}

impl Drop for SharedMode {
    fn drop(&mut self) {
        // 非同期の処理の中で落とされても止まらないよう、待たずに止める。
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

fn view(roster: &Roster, can_create: bool) -> ProposalView {
    ProposalView {
        fingerprint: roster.fingerprint(),
        devices: roster.members.len(),
        threshold: roster.threshold,
        can_create,
    }
}

impl ItemSource for SharedMode {
    fn is_unlocked(&self) -> bool {
        SharedMode::is_unlocked(self)
    }

    fn list(&self) -> Option<Vec<ItemSummary>> {
        SharedMode::list(self).ok()
    }

    fn password(&self, id: &str) -> Option<String> {
        self.reveal(id).ok().map(|(password, _)| password)
    }

    fn totp(&self, id: &str) -> Option<String> {
        self.open(id, None, false).ok().map(|o| o.totp.to_string()).filter(|t| !t.is_empty())
    }
}
