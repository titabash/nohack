//! 分散モード（複数の端末で 1 つの Vault を共有する）。
//!
//! 端末の状態（`sync-engine` の `Node`）、P2P 通信、分散 Vault をまとめて持つ。
//! 通信を伴う処理は、非同期ランタイムの外のスレッドで実行する。
//!
//! 相手の応答を待つ間は、端末の状態（`node`）も Vault（`vault`）も握らない。相手が応答しない間や、
//! 相手の利用者が確認している間も、画面の問い合わせ（`is_unlocked` など）、一覧、施錠はすぐに終わる。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use hardware_security::{KeyProtection, PlatformKeys};
use i18n::tr;
use p2p_transport::{
    addr_from_bytes, addr_to_bytes, parse_pairing_code, Connectivity, EndpointAddr, IrohNetwork, P2pNode,
};
use policy_engine::{Grant, ALL_RECORDS};
use rand_core::{OsRng, RngCore};
use serde::Serialize;
use storage::Store;
use sync_engine::shared::{pull_shared, reveal_shared, SharedVault};
use sync_engine::{
    decode, distribute_vault_keys_shared, encode, run_dkg_shared, DeviceId, Member, Network, Node, Purpose, RecordRef,
    Refusal, Request, Response, Roster, SyncError, VaultContext,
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
        SyncError::Busy => tr!(
            "鍵の作成は既に進んでいます。終わるまでお待ちください。",
            "Key creation is already in progress. Please wait for it to finish."
        )
        .into(),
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
        // 鍵の作成の節目では、応答を返す前に状態を書き込む（途中でアプリを終了しても続けられる）。
        node.enable_autosave(Store::open(db_path).map_err(|_| database())?);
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
    ///
    /// 鍵を作った端末では、全員に配り終えるまで偽のまま。途中で失敗したときに画面が準備の段階に
    /// とどまり、もう一度「鍵を作る」を押して続きを行える。
    pub fn is_ready(&self) -> bool {
        let node = lock(&self.node);
        node.vault_context().is_some() && !node.has_unfinished_key_setup()
    }

    /// 他の端末に渡す、この端末のコード。
    pub fn pairing_code(&self) -> String {
        self.p2p.pairing_code()
    }

    /// この端末が承認済みの構成（鍵の作成待ち）。
    ///
    /// 鍵の作成を始めるのは、構成を作った端末だけ。どの端末が作ったかは端末の状態に保存されるので、
    /// アプリを起動し直しても、作った端末から続きを始められる。
    pub fn approved_view(&self) -> Option<ProposalView> {
        let node = lock(&self.node);
        node.approved_roster().map(|r| view(r, node.is_creator()))
    }

    /// 一覧用の鍵と復旧公開鍵の短い表示（鍵の作成後）。全員の端末で同じになるはずの値で、
    /// 同じ復旧鍵を持っていることを見比べるのに使える。
    /// まだ画面には出していない（状態の問い合わせに載せるのは `main.rs` 側の作業）。
    #[allow(dead_code)]
    pub fn keys_fingerprint(&self) -> Option<String> {
        lock(&self.node).vault_keys_fingerprint()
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
        lock(&self.node).approve_roster_as_creator(roster.clone()).map_err(message)?;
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
    ///
    /// 相手の応答を待つ間は端末の状態を握らないので、その間も画面の問い合わせや他の端末からの
    /// 要求に応じられる。途中で失敗したら、もう一度呼ぶと続きから行う（同じ鍵のまま。アプリを
    /// 起動し直した後でもよい）。進んでいる最中にもう一度呼ぶと、待たずに「進行中」で戻る。
    pub fn create_keys(&self) -> Result<Vec<String>, String> {
        if self.is_ready() {
            // 作り直すと復旧断片が変わってしまうので、済んでいるものには何もしない。
            return Err(tr!("鍵は既に作成済みです。", "The keys have already been created.").into());
        }
        let roster = lock(&self.node).approved_roster().cloned().ok_or_else(|| message(SyncError::NotReady))?;
        let mut network = self.network();
        let (shares, index_secret) = off_runtime(|| {
            // 鍵生成が途中で止まっていた場合も、ここで続きを行う（済んでいれば確かめるだけ）。
            run_dkg_shared(&self.node, &roster, &mut network, 0, &mut OsRng)?;
            distribute_vault_keys_shared(&self.node, &mut network, &mut OsRng)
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

    /// 項目を足す（`id` があれば書き換える）。項目の ID を返す。
    pub fn save_item(&self, id: Option<&str>, input: &ItemInput) -> Result<String, String> {
        let ctx = self.context()?;
        let saved = {
            let vault = lock(&self.vault);
            match id {
                Some(id) => vault.update(&ctx, id, input, &mut OsRng).map(|_| id.to_owned()),
                None => vault.add(&ctx, input, &mut OsRng),
            }
            .map_err(message)?
        };
        self.announce_change(ctx.peers);
        Ok(saved)
    }

    pub fn delete_item(&self, id: &str) -> Result<(), String> {
        let ctx = self.context()?;
        lock(&self.vault).delete(id).map_err(message)?;
        self.announce_change(ctx.peers);
        Ok(())
    }

    /// 移行の計画を保存する。共有の Vault はパスキーを持てないので、パスキーは保存しない。
    /// 足した・書き換えた項目の数を返し、他の端末には 1 回だけ知らせる。
    pub fn import_planned(&self, planned: &[importer::merge::Planned], choice: importer::merge::Choice) -> Result<usize, String> {
        use importer::merge::Step;
        let ctx = self.context()?;
        let mut saved = 0;
        let result = {
            let vault = lock(&self.vault);
            planned.iter().try_for_each(|p| {
                match p.step(choice) {
                    Step::Add(item, _) => vault.add(&ctx, item, &mut OsRng).map(|_| saved += 1),
                    Step::Update(id, item, _) => vault.update(&ctx, id, item, &mut OsRng).map(|_| saved += 1),
                    Step::AddPasskeys(..) | Step::Skip => Ok(()),
                }
            })
            .map_err(message)
        };
        if saved > 0 {
            self.announce_change(ctx.peers);
        }
        result.map(|()| saved)
    }

    /// 項目を変えたことを他の端末に知らせる。待たない（届かなくても、相手の定期の取り込みで追いつく）。
    fn announce_change(&self, peers: Vec<DeviceId>) {
        let mut network = self.network();
        std::thread::spawn(move || sync_engine::notify_peers(&mut network, &peers));
    }

    /// 他の端末から「項目が変わった」が届くまで最大 `timeout` 待ち、届いたら知らせてきた端末から
    /// すぐ取り込む。取り込んだ件数を返す。非同期ランタイムの外のスレッドから呼ぶこと。
    pub fn wait_and_pull(&self, timeout: Duration) -> usize {
        let from = self.p2p.wait_for_changes(timeout);
        if from.is_empty() || !self.is_unlocked() {
            return 0;
        }
        let Ok(ctx) = self.context() else { return 0 };
        let mut network = self.network();
        from.iter()
            .filter(|peer| ctx.peers.contains(peer))
            .map(|peer| pull_shared(&self.vault, &ctx, &mut network, peer).unwrap_or(0))
            .sum()
    }

    /// 項目が変わった回数（この端末での変更と、取り込み）。画面が一覧を読み直すために使う。
    pub fn changes(&self) -> u64 {
        lock(&self.vault).changes()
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
            // 相手の応答（相手の利用者の確認を含む）を待つ間は Vault を握らない。その間も一覧や施錠は
            // 動き、待っている間に施錠されたら、応答が届いても開かない。
            let secret = reveal_shared(&self.vault, &ctx, &mut network, &unwrap, id, peers, purpose)?;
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
                // 相手の応答を待つ間は Vault を握らない。
                imported += pull_shared(&self.vault, &ctx, &mut network, peer).unwrap_or(0);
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    /// テスト用の端末を 1 台起動する（本人確認なし、同じ端末の中だけの通信）。
    fn device(root: &Path, name: &str) -> Arc<SharedMode> {
        i18n::set(i18n::Lang::Ja);
        let dir = root.join(name);
        std::fs::create_dir_all(&dir).unwrap();
        Arc::new(SharedMode::start(&dir.join("shared.db"), KeyProtection::DeviceOnly, Connectivity::DirectOnly).unwrap())
    }

    /// 画面や AI の要求が使う呼び出しが、待たされずに終わること。
    fn promptly<T>(what: &str, f: impl FnOnce() -> T) -> T {
        let started = Instant::now();
        let value = f();
        assert!(started.elapsed() < Duration::from_secs(2), "{what} waited {:?}", started.elapsed());
        value
    }

    fn wait_until(what: &str, condition: impl Fn() -> bool) {
        let deadline = Instant::now() + Duration::from_secs(15);
        while !condition() {
            assert!(Instant::now() < deadline, "timed out waiting until {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn waiting_for_another_device_does_not_freeze_this_one() {
        if PlatformKeys::new().is_err() {
            eprintln!("the hardware key store is not available here; skipping");
            return;
        }
        let root = PathBuf::from(format!("/tmp/nh-shared-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (a, b) = (device(&root, "a"), device(&root, "b"));
        let fingerprint = a.propose(&[b.pairing_code()]).unwrap();
        // 確認コードは 80 ビット（4 文字ずつ 5 組）。
        assert_eq!(fingerprint.split('-').map(str::len).collect::<Vec<_>>(), [4; 5]);
        assert_eq!(b.proposal_view().unwrap().fingerprint, fingerprint);
        b.accept_proposal().unwrap();
        assert!(a.approved_view().unwrap().can_create && !b.approved_view().unwrap().can_create);

        // 鍵の作成: 相手（b）が応答しない間も、a の端末の状態は握られていない。
        let stalled = lock(&b.node);
        let creating = {
            let a = Arc::clone(&a);
            std::thread::spawn(move || a.create_keys())
        };
        wait_until("key creation has started", || lock(&a.node).setup_in_progress());
        promptly("is_ready", || assert!(!a.is_ready()));
        promptly("pairing_code", || a.pairing_code());
        promptly("approved_view", || assert!(a.approved_view().is_some()));
        promptly("persist_if_changed", || a.persist_if_changed());
        // 進んでいる最中の 2 回目は、待たずに断る（2 重に作らない）。
        assert!(promptly("a second create_keys", || a.create_keys()).unwrap_err().contains("進んでいます"));
        drop(stalled);
        assert_eq!(creating.join().unwrap().unwrap().len(), 3);
        assert!(a.is_ready() && a.is_unlocked());
        wait_until("b has the keys", || b.is_ready());
        assert!(a.create_keys().unwrap_err().contains("作成済み"));
        // 2 台が同じ復旧鍵を持っている。
        assert!(a.keys_fingerprint().is_some());
        assert_eq!(a.keys_fingerprint(), b.keys_fingerprint());

        let item = ItemInput { title: "GitHub".into(), username: "tester".into(), url: "https://github.com".into(), password: "hunter2".into(), notes: String::new(), totp: String::new() };
        a.save_item(None, &item).unwrap();
        let id = a.list().unwrap()[0].id.clone();
        b.persist_if_changed();
        assert_eq!(a.reveal(&id).unwrap().0, "hunter2");

        // 開く: 相手が応答しない間（相手の利用者が確認している間も同じ）、状態の問い合わせ、一覧、
        // 保存、施錠はすぐに終わる。
        let stalled = lock(&b.node);
        let opening = {
            let (a, id) = (Arc::clone(&a), id.clone());
            std::thread::spawn(move || a.reveal(&id))
        };
        std::thread::sleep(Duration::from_millis(300));
        assert!(!opening.is_finished());
        promptly("is_unlocked", || assert!(a.is_unlocked()));
        promptly("list", || assert_eq!(a.list().unwrap().len(), 1));
        promptly("save_item", || a.save_item(None, &item).unwrap());
        promptly("lock", || a.lock());
        assert!(!a.is_unlocked());
        // 待っている間に施錠したので、相手の応答が届いても開かない。
        drop(stalled);
        assert_eq!(opening.join().unwrap().unwrap_err(), "locked");

        // 取り込み: 相手が応答しない間も同じ。
        b.unlock().unwrap();
        let stalled = lock(&a.node);
        let syncing = {
            let b = Arc::clone(&b);
            std::thread::spawn(move || b.sync_once())
        };
        std::thread::sleep(Duration::from_millis(300));
        assert!(!syncing.is_finished());
        promptly("is_unlocked", || assert!(b.is_unlocked()));
        promptly("list", || assert!(b.list().unwrap().is_empty()));
        drop(stalled);
        assert_eq!(syncing.join().unwrap(), 2);
        assert_eq!(b.list().unwrap().len(), 2);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_change_on_one_device_reaches_the_other_right_away() {
        if PlatformKeys::new().is_err() {
            eprintln!("the hardware key store is not available here; skipping");
            return;
        }
        let root = PathBuf::from(format!("/tmp/nh-shared-live-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (a, b) = (device(&root, "a"), device(&root, "b"));
        a.propose(&[b.pairing_code()]).unwrap();
        b.accept_proposal().unwrap();
        a.create_keys().unwrap();
        wait_until("b has the keys", || b.is_ready());
        b.unlock().unwrap();

        // a で保存すると、b の待ちがすぐ起きて取り込む（定期の取り込みは待たない）。
        let before = b.changes();
        let waiting = {
            let b = Arc::clone(&b);
            std::thread::spawn(move || {
                let started = Instant::now();
                (b.wait_and_pull(Duration::from_secs(10)), started.elapsed())
            })
        };
        let item = ItemInput { title: "GitHub".into(), username: "tester".into(), url: "https://github.com".into(), password: "hunter2".into(), notes: String::new(), totp: String::new() };
        a.save_item(None, &item).unwrap();
        let (imported, waited) = waiting.join().unwrap();
        assert_eq!(imported, 1);
        assert!(waited < Duration::from_secs(3), "{waited:?}");
        assert_eq!(b.list().unwrap()[0].title, "GitHub");
        assert!(b.changes() > before);

        // 逆向き（b で消す → a に届く）も同じ。
        let id = b.list().unwrap()[0].id.clone();
        let waiting = {
            let a = Arc::clone(&a);
            std::thread::spawn(move || a.wait_and_pull(Duration::from_secs(10)))
        };
        b.delete_item(&id).unwrap();
        assert_eq!(waiting.join().unwrap(), 1);
        assert!(a.list().unwrap().is_empty());

        // 知らせが来なければ、待ちは時間どおりに終わり、何も取り込まない。
        let started = Instant::now();
        assert_eq!(a.wait_and_pull(Duration::from_millis(300)), 0);
        assert!(started.elapsed() >= Duration::from_millis(250));
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 決めた種類の要求を、決めた相手に届けない通信路（途中で止まった状態を作る）。
    struct Dropping {
        inner: IrohNetwork,
        to: DeviceId,
        matches: fn(&Request) -> bool,
    }

    impl Network for Dropping {
        fn call(&mut self, to: &DeviceId, request: Request) -> Result<Response, SyncError> {
            if to == &self.to && (self.matches)(&request) {
                return Err(SyncError::Unreachable(to.to_hex()));
            }
            self.inner.call(to, request)
        }
    }

    /// アプリを終了する。
    fn quit(mode: Arc<SharedMode>) {
        drop(mode);
        std::thread::sleep(Duration::from_millis(200));
    }

    /// 起動し直すと接続先（ポート）が変わるので、端末どうしで新しい接続先を教え直す
    /// （実際の利用では、中継と名前解決が端末の識別子から接続先を見つける）。
    fn introduce(devices: &[&SharedMode]) {
        for me in devices {
            me.remember_addrs(devices.iter().map(|d| (d.p2p.device_id(), d.p2p.addr())));
        }
    }

    #[test]
    fn key_creation_continues_after_the_app_restarts() {
        if PlatformKeys::new().is_err() {
            eprintln!("the hardware key store is not available here; skipping");
            return;
        }
        let root = PathBuf::from(format!("/tmp/nh-shared-resume-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (a, b, c) = (device(&root, "a"), device(&root, "b"), device(&root, "c"));
        a.propose(&[b.pairing_code(), c.pairing_code()]).unwrap();
        b.accept_proposal().unwrap();
        c.accept_proposal().unwrap();
        let roster = lock(&a.node).approved_roster().cloned().unwrap();
        let c_id = c.p2p.device_id();

        // 鍵生成が、c に確定の連絡が届く前に止まる。その直後に a と c のアプリを終了する
        // （定期的な保存を待たない）。
        let mut network = Dropping { inner: a.network(), to: c_id, matches: |r| matches!(r, Request::DkgCommit { .. }) };
        assert!(run_dkg_shared(&a.node, &roster, &mut network, 0, &mut OsRng).is_err());
        drop(network);
        quit(a);
        quit(c);

        // 起動し直しても、a は「鍵を作る端末」のままで、準備の段階にとどまっている。
        let (a, c) = (device(&root, "a"), device(&root, "c"));
        introduce(&[&a, &b, &c]);
        assert!(a.approved_view().expect("the approved setup is saved").can_create);
        assert!(!c.approved_view().expect("the approved setup is saved").can_create);
        assert!(!a.is_ready());

        // 続きを行う。今度は、一覧用の鍵が c に届く前に止まり、a のアプリを終了する。
        let mut network = Dropping { inner: a.network(), to: c_id, matches: |r| matches!(r, Request::VaultKeys { .. }) };
        run_dkg_shared(&a.node, &roster, &mut network, 0, &mut OsRng).expect("c kept its result across the restart");
        assert!(distribute_vault_keys_shared(&a.node, &mut network, &mut OsRng).is_err());
        drop(network);
        let handed_out = b.keys_fingerprint().expect("b received the keys");
        assert!(!a.is_ready() && !c.is_ready());
        quit(a);

        // 起動し直して「鍵を作る」を押すと、同じ鍵のまま配り終え、復旧断片が得られる。
        let a = device(&root, "a");
        introduce(&[&a, &b, &c]);
        assert!(a.approved_view().is_some_and(|v| v.can_create) && !a.is_ready());
        assert_eq!(a.create_keys().unwrap().len(), 3);
        assert!(a.is_ready() && b.is_ready() && c.is_ready());
        for device in [&a, &b, &c] {
            assert_eq!(device.keys_fingerprint().as_ref(), Some(&handed_out));
        }
        let _ = std::fs::remove_dir_all(&root);
    }
}
