//! この端末を、分散 Vault の「確認する端末」として使う。
//!
//! パソコンと鍵を分けて持つ。項目の秘密は、パソコンの鍵断片とこの端末の鍵断片の両方がそろった
//! ときだけ開く。この端末の鍵断片は、本人確認つきの鍵で封印したまま保存してあり、使うたびに
//! 本人確認（Face ID など）を通す。パソコンが項目を開こうとすると（AI エージェントのログインなど）、
//! この端末に依頼が届き、利用者が認めたときだけ、その項目 1 つ分の復号シェアを返す。
//!
//! - 依頼の題名などは、この端末が持つ一覧から出す。パソコンが言う題名は使わない。
//! - 「どの AI が、どのサイトで使うか」はパソコンの申告で、この端末からは確かめられない。
//! - 通信は端末どうしの直接接続（Iroh）。アプリを閉じている間は依頼を受け取れない。
//!
//! 通信を伴う処理はブロックする。画面のスレッドの外で呼ぶこと。未監査。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{sync_channel, SyncSender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use p2p_transport::{addr_from_bytes, addr_to_bytes, Connectivity, DecryptGuard, EndpointAddr, IrohNetwork, P2pNode};
use policy_engine::{Grant, ALL_RECORDS};
use rand_core::OsRng;
use storage::Store;
use sync_engine::shared::SharedVault;
use sync_engine::{decode, encode, DeviceId, GuardedDecrypt, Node, RecordRef, Refusal, Roster, SyncError, VaultContext};

use crate::{input, platform, Item, ItemForm, ItemSecret, DeviceOptions, MobileError, Platform};

const DB_NAME: &str = "shared.db";
const ADDRESS_BOOK_KEY: &str = "address-book";
fn unlock_reason() -> &'static str {
    i18n::tr!("Vault のロックを解除", "Unlock your vault")
}
fn approve_reason() -> &'static str {
    i18n::tr!("パソコンからの依頼を許可", "Allow the request from your computer")
}
/// 利用者の答えを待つ時間。依頼した側の待ち時間（90 秒）より短くする。
const WAIT: Duration = Duration::from_secs(75);

fn failed(message: &str) -> MobileError {
    MobileError::Failed { detail: message.to_owned() }
}

fn sync_error(e: SyncError) -> MobileError {
    failed(match e {
        SyncError::Locked => return MobileError::Locked,
        SyncError::NotFound => i18n::tr!("項目が見つかりません。", "Item not found."),
        SyncError::NoPeerAgreed => i18n::tr!("パソコンの協力を得られませんでした。パソコンで NoHack が起動しているか確かめてください。", "Your computer did not respond. Check that NoHack is running on it."),
        SyncError::Unreachable(_) => i18n::tr!("パソコンに接続できません。パソコンで NoHack が起動しているか確かめてください。", "Cannot reach your computer. Check that NoHack is running on it."),
        SyncError::Hardware => i18n::tr!("本人確認が完了しなかったか、端末の鍵の操作に失敗しました。", "Verification was not completed, or the device key operation failed."),
        SyncError::NotReady => i18n::tr!("まだ準備ができていません。", "Not ready yet."),
        SyncError::InvalidRoster | SyncError::NotInRoster => i18n::tr!("端末の構成が正しくありません。", "The device setup is not valid."),
        _ => i18n::tr!("処理に失敗しました。", "Something went wrong."),
    })
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// パソコンに与える既定の許可。全項目が対象だが、回数と項目の種類数に上限を付ける。
/// どの依頼も、これに加えて利用者の確認を通る。
fn default_grant() -> Grant {
    Grant {
        records: [ALL_RECORDS.to_string()].into(),
        max_per_window: 20,
        window_secs: 60,
        max_distinct_records: 50,
        expires_at: u64::MAX,
    }
}

/// 分散 Vault の準備の進み具合。
#[derive(uniffi::Record)]
pub struct SharedStatus {
    /// この端末の鍵を作り、通信を始めたか。
    pub started: bool,
    /// この端末で構成を承認済みか（鍵の作成待ち、または作成済み）。
    pub approved: bool,
    /// 鍵の作成まで済んで、使える状態か。
    pub ready: bool,
    pub unlocked: bool,
}

/// 端末の構成。確認コードは、全員の端末で一致するはず。
#[derive(uniffi::Record)]
pub struct SharedProposal {
    pub fingerprint: String,
    pub devices: u32,
    pub threshold: u32,
}

fn proposal_view(roster: &Roster) -> SharedProposal {
    SharedProposal {
        fingerprint: roster.fingerprint(),
        devices: roster.members.len() as u32,
        threshold: u32::from(roster.threshold),
    }
}

/// パソコンから届いた、項目を開く依頼。利用者の確認を待っている。
#[derive(uniffi::Record)]
pub struct DecryptRequest {
    pub id: String,
    pub item_id: String,
    /// この端末の一覧から引いた題名など。施錠中、または一覧にない項目なら空。
    pub title: String,
    pub username: String,
    pub url: String,
    /// 操作の種類（"agent_fill" など）。説明のない依頼なら空。
    pub kind: String,
    /// 依頼元が名乗った名前（AI エージェントなど）。パソコンの申告。
    pub agent: String,
    /// 使う先のサイト。パソコンの申告。
    pub origin: String,
    /// AI エージェントが申告した作業の説明。パソコンの申告で、確かめる手段はない。空のこともある。
    pub purpose: String,
    /// あと何秒で取り下げられるか。
    pub seconds_left: u64,
}

struct Waiting {
    id: String,
    pending: Arc<GuardedDecrypt>,
    reply: SyncSender<Result<Vec<u8>, Refusal>>,
    until: Instant,
}

/// 確認待ちの依頼の置き場。通信側はここで利用者の答えを待つ。
#[derive(Default)]
struct Queue {
    waiting: Mutex<Vec<Waiting>>,
    next: AtomicU64,
}

impl Queue {
    fn take(&self, id: &str) -> Option<Waiting> {
        let mut waiting = lock(&self.waiting);
        let at = waiting.iter().position(|w| w.id == id)?;
        Some(waiting.remove(at))
    }
}

impl DecryptGuard for Queue {
    fn decide(&self, pending: GuardedDecrypt) -> Result<Vec<u8>, Refusal> {
        let id = format!("d{}", self.next.fetch_add(1, Ordering::SeqCst));
        let (reply, answer) = sync_channel(1);
        lock(&self.waiting).push(Waiting { id: id.clone(), pending: Arc::new(pending), reply, until: Instant::now() + WAIT });
        let result = answer.recv_timeout(WAIT);
        // 答えが出なかった依頼は、画面から消す。
        self.take(&id);
        result.unwrap_or(Err(Refusal::Denied))
    }
}

struct Running {
    p2p: P2pNode<Platform>,
    node: Arc<Mutex<Node<Platform>>>,
    vault: Mutex<SharedVault>,
    addrs: Mutex<BTreeMap<DeviceId, EndpointAddr>>,
    saved_revision: AtomicU64,
}

#[derive(uniffi::Object)]
pub struct SharedDevice {
    dir: PathBuf,
    options: DeviceOptions,
    rt: tokio::runtime::Runtime,
    running: Mutex<Option<Arc<Running>>>,
    queue: Arc<Queue>,
    /// 最後に全部の端末から取り込んだ時刻。変更は知らせで届くので、定期の取り込みは間を空ける。
    last_pull: Mutex<Option<Instant>>,
}

/// 定期の取り込みの間隔。知らせが届かなかったときの取りこぼしを、この間隔で拾う。
const PULL_INTERVAL: Duration = Duration::from_secs(15);

impl SharedDevice {
    /// 置き場所と、鍵の守り方を指定して開く。パソコンのアプリが、確認する側として使うとき用。
    pub fn open(dir: &Path, options: DeviceOptions) -> Result<Arc<Self>, MobileError> {
        std::fs::create_dir_all(dir).map_err(|_| failed(i18n::tr!("データ置き場を作れません。", "Could not create the data folder.")))?;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|_| failed(i18n::tr!("通信の準備に失敗しました。", "Could not prepare the connection.")))?;
        Ok(Arc::new(Self { dir: dir.to_owned(), options, rt, running: Mutex::new(None), queue: Arc::new(Queue::default()), last_pull: Mutex::new(None) }))
    }

    /// 鍵を作る前なら、準備を取りやめて、この端末の鍵を捨てる。鍵の作成が済んでいたら、何もせず偽。
    pub fn cancel_setup(&self) -> bool {
        let mut slot = lock(&self.running);
        if slot.as_ref().is_some_and(|r| lock(&r.node).vault_context().is_some()) {
            return false;
        }
        *slot = None;
        for suffix in ["", "-wal", "-shm"] {
            let _ = std::fs::remove_file(format!("{}{suffix}", self.db().display()));
        }
        true
    }

    fn db(&self) -> PathBuf {
        self.dir.join(DB_NAME)
    }

    fn running(&self) -> Result<Arc<Running>, MobileError> {
        lock(&self.running).clone().ok_or_else(|| failed(i18n::tr!("パソコンとの共有がまだ始まっていません。", "Sharing with your computer has not started yet.")))
    }

    fn network(&self, running: &Running) -> IrohNetwork {
        running.p2p.network_on(self.rt.handle().clone(), lock(&running.addrs).values().cloned())
    }

    fn context(&self, running: &Running) -> Result<VaultContext, MobileError> {
        lock(&running.node).vault_context().ok_or_else(|| sync_error(SyncError::NotReady))
    }

    fn remember_addrs(&self, running: &Running, book: Vec<(DeviceId, Vec<u8>)>) {
        let me = running.p2p.device_id();
        let mut addrs = lock(&running.addrs);
        addrs.extend(book.into_iter().filter(|(device, _)| device != &me).filter_map(|(d, bytes)| Some((d, addr_from_bytes(&bytes)?))));
        let saved: Vec<(DeviceId, Vec<u8>)> = addrs.iter().map(|(d, a)| (*d, addr_to_bytes(a))).collect();
        if let Ok(store) = Store::open(&self.db()) {
            let _ = store.set_header(ADDRESS_BOOK_KEY, &encode(&saved));
        }
    }

    /// 項目を変えたことを他の端末に知らせる。待たない（届かなければ、相手の定期の取り込みで伝わる）。
    fn announce_change(&self, running: &Running, peers: Vec<DeviceId>) {
        let mut network = self.network(running);
        std::thread::spawn(move || sync_engine::notify_peers(&mut network, &peers));
    }

    fn persist(&self, running: &Running) {
        let mut node = lock(&running.node);
        node.ensure_default_grants(&default_grant());
        let revision = node.revision();
        if running.saved_revision.load(Ordering::SeqCst) != revision {
            if let Ok(store) = Store::open(&self.db()) {
                if node.save(&store, &mut OsRng).is_ok() {
                    running.saved_revision.store(revision, Ordering::SeqCst);
                }
            }
        }
    }
}

#[uniffi::export]
impl SharedDevice {
    /// `data_dir` は、アプリのデータ置き場（なければ作る）。
    #[uniffi::constructor]
    pub fn new(data_dir: String) -> Result<Arc<Self>, MobileError> {
        Self::open(Path::new(&data_dir), DeviceOptions::default())
    }

    /// この端末の鍵が保存されているか（アプリの起動時に、続きから始めるかの判断に使う）。
    pub fn exists(&self) -> bool {
        let db = self.db();
        db.exists() && Store::open(&db).ok().and_then(|s| s.header("node").ok().flatten()).is_some()
    }

    /// この端末の鍵を読み込み（なければ作り）、通信を始める。
    /// `direct_only` は、中継を使わず同じネットワークの中だけでつなぐ（検証用）。
    pub fn start(&self, direct_only: bool) -> Result<(), MobileError> {
        let mut slot = lock(&self.running);
        if slot.is_some() {
            return Ok(());
        }
        let fail = |what: &str| failed(&i18n::tr!("パソコンとの共有を始められませんでした（{what}）。", "Could not start sharing with your computer ({what}).", what = what));
        let store = Store::open(&self.db()).map_err(|_| fail(i18n::tr!("データベース", "database")))?;
        let mut node = match Node::load(platform()?, &store).map_err(|_| fail(i18n::tr!("保存された状態を読めません", "cannot read the saved state")))? {
            Some(node) => node,
            None => {
                let mut node = Node::new(platform()?, self.options.protection, &mut OsRng).map_err(|_| fail(i18n::tr!("鍵の作成", "creating keys")))?;
                // 人が持ち歩く端末は、復号に応じるたびに本人確認を求める。
                node.guard(&mut OsRng).map_err(|_| fail(i18n::tr!("鍵の作成", "creating keys")))?;
                node.save(&store, &mut OsRng).map_err(|_| fail(i18n::tr!("状態の保存", "saving the state")))?;
                node
            }
        };
        if !node.is_guarded() {
            return Err(fail(i18n::tr!("保存された状態が、確認する端末のものではありません", "the saved state is not for a confirming device")));
        }
        node.attach_store(Store::open(&self.db()).map_err(|_| fail(i18n::tr!("データベース", "database")))?);
        // 鍵の作成の節目では、応答を返す前に状態を書き込む（途中でアプリが終了しても続けられる）。
        node.enable_autosave(Store::open(&self.db()).map_err(|_| fail(i18n::tr!("データベース", "database")))?);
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
        let connectivity = if direct_only { Connectivity::DirectOnly } else { Connectivity::PublicRelays };
        let guard: Arc<dyn DecryptGuard> = self.queue.clone();
        let p2p = self
            .rt
            .block_on(P2pNode::spawn_guarded(node, &seed, connectivity, Some(guard)))
            .map_err(|_| fail(i18n::tr!("通信の開始", "starting the connection")))?;
        *slot = Some(Arc::new(Running {
            node: p2p.node(),
            p2p,
            vault: Mutex::new(SharedVault::new(store)),
            addrs: Mutex::new(addrs),
            saved_revision: AtomicU64::new(revision),
        }));
        Ok(())
    }

    pub fn status(&self) -> SharedStatus {
        match lock(&self.running).as_ref() {
            Some(r) => {
                // 端末の状態は 1 回だけ握る（同じ式の中で 2 回握ると、自分を待って止まる）。
                let (approved, ready) = {
                    let node = lock(&r.node);
                    (node.approved_roster().is_some(), node.vault_context().is_some())
                };
                let unlocked = lock(&r.vault).is_unlocked();
                SharedStatus { started: true, approved, ready, unlocked }
            }
            None => SharedStatus { started: false, approved: false, ready: false, unlocked: false },
        }
    }

    /// パソコンに渡す、この端末のコード（QR にして見せる）。秘密は含まない。
    pub fn pairing_code(&self) -> Result<String, MobileError> {
        Ok(self.running()?.p2p.pairing_code())
    }

    /// パソコンから届いて、確認を待っている構成。
    pub fn proposal(&self) -> Option<SharedProposal> {
        let running = lock(&self.running).clone()?;
        let node = lock(&running.node);
        node.proposal().map(|p| proposal_view(&p.roster))
    }

    /// 届いた構成を承認する。画面で確認コードを読み合わせた後に呼ぶ。
    pub fn accept_proposal(&self) -> Result<(), MobileError> {
        let running = self.running()?;
        let book = lock(&running.node).accept_proposal().map_err(sync_error)?;
        self.remember_addrs(&running, book);
        self.persist(&running);
        Ok(())
    }

    pub fn reject_proposal(&self) {
        if let Some(running) = lock(&self.running).clone() {
            lock(&running.node).reject_proposal();
        }
    }

    /// 定期的に呼ぶ: 状態の保存と、他の端末からの項目の取り込み。取り込んだ件数を返す。
    /// 取り込みは、解錠して最初の 1 回と、その後は約 15 秒ごと（変更は知らせで先に届く）。
    pub fn tick(&self) -> u32 {
        let Some(running) = lock(&self.running).clone() else { return 0 };
        self.persist(&running);
        let Ok(ctx) = self.context(&running) else { return 0 };
        if !lock(&running.vault).is_unlocked() {
            // 施錠中は取り込まない。次に解錠したら、すぐ取り込む。
            *lock(&self.last_pull) = None;
            return 0;
        }
        {
            let mut last = lock(&self.last_pull);
            if last.is_some_and(|at| at.elapsed() < PULL_INTERVAL) {
                return 0;
            }
            *last = Some(Instant::now());
        }
        let mut network = self.network(&running);
        let mut imported = 0;
        for peer in &ctx.peers {
            // 相手の応答を待つ間は、Vault をつかんだままにしない（一覧や施錠が止まらないように）。
            imported += sync_engine::shared::pull_shared(&running.vault, &ctx, &mut network, peer).unwrap_or(0);
        }
        imported as u32
    }

    /// 本人確認をして、一覧を開く。
    pub fn unlock(&self) -> Result<(), MobileError> {
        let running = self.running()?;
        // 確認画面が出ている間は端末の状態を握らない（届いた依頼の受け付けを止めない）。
        let opener = lock(&running.node).index_secret_opener().map_err(sync_error)?;
        let secret = opener.open(&platform()?, unlock_reason()).map_err(sync_error)?;
        lock(&running.vault).unlock_with(secret);
        Ok(())
    }

    pub fn lock(&self) {
        if let Some(running) = lock(&self.running).clone() {
            lock(&running.vault).lock();
        }
    }

    pub fn list(&self) -> Result<Vec<Item>, MobileError> {
        let running = self.running()?;
        let ctx = self.context(&running)?;
        let items = lock(&running.vault).list(&ctx).map_err(sync_error)?;
        Ok(items
            .into_iter()
            .map(|i| Item { brand: brand_icons::lookup(&i.url).map(Into::into), id: i.id, title: i.title, username: i.username, url: i.url, has_totp: i.has_totp, has_passkey: i.has_passkey, icon: i.icon })
            .collect())
    }

    /// 項目の秘密を開く。パソコンの協力と、この端末の本人確認が要る。
    pub fn reveal(&self, id: String) -> Result<ItemSecret, MobileError> {
        let running = self.running()?;
        let ctx = self.context(&running)?;
        let mut network = self.network(&running);
        let unwrap = |record: &RecordRef, envelope: &[u8], share: Vec<u8>| {
            lock(&running.node).unwrap(record, envelope, &[share], &mut OsRng)
        };
        let secret = sync_engine::shared::reveal_shared(&running.vault, &ctx, &mut network, &unwrap, &id, &ctx.peers, None)
            .map_err(sync_error)?;
        Ok(ItemSecret { password: secret.password.clone(), notes: secret.notes.clone(), totp: secret.totp.clone() })
    }

    /// 項目の確認コード（2FA）。設定の秘密は、パスワードと同じく他の端末の協力で開き、
    /// コードはこの端末で計算する。
    pub fn totp_code(&self, id: String) -> Result<crate::TotpCode, MobileError> {
        let secret = self.reveal(id)?;
        if secret.totp.is_empty() {
            return Err(failed(i18n::tr!("この項目には 2FA が設定されていません。", "This item has no 2FA set up.")));
        }
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let code = totp::Totp::parse(&secret.totp)
            .map_err(|_| failed(i18n::tr!("2FA の設定を読めません。", "Could not read the 2FA setup.")))?
            .at(now);
        Ok(crate::TotpCode { code: code.code, seconds_left: code.seconds_left, period: code.period })
    }

    /// 項目を追加（`id` なし）または置き換える。他の端末にはすぐ知らせる（届かなければ、相手の
    /// 定期の取り込みで伝わる）。
    pub fn save(&self, id: Option<String>, form: ItemForm) -> Result<(), MobileError> {
        let running = self.running()?;
        let ctx = self.context(&running)?;
        let input = input(form)?;
        {
            let vault = lock(&running.vault);
            match id {
                Some(id) => vault.update(&ctx, &id, &input, &mut OsRng),
                None => vault.add(&ctx, &input, &mut OsRng).map(|_| ()),
            }
            .map_err(sync_error)?;
        }
        self.announce_change(&running, ctx.peers);
        Ok(())
    }

    /// 移行: 中身を読み、共有の Vault の今の項目と突き合わせる。共有の Vault は他の端末に頼まないと
    /// 中身を読めないので、サイトとユーザー名だけで比べる（一致は食い違いとして扱いを選んでもらう）。
    pub fn import_preview(&self, data: Vec<u8>) -> Result<crate::import::ImportPreview, MobileError> {
        let current: Vec<_> = self
            .list()?
            .into_iter()
            .map(|i| importer::merge::Current { id: i.id, url: i.url, username: i.username, title: i.title, secret: None })
            .collect();
        crate::import::preview(data, &current, false)
    }

    /// 移行の確かめ待ちを、パソコンと共有の Vault に保存し、他の端末には 1 回だけ知らせる。
    /// 共有の Vault はパスキーを持てないので、パスキーは保存しない。
    pub fn import_commit(&self, conflicts: crate::import::ImportChoice) -> Result<u32, MobileError> {
        use importer::merge::Step;
        let running = self.running()?;
        let ctx = self.context(&running)?;
        let planned = crate::import::take()?;
        let mut saved = 0u32;
        let result = {
            let vault = lock(&running.vault);
            planned
                .iter()
                .try_for_each(|p| match p.step(conflicts.into()) {
                    Step::Add(item, _) => vault.add(&ctx, item, &mut OsRng).map(|_| saved += 1),
                    Step::Update(id, item, _) => vault.update(&ctx, id, item, &mut OsRng).map(|_| saved += 1),
                    Step::AddPasskeys(..) | Step::Skip => Ok(()),
                })
                .map_err(sync_error)
        };
        if saved > 0 {
            self.announce_change(&running, ctx.peers);
        }
        result.map(|()| saved)
    }

    pub fn delete(&self, id: String) -> Result<(), MobileError> {
        let running = self.running()?;
        let ctx = self.context(&running)?;
        lock(&running.vault).delete(&id).map_err(sync_error)?;
        self.announce_change(&running, ctx.peers);
        Ok(())
    }


    /// 他の端末から「項目が変わった」が届くまで最大 `timeout_ms` 待ち、届いたら知らせてきた端末から
    /// すぐ取り込む。取り込んだ件数を返す。画面を開いている間、裏のスレッドで繰り返し呼ぶ。
    /// 施錠中や、まだ始めていないときは、待つだけで取り込まない。
    pub fn wait_for_changes(&self, timeout_ms: u64) -> u32 {
        let timeout = std::time::Duration::from_millis(timeout_ms.min(60_000));
        let Some(running) = lock(&self.running).clone() else {
            std::thread::sleep(timeout);
            return 0;
        };
        let from = running.p2p.wait_for_changes(timeout);
        if from.is_empty() || !lock(&running.vault).is_unlocked() {
            return 0;
        }
        let Ok(ctx) = self.context(&running) else { return 0 };
        let mut network = self.network(&running);
        let imported: usize = from
            .iter()
            .filter(|peer| ctx.peers.contains(peer))
            .map(|peer| sync_engine::shared::pull_shared(&running.vault, &ctx, &mut network, peer).unwrap_or(0))
            .sum();
        imported as u32
    }

    /// 項目が変わった回数（この端末での変更と、取り込み）。増えていたら一覧を読み直す。
    pub fn changes(&self) -> u64 {
        lock(&self.running).clone().map_or(0, |running| lock(&running.vault).changes())
    }

    /// 確認を待っている依頼。
    pub fn pending(&self) -> Vec<DecryptRequest> {
        // 題名などは、この端末の一覧から引く。開けなければ空のまま出す。
        let items = self.list().unwrap_or_default();
        let now = Instant::now();
        lock(&self.queue.waiting)
            .iter()
            .map(|w| {
                let item = items.iter().find(|i| i.id == w.pending.record.record_id);
                let text = |pick: fn(&Item) -> &String| item.map(|i| pick(i).clone()).unwrap_or_default();
                let purpose = w.pending.purpose.as_ref();
                DecryptRequest {
                    id: w.id.clone(),
                    item_id: w.pending.record.record_id.clone(),
                    title: text(|i| &i.title),
                    username: text(|i| &i.username),
                    url: text(|i| &i.url),
                    kind: purpose.map(|p| p.kind.clone()).unwrap_or_default(),
                    agent: purpose.map(|p| p.agent.clone()).unwrap_or_default(),
                    origin: purpose.map(|p| p.origin.clone()).unwrap_or_default(),
                    purpose: purpose.map(|p| browser_protocol::tidy_purpose(&p.note)).unwrap_or_default(),
                    seconds_left: w.until.saturating_duration_since(now).as_secs(),
                }
            })
            .collect()
    }

    /// 依頼を認める。本人確認を通したときだけ、その項目 1 つ分の復号シェアをパソコンに返す。
    pub fn approve(&self, id: String) -> Result<(), MobileError> {
        let (pending, reply) = {
            let waiting = lock(&self.queue.waiting);
            let w = waiting.iter().find(|w| w.id == id).ok_or_else(|| failed(i18n::tr!("この依頼は期限が切れました。", "This request has expired.")))?;
            (Arc::clone(&w.pending), w.reply.clone())
        };
        // 本人確認が通らなければ、依頼は残す（もう一度試せる）。
        let share = pending.share(&platform()?, approve_reason(), &mut OsRng).map_err(sync_error)?;
        self.queue.take(&id);
        reply.try_send(Ok(share)).map_err(|_| failed(i18n::tr!("この依頼は期限が切れました。", "This request has expired.")))
    }

    /// 依頼を断る。
    pub fn deny(&self, id: String) {
        if let Some(w) = self.queue.take(&id) {
            let _ = w.reply.try_send(Err(Refusal::Denied));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hardware_security::KeyProtection;
    use p2p_transport::parse_pairing_code;
    use sync_engine::{distribute_vault_keys, run_dkg, Member, Network, Purpose, Request, Response};
    use vault_core::ItemInput;

    fn wait_for_request(phone: &SharedDevice) -> DecryptRequest {
        for _ in 0..200 {
            if let Some(request) = phone.pending().pop() {
                return request;
            }
            std::thread::sleep(Duration::from_millis(25));
        }
        panic!("no request arrived");
    }

    #[test]
    fn a_computer_opens_an_item_only_when_this_device_confirms() {
        let root = std::env::temp_dir().join(format!("nohack-shared-phone-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let phone = SharedDevice::new(root.join("phone").to_string_lossy().into_owned()).unwrap();
        assert!(!phone.exists());
        phone.start(true).unwrap();
        assert!(phone.exists());
        let info = parse_pairing_code(&phone.pairing_code().unwrap()).unwrap();
        assert!(info.guarded, "コードで、確認する端末であることが伝わる");

        // パソコン役: 前に人がいない端末。
        std::fs::create_dir_all(&root).unwrap();
        let computer_db = root.join("computer.db");
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let mut node = Node::new(Platform::default(), KeyProtection::DeviceOnly, &mut OsRng).unwrap();
        node.attach_store(Store::open(&computer_db).unwrap());
        let seed = *node.identity_seed();
        let computer = rt.block_on(P2pNode::spawn(node, &seed, Connectivity::DirectOnly)).unwrap();
        let roster = Roster {
            vault_id: "vault-phone".into(),
            key_epoch: 1,
            threshold: 2,
            members: vec![
                lock(&computer.node()).member(1),
                Member { device: info.device, participant: 2, transport_key: info.transport_key.clone(), guarded: info.guarded },
            ],
        };
        lock(&computer.node()).approve_roster(roster.clone()).unwrap();
        let mut network = computer.network_on(rt.handle().clone(), [info.addr.clone()]);

        // 構成の提案 → この端末で確認コードを確かめて承認 → 鍵の作成
        let book = vec![(computer.device_id(), addr_to_bytes(&computer.addr()))];
        let propose = Request::ProposeRoster { roster: roster.clone(), address_book: book };
        assert_eq!(network.call(&info.device, propose).unwrap(), Response::Accepted);
        assert_eq!(phone.proposal().unwrap().fingerprint, roster.fingerprint());
        phone.accept_proposal().unwrap();
        assert!(phone.status().approved && !phone.status().ready);
        let index_secret = {
            let node = computer.node();
            let mut me = lock(&node);
            run_dkg(&mut me, &roster, &mut network, 0, &mut OsRng).unwrap();
            distribute_vault_keys(&mut me, &mut network, &mut OsRng).unwrap().1
        };
        phone.tick();
        assert!(phone.status().ready);
        lock(&computer.node()).set_grant(&info.device, default_grant());

        // パソコンで項目を作る。この端末は、解錠すると取り込んで一覧に出せる。
        let mut computer_vault = SharedVault::new(Store::open(&computer_db).unwrap());
        computer_vault.unlock_with(index_secret);
        let ctx = lock(&computer.node()).vault_context().unwrap();
        assert_eq!(ctx.guarded_peers, vec![info.device]);
        let item = ItemInput {
            title: "GitHub".into(),
            username: "octo".into(),
            url: "https://github.com".into(),
            password: "hunter2".into(),
            notes: String::new(),
            totp: "JBSWY3DPEHPK3PXP".into(),
        };
        let id = computer_vault.add(&ctx, &item, &mut OsRng).unwrap();
        let computer_vault = Mutex::new(computer_vault);
        assert!(matches!(phone.list(), Err(MobileError::Locked)));
        phone.unlock().unwrap();
        assert_eq!(phone.tick(), 1);
        assert_eq!(phone.list().unwrap()[0].title, "GitHub");

        // パソコンが、AI のログインのために項目を開こうとする。
        let purpose = Purpose { kind: "agent_fill".into(), agent: "claude".into(), origin: "https://github.com".into(), note: "Issue に返信する".into() };
        let node = computer.node();
        let mut ask = || {
            let unwrap = |record: &RecordRef, envelope: &[u8], share: Vec<u8>| lock(&node).unwrap(record, envelope, &[share], &mut OsRng);
            lock(&computer_vault)
                .reveal_from(&ctx, &mut network, &unwrap, &id, &ctx.guarded_peers, Some(&purpose))
                .map(|s| (s.password.clone(), s.totp.clone()))
        };

        // 断ると開けない
        let denied = std::thread::scope(|scope| {
            let asking = scope.spawn(&mut ask);
            let request = wait_for_request(&phone);
            assert_eq!((request.title.as_str(), request.username.as_str()), ("GitHub", "octo"));
            assert_eq!((request.kind.as_str(), request.agent.as_str(), request.origin.as_str()), ("agent_fill", "claude", "https://github.com"));
            phone.deny(request.id);
            asking.join().unwrap()
        });
        assert_eq!(denied, Err(SyncError::NoPeerAgreed));
        assert!(phone.pending().is_empty());

        // 認めると、その項目だけ開く
        let opened = std::thread::scope(|scope| {
            let asking = scope.spawn(&mut ask);
            let request = wait_for_request(&phone);
            phone.approve(request.id.clone()).unwrap();
            assert!(phone.approve(request.id).is_err(), "同じ依頼は 2 回認められない");
            asking.join().unwrap()
        });
        assert_eq!(opened, Ok(("hunter2".to_string(), "JBSWY3DPEHPK3PXP".to_string())));

        // この端末でも、パソコンの協力で開ける
        assert_eq!(phone.reveal(id.clone()).unwrap().password, "hunter2");

        // アプリを開き直しても、続きから使える
        drop(phone);
        let phone = SharedDevice::new(root.join("phone").to_string_lossy().into_owned()).unwrap();
        assert!(phone.exists());
        phone.start(true).unwrap();
        assert!(phone.status().ready && !phone.status().unlocked);
        let _ = std::fs::remove_dir_all(&root);
    }
}
