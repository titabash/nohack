//! 分散 Vault（複数端末で共有する Vault）。
//!
//! - 題名・ユーザー名・URL は「一覧用の鍵」で開く。この鍵は各端末が持ち、解錠すれば
//!   端末単独で一覧と検索ができる。
//! - パスワードとメモは閾値鍵で守る。開くには他の端末 1 台の協力が要り、その端末は
//!   自分の認可器で応じるかどうかを決める。
//! - 追加・更新は公開鍵だけでできるので、他の端末がいなくても保存できる。
//!
//! 単一端末を乗っ取られた場合、題名・ユーザー名・URL は読まれるが、パスワードは
//! 他の端末が応じた項目しか取り出せない。

use std::collections::{BTreeSet, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use rand_core::{CryptoRng, RngCore};
use storage::{RecordRow, Store};
use threshold::Scalar;
use vault_core::records::{self, RecordKeys, SCHEMA_SECRET};
use vault_core::{ItemInput, ItemSecret, ItemSummary};
use zeroize::Zeroizing;

use crate::{
    expect, request_decryption_share, row_rank, DeviceId, HardwareKeyProvider, Network, Node, Purpose, Rank, RecordRef,
    Refusal, Request, Response, SyncError, VaultContext, WireRow, MAX_ROWS_PER_REQUEST,
};

/// 自分の鍵断片と相手の復号シェアを合成する処理。`Node::unwrap` を呼ぶ形で渡す。
/// 通信の待ち時間に端末の状態を握り続けないよう、関数として受け取る。
pub type Unwrap<'a> = &'a dyn Fn(&RecordRef, &[u8], Vec<u8>) -> Result<Vec<u8>, SyncError>;

fn vault_error(e: vault_core::VaultError) -> SyncError {
    SyncError::Vault(e.to_string())
}

fn storage_error(e: storage::StorageError) -> SyncError {
    SyncError::Vault(e.to_string())
}

/// 版の上限。保存先は符号付き 64 ビットで持つので、それを超える版は扱わない。
const MAX_VERSION: u64 = i64::MAX as u64 - 1;

/// 次の版。上限に達していたら失敗する（あふれて小さい版に戻ることはない）。
fn next_version(current: u64) -> Result<u64, SyncError> {
    current.checked_add(1).filter(|v| *v <= MAX_VERSION).ok_or_else(|| SyncError::Vault("item version is out of range".into()))
}

fn keys(ctx: &VaultContext) -> RecordKeys<'_> {
    RecordKeys {
        vault_id: &ctx.vault_id,
        index_public: &ctx.index_public,
        threshold_public: &ctx.threshold_public,
        recovery_public: &ctx.recovery_public,
    }
}

pub struct SharedVault {
    store: Store,
    /// 解錠中だけ存在する一覧用の鍵。
    index_secret: Option<Zeroizing<Scalar>>,
    /// 施錠した回数。通信を待つ間に施錠されたことを、後から確かめるために使う。
    locks: u64,
    /// 項目が変わった回数（この端末での書き込みと、他の端末からの取り込み）。画面の一覧を
    /// 読み直すかどうかを決めるためだけに使う。保存はしない。
    changes: AtomicU64,
}

/// 相手の一覧の 1 件。`rank` は、古い版の相手からは得られない。
struct Head {
    id: String,
    version: u64,
    rank: Option<Rank>,
}

/// 見出しの一覧を何回まで続けて取るか。相手が続きを返し続けても、ここで止める。
const MAX_HEAD_PAGES: usize = 256;

/// 開こうとしている項目の控え。通信を待つ間は、Vault を握らずにこれだけを持つ。
struct RevealJob {
    row: RecordRow,
    envelope: Vec<u8>,
    record: RecordRef,
    locks: u64,
}

/// Vault を短く借りる手段。通信を待つ間は借りない。
///
/// `SharedVault` はそのまま使い、`Mutex<SharedVault>` は借りる間だけ握る。
trait Access {
    fn with<T>(&self, f: impl FnOnce(&SharedVault) -> T) -> T;
}

impl Access for SharedVault {
    fn with<T>(&self, f: impl FnOnce(&SharedVault) -> T) -> T {
        f(self)
    }
}

impl Access for Mutex<SharedVault> {
    fn with<T>(&self, f: impl FnOnce(&SharedVault) -> T) -> T {
        f(&self.lock().unwrap_or_else(|e| e.into_inner()))
    }
}

impl SharedVault {
    pub fn new(store: Store) -> Self {
        Self { store, index_secret: None, locks: 0, changes: AtomicU64::new(0) }
    }

    /// 項目が変わった回数。増えていたら、一覧を読み直す。
    pub fn changes(&self) -> u64 {
        self.changes.load(Ordering::Relaxed)
    }

    fn changed(&self, by: u64) {
        if by > 0 {
            self.changes.fetch_add(by, Ordering::Relaxed);
        }
    }

    pub fn is_unlocked(&self) -> bool {
        self.index_secret.is_some()
    }

    /// 解錠する。端末の本人確認が設定されていれば、ここで確認画面が出る。
    pub fn unlock<P: HardwareKeyProvider>(&mut self, node: &Node<P>, reason: &str) -> Result<(), SyncError> {
        self.index_secret = Some(node.open_index_secret(reason)?);
        Ok(())
    }

    /// 取り出し済みの一覧用の鍵で解錠する。
    pub fn unlock_with(&mut self, index_secret: Zeroizing<Scalar>) {
        self.index_secret = Some(index_secret);
    }

    /// 施錠する。通信を待っている最中の「開く」「取り込む」は、応答が届いても結果を捨てる
    /// （その後すぐに解錠し直しても同じ）。
    pub fn lock(&mut self) {
        self.index_secret = None;
        self.locks += 1;
    }

    fn index_secret(&self) -> Result<&Scalar, SyncError> {
        self.index_secret.as_deref().ok_or(SyncError::Locked)
    }

    /// 解錠中で、`locks` を控えた時から一度も施錠されていないこと。
    fn still_unlocked(&self, locks: u64) -> Result<&Scalar, SyncError> {
        if self.locks != locks {
            return Err(SyncError::Locked);
        }
        self.index_secret()
    }

    fn live_row(&self, id: &str) -> Result<RecordRow, SyncError> {
        self.store.record(id).map_err(storage_error)?.filter(|r| !r.deleted).ok_or(SyncError::NotFound)
    }

    /// 項目を追加する。他の端末がいなくてもできる。
    pub fn add(
        &self,
        ctx: &VaultContext,
        input: &ItemInput,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<String, SyncError> {
        self.index_secret()?;
        let id = records::new_id(rng);
        let row = records::seal(&keys(ctx), &id, 1, ctx.key_epoch, input, rng).map_err(vault_error)?;
        self.store.put_record(&row).map_err(storage_error)?;
        self.changed(1);
        Ok(id)
    }

    /// 項目を置き換える。版を 1 つ進める。
    pub fn update(
        &self,
        ctx: &VaultContext,
        id: &str,
        input: &ItemInput,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(), SyncError> {
        self.index_secret()?;
        let current = self.live_row(id)?;
        let version = next_version(current.version)?;
        let row = records::seal(&keys(ctx), id, version, ctx.key_epoch, input, rng).map_err(vault_error)?;
        self.store.put_record(&row).map_err(storage_error)?;
        self.changed(1);
        Ok(())
    }

    /// 項目を削除する。削除の印を残し、同期で他の端末にも伝わる。
    pub fn delete(&self, id: &str) -> Result<(), SyncError> {
        self.index_secret()?;
        let row = self.live_row(id)?;
        let tombstone =
            RecordRow { version: next_version(row.version)?, deleted: true, meta: Vec::new(), secret: Vec::new(), ..row };
        self.store.put_record(&tombstone).map_err(storage_error)?;
        self.changed(1);
        Ok(())
    }

    /// 一覧。端末単独で開ける。
    pub fn list(&self, ctx: &VaultContext) -> Result<Vec<ItemSummary>, SyncError> {
        let secret = self.index_secret()?;
        let mut items = Vec::new();
        for row in self.store.records(false).map_err(storage_error)? {
            // 読めない行が 1 つあっても、ほかの項目は出す。
            if let Ok(item) = records::open_summary(&keys(ctx), &row, secret) {
                items.push(item);
            }
        }
        items.sort_by_key(|item| item.title.to_lowercase());
        Ok(items)
    }

    /// パスワードとメモを開く。他の端末 1 台の協力が要る。応じる端末が見つかるまで順に頼む。
    pub fn reveal(
        &self,
        ctx: &VaultContext,
        network: &mut impl Network,
        unwrap: Unwrap<'_>,
        id: &str,
        purpose: Option<&Purpose>,
    ) -> Result<ItemSecret, SyncError> {
        self.reveal_from(ctx, network, unwrap, id, &ctx.peers, purpose)
    }

    /// `peers` のどれか 1 台の協力で開く。利用者の確認を求める端末だけに頼みたいときに使う。
    ///
    /// 呼び出しの間ずっと Vault を借りる。`Mutex` に入れた Vault を、相手の応答を待つ間は
    /// 握らずに開くには [`reveal_shared`] を使う。
    pub fn reveal_from(
        &self,
        ctx: &VaultContext,
        network: &mut impl Network,
        unwrap: Unwrap<'_>,
        id: &str,
        peers: &[DeviceId],
        purpose: Option<&Purpose>,
    ) -> Result<ItemSecret, SyncError> {
        reveal_via(self, ctx, network, unwrap, id, peers, purpose)
    }

    /// 相手の端末から、自分より新しい項目を取り込む。取り込んだ件数を返す。
    ///
    /// 取り込む前に、その項目がこの Vault の一覧用の鍵で開けることを確かめる。
    /// 版が古いものは取り込まない（巻き戻しを受け付けない）。上限を超える版も取り込まない
    /// （取り込むと、その項目を二度と更新できなくなる）。
    ///
    /// 版が同じで中身が違うとき（2 台が同時に同じ項目を変えた）は、全端末で同じ規則
    /// （[`crate::Rank`]）で残す行を決める。互いに取り込めば、どの順でも同じ行に落ち着く。
    /// 負けた側の変更は残らない。
    ///
    /// 応答が大きくなりすぎる分は相手が返さないので、足りない分を頼み直す。
    ///
    /// 呼び出しの間ずっと Vault を借りる。`Mutex` に入れた Vault を、相手の応答を待つ間は
    /// 握らずに取り込むには [`pull_shared`] を使う。
    pub fn pull(&self, ctx: &VaultContext, network: &mut impl Network, peer: &DeviceId) -> Result<usize, SyncError> {
        pull_via(self, ctx, network, peer)
    }

    /// 開く項目を控える（Vault を借りている間に行う）。
    fn prepare_reveal(&self, id: &str) -> Result<RevealJob, SyncError> {
        self.index_secret()?;
        let row = self.live_row(id)?;
        let envelope = records::secret_envelope(&row).map_err(vault_error)?;
        let record = RecordRef { record_id: row.id.clone(), version: row.version, schema: SCHEMA_SECRET };
        Ok(RevealJob { row, envelope, record, locks: self.locks })
    }

    /// 得た DEK で秘密を開く（Vault を借り直して行う）。
    ///
    /// 待っている間に施錠されていたら開かない。項目が消されていたら「見つからない」。
    /// 項目が別の版に変わっていたら None（呼び出し側が、新しい版で頼み直す）。
    fn finish_reveal(&self, ctx: &VaultContext, job: &RevealJob, dek: &[u8]) -> Result<Option<ItemSecret>, SyncError> {
        self.still_unlocked(job.locks)?;
        let current = self.live_row(&job.row.id)?;
        if current.version != job.row.version || current.secret != job.row.secret {
            return Ok(None);
        }
        records::open_secret(&keys(ctx), &job.row, dek).map(Some).map_err(vault_error)
    }

    /// 相手の一覧から、取り寄せる項目を選ぶ。
    fn wanted(&self, heads: &[Head]) -> Result<Vec<String>, SyncError> {
        self.index_secret()?;
        let mut wanted = BTreeSet::new();
        for head in heads.iter().filter(|h| (1..=MAX_VERSION).contains(&h.version)) {
            let local = self.store.record(&head.id).map_err(storage_error)?;
            let newer = match (&local, head.rank) {
                (None, _) => true,
                (Some(local), Some(rank)) => rank > row_rank(local),
                (Some(local), None) => head.version > local.version,
            };
            if newer {
                wanted.insert(head.id.clone());
            }
        }
        Ok(wanted.into_iter().collect())
    }

    /// 届いた行を確かめて取り込む。`asked` は、この相手に頼んだ項目。
    ///
    /// 手元の行とは、取り込む直前に比べ直す（頼んでから届くまでに、手元が変わっていることがある）。
    /// 待っている間に施錠されていたら取り込まない。
    fn import(&self, ctx: &VaultContext, locks: u64, asked: &[String], rows: Vec<WireRow>) -> Result<usize, SyncError> {
        let secret = self.still_unlocked(locks)?;
        let mut imported = 0;
        for row in rows {
            let row: RecordRow = row.into();
            let local = self.store.record(&row.id).map_err(storage_error)?;
            let acceptable = asked.contains(&row.id)
                && (1..=MAX_VERSION).contains(&row.version)
                && row.key_epoch == ctx.key_epoch
                && local.as_ref().is_none_or(|local| row_rank(&row) > row_rank(local))
                // 削除の印は中身を持たない。中身のある行は、この Vault の鍵で開けること。
                && if row.deleted {
                    row.meta.is_empty() && row.secret.is_empty()
                } else {
                    records::open_summary(&keys(ctx), &row, secret).is_ok()
                };
            if acceptable {
                self.store.put_record(&row).map_err(storage_error)?;
                imported += 1;
            }
        }
        self.changed(imported as u64);
        Ok(imported)
    }
}

/// `Mutex` に入れた Vault で、パスワードとメモを開く。
///
/// Vault を握るのは、項目を読むときと、結果を確かめるときだけ。相手の応答（相手の利用者の確認を
/// 含む。最大で分単位）を待つ間は握らないので、その間も一覧の表示や施錠ができる。
/// 待っている間に施錠されたら、応答が届いても開かずに `Locked` を返す。
pub fn reveal_shared(
    vault: &Mutex<SharedVault>,
    ctx: &VaultContext,
    network: &mut impl Network,
    unwrap: Unwrap<'_>,
    id: &str,
    peers: &[DeviceId],
    purpose: Option<&Purpose>,
) -> Result<ItemSecret, SyncError> {
    reveal_via(vault, ctx, network, unwrap, id, peers, purpose)
}

/// `Mutex` に入れた Vault に、相手の端末から新しい項目を取り込む（[`SharedVault::pull`] と同じ規則）。
///
/// Vault を握るのは、手元と比べるときと書き込むときだけ。相手の応答を待つ間は握らない。
/// 待っている間に施錠されたら、そこで取り込みをやめて `Locked` を返す。
pub fn pull_shared(
    vault: &Mutex<SharedVault>,
    ctx: &VaultContext,
    network: &mut impl Network,
    peer: &DeviceId,
) -> Result<usize, SyncError> {
    pull_via(vault, ctx, network, peer)
}

fn reveal_via(
    vault: &impl Access,
    ctx: &VaultContext,
    network: &mut impl Network,
    unwrap: Unwrap<'_>,
    id: &str,
    peers: &[DeviceId],
    purpose: Option<&Purpose>,
) -> Result<ItemSecret, SyncError> {
    // 待っている間に項目が別の版に変わったら、新しい版でもう 1 回だけ頼み直す。
    for _ in 0..2 {
        let job = vault.with(|v| v.prepare_reveal(id))?;
        let mut dek = None;
        for peer in peers {
            let Ok(share) = request_decryption_share(network, peer, &job.record, &job.envelope, purpose) else { continue };
            // 壊れたシェアを返す端末がいても、次の端末で続ける。
            let Ok(opened) = unwrap(&job.record, &job.envelope, share) else { continue };
            dek = Some(Zeroizing::new(opened));
            break;
        }
        let dek = dek.ok_or(SyncError::NoPeerAgreed)?;
        if let Some(secret) = vault.with(|v| v.finish_reveal(ctx, &job, &dek))? {
            return Ok(secret);
        }
    }
    Err(SyncError::Vault("item changed while it was being opened".into()))
}

/// 相手の一覧を取る。応答に入りきらない分は、続きを頼む。
fn fetch_heads(network: &mut impl Network, peer: &DeviceId) -> Result<Vec<Head>, SyncError> {
    let mut heads = Vec::new();
    let mut after: Option<String> = None;
    for _ in 0..MAX_HEAD_PAGES {
        match network.call(peer, Request::SyncHeads { after: after.clone() })? {
            Response::SyncPage { heads: page, more } => {
                let last = page.last().map(|h| h.id.clone());
                heads.extend(page.into_iter().map(|h| Head { rank: Some(h.rank()), id: h.id, version: h.version }));
                match last {
                    // 続きは、必ず前より後ろから頼む（同じ所を回り続けない）。
                    Some(last) if more && after.as_ref().is_none_or(|a| a < &last) => after = Some(last),
                    _ => break,
                }
            }
            // 古い版の相手はこの要求を知らない。版だけの一覧で続ける（同じ版の食い違いは直せない）。
            Response::Refused(Refusal::BadRequest) if after.is_none() => {
                let legacy = expect(peer, network.call(peer, Request::SyncList)?, |r| match r {
                    Response::SyncHeads(heads) => Some(heads),
                    _ => None,
                })?;
                return Ok(legacy.into_iter().map(|(id, version)| Head { id, version, rank: None }).collect());
            }
            other => return expect(peer, other, |_| None),
        }
    }
    Ok(heads)
}

fn pull_via(vault: &impl Access, ctx: &VaultContext, network: &mut impl Network, peer: &DeviceId) -> Result<usize, SyncError> {
    let locks = vault.with(|v| v.index_secret().map(|_| v.locks))?;
    let heads = fetch_heads(network, peer)?;
    let mut pending: VecDeque<String> = vault.with(|v| v.wanted(&heads))?.into();
    let mut imported = 0;
    while !pending.is_empty() {
        let asked: Vec<String> = pending.iter().take(MAX_ROWS_PER_REQUEST).cloned().collect();
        let rows = expect(peer, network.call(peer, Request::SyncGet { ids: asked.clone() })?, |r| match r {
            Response::SyncRows(rows) => Some(rows),
            _ => None,
        })?;
        // 相手は頼んだ順に、応答に入る分だけ返す。最後に返ってきた項目までは済んだものとし
        // （その間で返らなかった項目は、相手が持っていない）、残りを頼み直す。
        // 1 件も返らなければ、頼んだ分はあきらめる。どちらでも必ず前へ進む。
        let last = rows.iter().filter_map(|row| asked.iter().position(|id| id == &row.id)).max();
        pending.drain(..last.map_or(asked.len(), |i| i + 1));
        imported += vault.with(|v| v.import(ctx, locks, &asked, rows))?;
    }
    Ok(imported)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{encode, heads_page, rows_reply, WireRow, MAX_MESSAGE_BYTES, SYNC_REPLY_BUDGET};
    use rand_core::OsRng;
    use threshold::RistrettoPoint;

    /// 相手の端末の代わり。決めた項目をそのまま返す。新しい一覧の要求（`SyncHeads`）は知らない、
    /// 古い版の端末として振る舞う。
    struct Peer(Vec<WireRow>);

    impl Network for Peer {
        fn call(&mut self, _: &DeviceId, request: Request) -> Result<Response, SyncError> {
            Ok(match request {
                Request::SyncList => Response::SyncHeads(self.0.iter().map(|r| (r.id.clone(), r.version)).collect()),
                Request::SyncGet { ids } => Response::SyncRows(self.0.iter().filter(|r| ids.contains(&r.id)).cloned().collect()),
                _ => Response::Refused(crate::Refusal::BadRequest),
            })
        }
    }

    /// 同じ Vault を共有する端末 1 台分（一覧用の鍵は全員同じ）。
    struct Device {
        vault: Mutex<SharedVault>,
        path: std::path::PathBuf,
    }

    impl Drop for Device {
        fn drop(&mut self) {
            let _ = std::fs::remove_file(&self.path);
        }
    }

    impl Device {
        fn row(&self, id: &str) -> RecordRow {
            self.vault.lock().unwrap().store.record(id).unwrap().unwrap()
        }

        fn put(&self, row: &RecordRow) {
            self.vault.lock().unwrap().store.put_record(row).unwrap();
        }
    }

    fn devices(name: &str, n: usize) -> (VaultContext, Zeroizing<Scalar>, Vec<Device>) {
        let index_secret = Zeroizing::new(Scalar::random(&mut OsRng));
        let public = |s: &Scalar| RistrettoPoint::mul_base(s);
        let ctx = VaultContext {
            vault_id: "vault-1".into(),
            key_epoch: 1,
            threshold_public: public(&Scalar::random(&mut OsRng)),
            index_public: public(&index_secret),
            recovery_public: recovery_engine::RecoveryPublicKey(public(&Scalar::random(&mut OsRng))),
            peers: Vec::new(),
            guarded_peers: Vec::new(),
        };
        let devices = (0..n)
            .map(|i| {
                let path = std::env::temp_dir().join(format!("nohack-shared-{name}-{}-{i}.db", std::process::id()));
                let _ = std::fs::remove_file(&path);
                let mut vault = SharedVault::new(Store::open(&path).unwrap());
                vault.unlock_with(index_secret.clone());
                Device { vault: Mutex::new(vault), path }
            })
            .collect();
        (ctx, index_secret, devices)
    }

    fn input(title: &str, notes: &str) -> ItemInput {
        let mut input = ItemInput::default();
        input.title = title.into();
        input.notes = notes.into();
        input
    }

    const PEER: DeviceId = DeviceId([7; 32]);

    type Interrupt<'a> = Box<dyn FnMut(&Request) + 'a>;

    /// 相手の端末の代わり。相手の保存先から、実際の端末と同じ処理で応答を作る。
    struct Remote<'a> {
        store: Store,
        heads_budget: usize,
        rows_budget: usize,
        /// 応答を待つ間に、こちらの Vault が握られていないことを確かめる。
        watched: Option<&'a Mutex<SharedVault>>,
        /// 応答を返す直前に行う割り込み（待っている間に起きた出来事の代わり）。
        interrupt: Option<Interrupt<'a>>,
        requests: Vec<Request>,
        largest_reply: usize,
    }

    impl<'a> Remote<'a> {
        fn of(device: &Device) -> Self {
            Self {
                store: Store::open(&device.path).unwrap(),
                heads_budget: SYNC_REPLY_BUDGET,
                rows_budget: SYNC_REPLY_BUDGET,
                watched: None,
                interrupt: None,
                requests: Vec::new(),
                largest_reply: 0,
            }
        }
    }

    impl Network for Remote<'_> {
        fn call(&mut self, _: &DeviceId, request: Request) -> Result<Response, SyncError> {
            if let Some(vault) = self.watched {
                drop(vault.try_lock().expect("the vault is held across a network wait"));
            }
            if let Some(interrupt) = self.interrupt.as_mut() {
                interrupt(&request);
            }
            let response = match &request {
                Request::SyncHeads { after } => heads_page(&self.store, after.as_deref(), self.heads_budget)
                    .map(|(heads, more)| Response::SyncPage { heads, more }),
                Request::SyncGet { ids } => rows_reply(&self.store, ids, self.rows_budget).map(Response::SyncRows),
                Request::Decrypt { .. } => Ok(Response::DecryptionShare(vec![1])),
                _ => Err(Refusal::BadRequest),
            }
            .unwrap_or_else(Response::Refused);
            self.requests.push(request);
            self.largest_reply = self.largest_reply.max(encode(&response).len());
            Ok(response)
        }
    }

    fn pull(ctx: &VaultContext, to: &Device, from: &Device) -> usize {
        pull_shared(&to.vault, ctx, &mut Remote::of(from), &PEER).unwrap()
    }

    /// 2 台が同じ項目を同時に変える（どちらも版 2）。`change` が、それぞれの端末でする変更。
    /// 互いに取り込んだ後の行（2 台で同じ）と、変更直後のそれぞれの行を返す。
    fn concurrent(
        name: &str,
        a_first: bool,
        change: impl Fn(&VaultContext, &Device, &Device, &str),
    ) -> (RecordRow, RecordRow, RecordRow) {
        let (ctx, _, devices) = devices(name, 2);
        let (a, b) = (&devices[0], &devices[1]);
        let id = a.vault.lock().unwrap().add(&ctx, &input("github", "v1"), &mut OsRng).unwrap();
        assert_eq!(pull(&ctx, b, a), 1);
        change(&ctx, a, b, &id);
        let (row_a, row_b) = (a.row(&id), b.row(&id));
        assert_eq!((row_a.version, row_b.version), (2, 2));
        assert_ne!(row_a, row_b);

        let imported = if a_first { [pull(&ctx, a, b), pull(&ctx, b, a)] } else { [pull(&ctx, b, a), pull(&ctx, a, b)] };
        // 負けた側だけが 1 件取り込む。
        assert_eq!(imported.iter().sum::<usize>(), 1);
        assert_eq!(a.row(&id), b.row(&id), "both devices end with the same row");
        // 落ち着いた後は、何度取り込んでも変わらない。
        assert_eq!([pull(&ctx, a, b), pull(&ctx, b, a)], [0, 0]);
        (a.row(&id), row_a, row_b)
    }

    #[test]
    fn concurrent_edits_converge_to_the_same_row_in_either_sync_order() {
        let edit = |ctx: &VaultContext, device: &Device, id: &str, notes: &str, updated_at: u64| {
            device.vault.lock().unwrap().update(ctx, id, &input("github", notes), &mut OsRng).unwrap();
            device.put(&RecordRow { updated_at, ..device.row(id) });
        };
        for a_first in [true, false] {
            // 更新時刻が新しいほうが残る。
            let (winner, row_a, _) = concurrent("later", a_first, |ctx, a, b, id| {
                edit(ctx, a, id, "from a", 2_000);
                edit(ctx, b, id, "from b", 1_000);
            });
            assert_eq!(winner, row_a);
            let (winner, _, row_b) = concurrent("later-b", a_first, |ctx, a, b, id| {
                edit(ctx, a, id, "from a", 1_000);
                edit(ctx, b, id, "from b", 2_000);
            });
            assert_eq!(winner, row_b);

            // 時刻まで同じなら、暗号文のハッシュが大きいほうが残る（どちらの端末で比べても同じ結果）。
            let (winner, row_a, row_b) = concurrent("tie", a_first, |ctx, a, b, id| {
                edit(ctx, a, id, "from a", 1_000);
                edit(ctx, b, id, "from b", 1_000);
            });
            let larger = if row_rank(&row_a) > row_rank(&row_b) { row_a } else { row_b };
            assert_eq!(winner, larger);
        }
    }

    #[test]
    fn a_delete_and_an_edit_at_the_same_time_keep_the_edit_on_every_device() {
        for a_first in [true, false] {
            // 削除のほうが後でも、編集した中身が残る（削除で黙って失われない）。
            let (winner, _, row_b) = concurrent("delete", a_first, |ctx, a, b, id| {
                a.vault.lock().unwrap().delete(id).unwrap();
                a.put(&RecordRow { updated_at: 9_000, ..a.row(id) });
                b.vault.lock().unwrap().update(ctx, id, &input("github", "edited"), &mut OsRng).unwrap();
            });
            assert!(!winner.deleted);
            assert_eq!(winner, row_b);
        }

        // 削除の後の版まで進んだ削除は、今までどおり伝わる。中身を持つ「削除の印」は受け付けない。
        let (ctx, _, devices) = devices("delete-later", 2);
        let (a, b) = (&devices[0], &devices[1]);
        let id = a.vault.lock().unwrap().add(&ctx, &input("github", "v1"), &mut OsRng).unwrap();
        assert_eq!(pull(&ctx, b, a), 1);
        let live = a.row(&id);
        a.put(&RecordRow { version: 2, deleted: true, ..live.clone() });
        assert_eq!(pull(&ctx, b, a), 0);
        a.vault.lock().unwrap().store.put_record(&live).unwrap();
        a.vault.lock().unwrap().delete(&id).unwrap();
        assert_eq!(pull(&ctx, b, a), 1);
        assert!(b.vault.lock().unwrap().list(&ctx).unwrap().is_empty());
    }

    #[test]
    fn the_vault_is_not_held_while_waiting_and_a_lock_during_the_wait_wins() {
        let (ctx, index_secret, devices) = devices("waits", 2);
        let (a, b) = (&devices[0], &devices[1]);
        let id = a.vault.lock().unwrap().add(&ctx, &input("github", "v1"), &mut OsRng).unwrap();

        // 取り込み: 相手の応答を待つ間、Vault は握られていない（一覧や施錠が待たされない）。
        let mut remote = Remote { watched: Some(&b.vault), ..Remote::of(a) };
        assert_eq!(pull_shared(&b.vault, &ctx, &mut remote, &PEER), Ok(1));
        assert_eq!(remote.requests.len(), 2);

        // 取り込み: 項目が届く前に施錠されたら、すぐ解錠し直しても、届いた項目は書き込まない。
        a.vault.lock().unwrap().update(&ctx, &id, &input("github", "v2"), &mut OsRng).unwrap();
        let relock = |request: &Request| {
            if matches!(request, Request::SyncGet { .. } | Request::Decrypt { .. }) {
                let mut vault = b.vault.lock().unwrap();
                vault.lock();
                vault.unlock_with(index_secret.clone());
            }
        };
        let mut remote = Remote { watched: Some(&b.vault), interrupt: Some(Box::new(relock)), ..Remote::of(a) };
        assert_eq!(pull_shared(&b.vault, &ctx, &mut remote, &PEER), Err(SyncError::Locked));
        assert_eq!(b.row(&id).version, 1);

        // 開く: 待つ間は握らず、待っている間に施錠されたら、応答が届いても開かない。
        let unwrapped = std::cell::Cell::new(0);
        let unwrap = |_: &RecordRef, _: &[u8], _: Vec<u8>| {
            unwrapped.set(unwrapped.get() + 1);
            Ok(vec![0u8; 32])
        };
        let peers = [PEER];
        assert_eq!(reveal_shared(&b.vault, &ctx, &mut remote, &unwrap, &id, &peers, None).err(), Some(SyncError::Locked));
        assert_eq!(unwrapped.get(), 1);
        drop(remote);

        // 開く: 待っている間に項目が消されたら「見つからない」。別の版に変わったら、新しい版で頼み直す。
        let update = |request: &Request| {
            if let Request::Decrypt { record, .. } = request {
                if record.version == 1 {
                    b.vault.lock().unwrap().update(&ctx, &id, &input("github", "changed"), &mut OsRng).unwrap();
                }
            }
        };
        let mut remote = Remote { watched: Some(&b.vault), interrupt: Some(Box::new(update)), ..Remote::of(a) };
        // 相手の代わりは本物のシェアを返さないので、最後は開けずに終わる。頼んだ版だけを確かめる。
        assert!(matches!(reveal_shared(&b.vault, &ctx, &mut remote, &unwrap, &id, &peers, None), Err(SyncError::Vault(_))));
        let asked: Vec<u64> = remote
            .requests
            .iter()
            .filter_map(|r| match r {
                Request::Decrypt { record, .. } => Some(record.version),
                _ => None,
            })
            .collect();
        assert_eq!(asked, [1, 2]);
        drop(remote);
        let delete = |request: &Request| {
            if matches!(request, Request::Decrypt { .. }) {
                b.vault.lock().unwrap().delete(&id).unwrap();
            }
        };
        let mut remote = Remote { interrupt: Some(Box::new(delete)), ..Remote::of(a) };
        assert_eq!(reveal_shared(&b.vault, &ctx, &mut remote, &unwrap, &id, &peers, None).err(), Some(SyncError::NotFound));
    }

    #[test]
    fn replies_stay_under_the_message_limit_and_the_rest_is_asked_for_again() {
        let (ctx, _, large) = devices("large", 2);
        let (a, b) = (&large[0], &large[1]);
        // 長いメモの項目。1 回の応答（200 件まで）にまとめると、通信の上限を超える。
        let notes = "n".repeat(150_000);
        for i in 0..6 {
            a.vault.lock().unwrap().add(&ctx, &input(&format!("item-{i}"), &notes), &mut OsRng).unwrap();
        }
        let all: Vec<WireRow> = a.vault.lock().unwrap().store.records(true).unwrap().into_iter().map(Into::into).collect();
        assert!(encode(&Response::SyncRows(all.clone())).len() > MAX_MESSAGE_BYTES);
        // 1 件だけで上限を超える項目は運べない。他の項目の同期は止めない。
        a.put(&RecordRow { id: "0-too-large".into(), version: 1, key_epoch: 1, deleted: false, meta: vec![255; 16], secret: vec![255; 700_000], updated_at: 0 });

        let mut remote = Remote::of(a);
        assert_eq!(pull_shared(&b.vault, &ctx, &mut remote, &PEER), Ok(6));
        assert!(remote.largest_reply <= MAX_MESSAGE_BYTES, "{}", remote.largest_reply);
        let gets = remote.requests.iter().filter(|r| matches!(r, Request::SyncGet { .. })).count();
        assert!(gets > 1, "the rows did not fit in one reply");
        assert_eq!(b.vault.lock().unwrap().list(&ctx).unwrap().len(), 6);
        assert_eq!(pull(&ctx, b, a), 0);

        // 一覧も、入りきらない分は続きを頼む。
        let (ctx, _, many) = devices("many", 2);
        let (a, b) = (&many[0], &many[1]);
        for i in 0..25 {
            a.vault.lock().unwrap().add(&ctx, &input(&format!("item-{i}"), ""), &mut OsRng).unwrap();
        }
        let mut remote = Remote { heads_budget: 400, rows_budget: 4_000, ..Remote::of(a) };
        assert_eq!(pull_shared(&b.vault, &ctx, &mut remote, &PEER), Ok(25));
        let pages = remote.requests.iter().filter(|r| matches!(r, Request::SyncHeads { .. })).count();
        assert!(pages > 2, "{pages}");
        assert_eq!(b.vault.lock().unwrap().list(&ctx).unwrap().len(), 25);

        // 続きを返し続ける相手や、頼んだものを返さない相手でも、止まらずに終わる。
        struct Stuck(usize);
        impl Network for Stuck {
            fn call(&mut self, _: &DeviceId, request: Request) -> Result<Response, SyncError> {
                self.0 += 1;
                let head = |id: &str| crate::SyncHead { id: id.into(), version: 1, deleted: false, updated_at: 0, digest: [0; 16] };
                Ok(match request {
                    Request::SyncHeads { .. } => Response::SyncPage { heads: vec![head("a"), head("b")], more: true },
                    _ => Response::SyncRows(Vec::new()),
                })
            }
        }
        let mut stuck = Stuck(0);
        assert_eq!(pull_shared(&b.vault, &ctx, &mut stuck, &PEER), Ok(0));
        assert!(stuck.0 <= 4, "{}", stuck.0);
    }

    #[test]
    fn a_version_beyond_the_limit_is_not_imported_and_never_overflows() {
        let path = std::env::temp_dir().join(format!("nohack-shared-version-{}.db", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let index_secret = Scalar::random(&mut OsRng);
        let public = |s: &Scalar| RistrettoPoint::mul_base(s);
        let ctx = VaultContext {
            vault_id: "vault-1".into(),
            key_epoch: 1,
            threshold_public: public(&Scalar::random(&mut OsRng)),
            index_public: public(&index_secret),
            recovery_public: recovery_engine::RecoveryPublicKey(public(&Scalar::random(&mut OsRng))),
            peers: Vec::new(),
            guarded_peers: Vec::new(),
        };
        let mut vault = SharedVault::new(Store::open(&path).unwrap());
        vault.unlock_with(Zeroizing::new(index_secret));
        let mut input = ItemInput::default();
        input.title = "github".into();
        let id = vault.add(&ctx, &input, &mut OsRng).unwrap();

        // 相手が、上限を超える版の「削除の印」を送ってくる。取り込めば、以後この項目は更新できなくなる。
        let tombstone = |version| WireRow { id: id.clone(), version, key_epoch: 1, deleted: true, meta: Vec::new(), secret: Vec::new(), updated_at: 0 };
        let peer = DeviceId([7; 32]);
        for version in [u64::MAX, i64::MAX as u64] {
            assert_eq!(vault.pull(&ctx, &mut Peer(vec![tombstone(version)]), &peer), Ok(0));
        }
        assert_eq!(vault.list(&ctx).unwrap().len(), 1);
        vault.update(&ctx, &id, &input, &mut OsRng).unwrap();

        // 上限ちょうどの版は取り込めるが、その先の版は作らない（あふれて 0 に戻らない）。
        let row = vault.store.record(&id).unwrap().unwrap();
        vault.store.put_record(&RecordRow { version: MAX_VERSION, ..row }).unwrap();
        assert!(matches!(vault.update(&ctx, &id, &input, &mut OsRng), Err(SyncError::Vault(_))));
        assert!(matches!(vault.delete(&id), Err(SyncError::Vault(_))));
        assert_eq!(vault.store.record(&id).unwrap().unwrap().version, MAX_VERSION);
        let _ = std::fs::remove_file(&path);
    }
}
