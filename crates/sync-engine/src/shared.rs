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

use rand_core::{CryptoRng, RngCore};
use storage::{RecordRow, Store};
use threshold::Scalar;
use vault_core::records::{self, RecordKeys, SCHEMA_SECRET};
use vault_core::{ItemInput, ItemSecret, ItemSummary};
use zeroize::Zeroizing;

use crate::{
    expect, request_decryption_share, DeviceId, HardwareKeyProvider, Network, Node, RecordRef, Request, Response,
    SyncError, VaultContext, MAX_ROWS_PER_REQUEST,
};

fn vault_error(e: vault_core::VaultError) -> SyncError {
    SyncError::Vault(e.to_string())
}

fn storage_error(e: storage::StorageError) -> SyncError {
    SyncError::Vault(e.to_string())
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
}

impl SharedVault {
    pub fn new(store: Store) -> Self {
        Self { store, index_secret: None }
    }

    pub fn is_unlocked(&self) -> bool {
        self.index_secret.is_some()
    }

    /// 解錠する。端末の本人確認が設定されていれば、ここで確認画面が出る。
    pub fn unlock<P: HardwareKeyProvider>(&mut self, node: &Node<P>, reason: &str) -> Result<(), SyncError> {
        self.index_secret = Some(node.open_index_secret(reason)?);
        Ok(())
    }

    pub fn lock(&mut self) {
        self.index_secret = None;
    }

    fn index_secret(&self) -> Result<&Scalar, SyncError> {
        self.index_secret.as_deref().ok_or(SyncError::Locked)
    }

    fn context<P: HardwareKeyProvider>(node: &Node<P>) -> Result<VaultContext, SyncError> {
        node.vault_context().ok_or(SyncError::NotReady)
    }

    fn live_row(&self, id: &str) -> Result<RecordRow, SyncError> {
        self.store.record(id).map_err(storage_error)?.filter(|r| !r.deleted).ok_or(SyncError::NotFound)
    }

    /// 項目を追加する。他の端末がいなくてもできる。
    pub fn add<P: HardwareKeyProvider>(
        &self,
        node: &Node<P>,
        input: &ItemInput,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<String, SyncError> {
        self.index_secret()?;
        let ctx = Self::context(node)?;
        let id = records::new_id(rng);
        let row = records::seal(&keys(&ctx), &id, 1, ctx.key_epoch, input, rng).map_err(vault_error)?;
        self.store.put_record(&row).map_err(storage_error)?;
        Ok(id)
    }

    /// 項目を置き換える。版を 1 つ進める。
    pub fn update<P: HardwareKeyProvider>(
        &self,
        node: &Node<P>,
        id: &str,
        input: &ItemInput,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(), SyncError> {
        self.index_secret()?;
        let ctx = Self::context(node)?;
        let current = self.live_row(id)?;
        let row = records::seal(&keys(&ctx), id, current.version + 1, ctx.key_epoch, input, rng).map_err(vault_error)?;
        self.store.put_record(&row).map_err(storage_error)
    }

    /// 項目を削除する。削除の印を残し、同期で他の端末にも伝わる。
    pub fn delete(&self, id: &str) -> Result<(), SyncError> {
        self.index_secret()?;
        let row = self.live_row(id)?;
        let tombstone =
            RecordRow { version: row.version + 1, deleted: true, meta: Vec::new(), secret: Vec::new(), ..row };
        self.store.put_record(&tombstone).map_err(storage_error)
    }

    /// 一覧。端末単独で開ける。
    pub fn list<P: HardwareKeyProvider>(&self, node: &Node<P>) -> Result<Vec<ItemSummary>, SyncError> {
        let secret = self.index_secret()?;
        let ctx = Self::context(node)?;
        let mut items = Vec::new();
        for row in self.store.records(false).map_err(storage_error)? {
            items.push(records::open_summary(&keys(&ctx), &row, secret).map_err(vault_error)?);
        }
        items.sort_by_key(|item| item.title.to_lowercase());
        Ok(items)
    }

    /// パスワードとメモを開く。他の端末 1 台の協力が要る。応じる端末が見つかるまで順に頼む。
    pub fn reveal<P: HardwareKeyProvider>(
        &self,
        node: &Node<P>,
        network: &mut impl Network,
        id: &str,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<ItemSecret, SyncError> {
        self.index_secret()?;
        let ctx = Self::context(node)?;
        let row = self.live_row(id)?;
        let envelope = records::secret_envelope(&row).map_err(vault_error)?;
        let record = RecordRef { record_id: row.id.clone(), version: row.version, schema: SCHEMA_SECRET };
        for peer in &ctx.peers {
            let Ok(share) = request_decryption_share(network, peer, &record, &envelope) else { continue };
            // 壊れたシェアを返す端末がいても、次の端末で続ける。
            let Ok(dek) = node.unwrap(&record, &envelope, &[share], rng) else { continue };
            let dek = Zeroizing::new(dek);
            return records::open_secret(&keys(&ctx), &row, &dek).map_err(vault_error);
        }
        Err(SyncError::NoPeerAgreed)
    }

    /// 相手の端末から、自分より新しい項目を取り込む。取り込んだ件数を返す。
    ///
    /// 取り込む前に、その項目がこの Vault の一覧用の鍵で開けることを確かめる。
    /// 版が同じか古いものは取り込まない（巻き戻しを受け付けない）。
    pub fn pull<P: HardwareKeyProvider>(
        &self,
        node: &Node<P>,
        network: &mut impl Network,
        peer: &DeviceId,
    ) -> Result<usize, SyncError> {
        let secret = self.index_secret()?;
        let ctx = Self::context(node)?;
        let heads = expect(peer, network.call(peer, Request::SyncList)?, |r| match r {
            Response::SyncHeads(heads) => Some(heads),
            _ => None,
        })?;
        let mut wanted = Vec::new();
        for (id, version) in heads {
            let local = self.store.record(&id).map_err(storage_error)?.map_or(0, |r| r.version);
            if version > local {
                wanted.push(id);
            }
        }
        let mut imported = 0;
        for chunk in wanted.chunks(MAX_ROWS_PER_REQUEST) {
            let request = Request::SyncGet { ids: chunk.to_vec() };
            let rows = expect(peer, network.call(peer, request)?, |r| match r {
                Response::SyncRows(rows) => Some(rows),
                _ => None,
            })?;
            for row in rows {
                let row: RecordRow = row.into();
                let local = self.store.record(&row.id).map_err(storage_error)?.map_or(0, |r| r.version);
                let acceptable = chunk.contains(&row.id)
                    && row.version > local
                    && row.key_epoch == ctx.key_epoch
                    && (row.deleted || records::open_summary(&keys(&ctx), &row, secret).is_ok());
                if acceptable {
                    self.store.put_record(&row).map_err(storage_error)?;
                    imported += 1;
                }
            }
        }
        Ok(imported)
    }
}
