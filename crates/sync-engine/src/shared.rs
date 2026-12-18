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
    expect, request_decryption_share, DeviceId, HardwareKeyProvider, Network, Node, Purpose, RecordRef, Request, Response,
    SyncError, VaultContext, MAX_ROWS_PER_REQUEST,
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

    /// 取り出し済みの一覧用の鍵で解錠する。
    pub fn unlock_with(&mut self, index_secret: Zeroizing<Scalar>) {
        self.index_secret = Some(index_secret);
    }

    pub fn lock(&mut self) {
        self.index_secret = None;
    }

    fn index_secret(&self) -> Result<&Scalar, SyncError> {
        self.index_secret.as_deref().ok_or(SyncError::Locked)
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
        self.store.put_record(&row).map_err(storage_error)
    }

    /// 項目を削除する。削除の印を残し、同期で他の端末にも伝わる。
    pub fn delete(&self, id: &str) -> Result<(), SyncError> {
        self.index_secret()?;
        let row = self.live_row(id)?;
        let tombstone =
            RecordRow { version: next_version(row.version)?, deleted: true, meta: Vec::new(), secret: Vec::new(), ..row };
        self.store.put_record(&tombstone).map_err(storage_error)
    }

    /// 一覧。端末単独で開ける。
    pub fn list(&self, ctx: &VaultContext) -> Result<Vec<ItemSummary>, SyncError> {
        let secret = self.index_secret()?;
        let mut items = Vec::new();
        for row in self.store.records(false).map_err(storage_error)? {
            items.push(records::open_summary(&keys(ctx), &row, secret).map_err(vault_error)?);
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
    pub fn reveal_from(
        &self,
        ctx: &VaultContext,
        network: &mut impl Network,
        unwrap: Unwrap<'_>,
        id: &str,
        peers: &[DeviceId],
        purpose: Option<&Purpose>,
    ) -> Result<ItemSecret, SyncError> {
        self.index_secret()?;
        let row = self.live_row(id)?;
        let envelope = records::secret_envelope(&row).map_err(vault_error)?;
        let record = RecordRef { record_id: row.id.clone(), version: row.version, schema: SCHEMA_SECRET };
        for peer in peers {
            let Ok(share) = request_decryption_share(network, peer, &record, &envelope, purpose) else { continue };
            // 壊れたシェアを返す端末がいても、次の端末で続ける。
            let Ok(dek) = unwrap(&record, &envelope, share) else { continue };
            let dek = Zeroizing::new(dek);
            return records::open_secret(&keys(ctx), &row, &dek).map_err(vault_error);
        }
        Err(SyncError::NoPeerAgreed)
    }

    /// 相手の端末から、自分より新しい項目を取り込む。取り込んだ件数を返す。
    ///
    /// 取り込む前に、その項目がこの Vault の一覧用の鍵で開けることを確かめる。
    /// 版が同じか古いものは取り込まない（巻き戻しを受け付けない）。上限を超える版も取り込まない
    /// （取り込むと、その項目を二度と更新できなくなる）。
    pub fn pull(&self, ctx: &VaultContext, network: &mut impl Network, peer: &DeviceId) -> Result<usize, SyncError> {
        let secret = self.index_secret()?;
        let heads = expect(peer, network.call(peer, Request::SyncList)?, |r| match r {
            Response::SyncHeads(heads) => Some(heads),
            _ => None,
        })?;
        let mut wanted = Vec::new();
        for (id, version) in heads {
            let local = self.store.record(&id).map_err(storage_error)?.map_or(0, |r| r.version);
            if version > local && version <= MAX_VERSION {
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
                    && row.version <= MAX_VERSION
                    && row.key_epoch == ctx.key_epoch
                    && (row.deleted || records::open_summary(&keys(ctx), &row, secret).is_ok());
                if acceptable {
                    self.store.put_record(&row).map_err(storage_error)?;
                    imported += 1;
                }
            }
        }
        Ok(imported)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::WireRow;
    use rand_core::OsRng;
    use threshold::RistrettoPoint;

    /// 相手の端末の代わり。決めた項目をそのまま返す。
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
