//! 暗号化済みデータの保存（SQLite）。
//!
//! この層は平文も鍵も扱わない。受け取るのは vault-core が暗号化したバイト列だけで、
//! 中身を解釈しない。ファイルを丸ごと盗まれても読めないことは項目単位の暗号化が保証する。
//! SQLCipher によるファイル全体の暗号化は追加の防御として後で検討する（設計書 §12）。

#![forbid(unsafe_code)]

use std::path::Path;

use rusqlite::{params, Connection, OptionalExtension};

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("database error: {0}")]
    Sqlite(#[from] rusqlite::Error),
    #[error("io error: {0}")]
    Io(#[from] std::io::Error),
    #[error("database was written by a newer version (schema {0})")]
    NewerSchema(i64),
}

const SCHEMA_VERSION: i64 = 1;

/// 1 項目の保存形。`meta` と `secret` はそれぞれ暗号化済み。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordRow {
    pub id: String,
    pub version: u64,
    pub key_epoch: u64,
    /// 削除済みの印（Tombstone）。同期で削除を伝えるために行は残す。
    pub deleted: bool,
    pub meta: Vec<u8>,
    pub secret: Vec<u8>,
    pub updated_at: u64,
}

pub struct Store {
    conn: Connection,
}

impl Store {
    /// ファイルを開く。なければ所有者だけが読み書きできる権限で作る。
    pub fn open(path: &Path) -> Result<Self, StorageError> {
        #[cfg(unix)]
        if !path.exists() {
            use std::os::unix::fs::OpenOptionsExt;
            std::fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(path)?;
        }
        Self::init(Connection::open(path)?)
    }

    pub fn open_in_memory() -> Result<Self, StorageError> {
        Self::init(Connection::open_in_memory()?)
    }

    fn init(conn: Connection) -> Result<Self, StorageError> {
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "synchronous", "FULL")?;
        // 削除した行の中身がファイルに残らないようにする
        conn.pragma_update(None, "secure_delete", "ON")?;
        let version: i64 = conn.query_row("PRAGMA user_version", [], |r| r.get(0))?;
        if version > SCHEMA_VERSION {
            return Err(StorageError::NewerSchema(version));
        }
        if version == 0 {
            conn.execute_batch(
                "BEGIN;
                 CREATE TABLE header (key TEXT PRIMARY KEY, value BLOB NOT NULL) STRICT;
                 CREATE TABLE records (
                     id TEXT PRIMARY KEY,
                     version INTEGER NOT NULL,
                     key_epoch INTEGER NOT NULL,
                     deleted INTEGER NOT NULL,
                     meta BLOB NOT NULL,
                     secret BLOB NOT NULL,
                     updated_at INTEGER NOT NULL
                 ) STRICT;
                 PRAGMA user_version = 1;
                 COMMIT;",
            )?;
        }
        Ok(Self { conn })
    }

    pub fn header(&self, key: &str) -> Result<Option<Vec<u8>>, StorageError> {
        Ok(self
            .conn
            .query_row("SELECT value FROM header WHERE key = ?1", [key], |r| r.get(0))
            .optional()?)
    }

    pub fn set_header(&self, key: &str, value: &[u8]) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO header (key, value) VALUES (?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    pub fn put_record(&self, row: &RecordRow) -> Result<(), StorageError> {
        self.conn.execute(
            "INSERT INTO records (id, version, key_epoch, deleted, meta, secret, updated_at)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
             ON CONFLICT(id) DO UPDATE SET version = excluded.version, key_epoch = excluded.key_epoch,
                 deleted = excluded.deleted, meta = excluded.meta, secret = excluded.secret,
                 updated_at = excluded.updated_at",
            params![row.id, row.version as i64, row.key_epoch as i64, row.deleted, row.meta, row.secret, row.updated_at as i64],
        )?;
        Ok(())
    }

    fn row(r: &rusqlite::Row<'_>) -> rusqlite::Result<RecordRow> {
        Ok(RecordRow {
            id: r.get(0)?,
            version: r.get::<_, i64>(1)? as u64,
            key_epoch: r.get::<_, i64>(2)? as u64,
            deleted: r.get(3)?,
            meta: r.get(4)?,
            secret: r.get(5)?,
            updated_at: r.get::<_, i64>(6)? as u64,
        })
    }

    const COLUMNS: &'static str = "id, version, key_epoch, deleted, meta, secret, updated_at";

    pub fn record(&self, id: &str) -> Result<Option<RecordRow>, StorageError> {
        Ok(self
            .conn
            .query_row(&format!("SELECT {} FROM records WHERE id = ?1", Self::COLUMNS), [id], Self::row)
            .optional()?)
    }

    /// 全項目。`include_deleted` が偽なら削除済みを除く。
    pub fn records(&self, include_deleted: bool) -> Result<Vec<RecordRow>, StorageError> {
        let mut stmt = self.conn.prepare(&format!(
            "SELECT {} FROM records WHERE deleted = 0 OR ?1 ORDER BY id",
            Self::COLUMNS
        ))?;
        let rows = stmt.query_map([include_deleted], Self::row)?.collect::<Result<_, _>>()?;
        Ok(rows)
    }

    /// `f` の中の書き込みをまとめて確定する。`f` が失敗したら全て取り消す。
    pub fn transaction<T, E: From<StorageError>>(&self, f: impl FnOnce(&Self) -> Result<T, E>) -> Result<T, E> {
        self.conn.execute_batch("BEGIN IMMEDIATE").map_err(StorageError::from)?;
        match f(self) {
            Ok(value) => {
                self.conn.execute_batch("COMMIT").map_err(StorageError::from)?;
                Ok(value)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(id: &str, deleted: bool) -> RecordRow {
        RecordRow { id: id.into(), version: 1, key_epoch: 1, deleted, meta: vec![1, 2], secret: vec![3], updated_at: 7 }
    }

    #[test]
    fn header_and_records_round_trip() {
        let store = Store::open_in_memory().unwrap();
        assert_eq!(store.header("k").unwrap(), None);
        store.set_header("k", b"v1").unwrap();
        store.set_header("k", b"v2").unwrap();
        assert_eq!(store.header("k").unwrap().as_deref(), Some(&b"v2"[..]));

        store.put_record(&row("a", false)).unwrap();
        store.put_record(&row("b", true)).unwrap();
        let mut updated = row("a", false);
        updated.version = 2;
        store.put_record(&updated).unwrap();
        assert_eq!(store.record("a").unwrap(), Some(updated));
        assert_eq!(store.records(false).unwrap().len(), 1);
        assert_eq!(store.records(true).unwrap().len(), 2);
    }

    #[test]
    fn failed_transaction_leaves_nothing_behind() {
        let store = Store::open_in_memory().unwrap();
        let res: Result<(), StorageError> = store.transaction(|s| {
            s.put_record(&row("a", false))?;
            Err(StorageError::NewerSchema(0))
        });
        assert!(res.is_err());
        assert!(store.records(true).unwrap().is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn file_is_private_and_reopens() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("nohack-storage-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("vault.db");
        Store::open(&path).unwrap().put_record(&row("a", false)).unwrap();
        assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(Store::open(&path).unwrap().records(false).unwrap().len(), 1);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
