//! Vault のバックアップ（ファイル 1 個）。
//!
//! 中身は暗号化済みの項目と公開情報だけで、鍵は含まない。利用者自身のクラウドなど、
//! 信頼できない場所に置いてよい。端末を失ったときは、このファイルと復旧断片で復元する。
//!
//! 改ざん対策: 項目の暗号化は公開鍵だけでできるので、置き場所に書き込める人は、正しく
//! 暗号化された偽の項目を混ぜられる。これを防ぐため、復旧鍵から導いた鍵でファイル全体に
//! 認証コード（HMAC-SHA256）を付ける。復元時に、復旧断片を持つ本人だけが検証できる。
//!
//! 限界: 置き場所が古いバックアップを返してきた場合（巻き戻し）は検出できない。

use std::path::{Path, PathBuf};

use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use storage::RecordRow;

const MAGIC: &[u8] = b"NHBK1\n";
const MAC_LEN: usize = 32;
const EXTENSION: &str = "nhbackup";

/// バックアップの中身。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Body {
    pub format: u32,
    pub vault_id: String,
    pub vault_public: [u8; 32],
    pub recovery_public: [u8; 32],
    /// 作成時刻（UNIX 秒）。複数あるときに新しいものを選ぶのに使う。
    pub created_at: u64,
    pub records: Vec<Row>,
}

/// 暗号化済みの項目 1 件。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    pub id: String,
    pub version: u64,
    pub key_epoch: u64,
    pub deleted: bool,
    pub meta: Vec<u8>,
    pub secret: Vec<u8>,
    pub updated_at: u64,
}

impl From<RecordRow> for Row {
    fn from(r: RecordRow) -> Self {
        Self { id: r.id, version: r.version, key_epoch: r.key_epoch, deleted: r.deleted, meta: r.meta, secret: r.secret, updated_at: r.updated_at }
    }
}

impl From<Row> for RecordRow {
    fn from(r: Row) -> Self {
        Self { id: r.id, version: r.version, key_epoch: r.key_epoch, deleted: r.deleted, meta: r.meta, secret: r.secret, updated_at: r.updated_at }
    }
}

fn mac(auth_key: &[u8; 32], signed: &[u8]) -> Hmac<Sha256> {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(auth_key).expect("HMAC accepts any key length");
    mac.update(signed);
    mac
}

/// バックアップのバイト列を作る: 識別子、中身（CBOR）、認証コード。
pub fn encode(body: &Body, auth_key: &[u8; 32]) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    ciborium::into_writer(body, &mut out).expect("serialization to a Vec cannot fail");
    let tag = mac(auth_key, &out).finalize().into_bytes();
    out.extend_from_slice(&tag);
    out
}

fn split(bytes: &[u8]) -> Option<(&[u8], &[u8])> {
    if bytes.len() < MAGIC.len() + MAC_LEN || !bytes.starts_with(MAGIC) {
        return None;
    }
    Some(bytes.split_at(bytes.len() - MAC_LEN))
}

/// 認証コードを確かめずに中身を読む。どの復旧鍵で検証すべきかを知るためだけに使い、
/// ここで読んだ項目は信用しないこと。
pub fn parse(bytes: &[u8]) -> Option<Body> {
    let (signed, _) = split(bytes)?;
    ciborium::from_reader(&signed[MAGIC.len()..]).ok()
}

/// 認証コードを確かめてから中身を返す。
pub fn verify(bytes: &[u8], auth_key: &[u8; 32]) -> Option<Body> {
    let (signed, tag) = split(bytes)?;
    mac(auth_key, signed).verify_slice(tag).ok()?;
    ciborium::from_reader(&signed[MAGIC.len()..]).ok()
}

/// どの Vault の、いつのバックアップかを読む（認証コードは確かめない）。
pub fn peek(bytes: &[u8]) -> Option<(String, u64)> {
    parse(bytes).map(|b| (b.vault_id, b.created_at))
}

fn file_name(vault_id: &str) -> Option<String> {
    let safe = !vault_id.is_empty() && vault_id.len() <= 64 && vault_id.bytes().all(|b| b.is_ascii_alphanumeric());
    safe.then(|| format!("nohack-{vault_id}.{EXTENSION}"))
}

/// バックアップをフォルダに書き込む。書きかけのファイルを残さないよう、別名で書いてから置き換える。
pub fn write_to_dir(dir: &Path, vault_id: &str, bytes: &[u8]) -> std::io::Result<PathBuf> {
    let name = file_name(vault_id).ok_or_else(|| std::io::Error::other("invalid vault id"))?;
    std::fs::create_dir_all(dir)?;
    let path = dir.join(&name);
    let temp = dir.join(format!(".{name}.tmp"));
    std::fs::write(&temp, bytes)?;
    std::fs::rename(&temp, &path)?;
    Ok(path)
}

/// フォルダの中で最も新しいバックアップを探す。
pub fn newest_in_dir(dir: &Path) -> Option<(PathBuf, String)> {
    let mut best: Option<(u64, PathBuf, String)> = None;
    for entry in std::fs::read_dir(dir).ok()?.flatten() {
        let path = entry.path();
        if path.extension().and_then(|e| e.to_str()) != Some(EXTENSION) {
            continue;
        }
        let Some((vault_id, created_at)) = std::fs::read(&path).ok().and_then(|bytes| peek(&bytes)) else { continue };
        if best.as_ref().is_none_or(|(newest, ..)| created_at > *newest) {
            best = Some((created_at, path, vault_id));
        }
    }
    best.map(|(_, path, vault_id)| (path, vault_id))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn body(vault_id: &str, created_at: u64) -> Body {
        Body {
            format: 1,
            vault_id: vault_id.into(),
            vault_public: [1; 32],
            recovery_public: [2; 32],
            created_at,
            records: vec![Row { id: "a".into(), version: 1, key_epoch: 1, deleted: false, meta: vec![1, 2], secret: vec![3], updated_at: 5 }],
        }
    }

    #[test]
    fn authentication_covers_everything() {
        let key = [7u8; 32];
        let bytes = encode(&body("abc", 10), &key);
        assert_eq!(verify(&bytes, &key), Some(body("abc", 10)));
        assert_eq!(verify(&bytes, &[8u8; 32]), None);
        for i in 0..bytes.len() {
            let mut tampered = bytes.clone();
            tampered[i] ^= 1;
            assert_eq!(verify(&tampered, &key), None, "byte {i}");
        }
        assert_eq!(verify(&bytes[..bytes.len() - 1], &key), None);
        assert_eq!(verify(b"NHBK1\n", &key), None);
        assert_eq!(peek(&bytes), Some(("abc".into(), 10)));
    }

    #[test]
    fn folder_keeps_one_file_per_vault_and_finds_the_newest() {
        let dir = std::env::temp_dir().join(format!("nohack-backup-dir-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(newest_in_dir(&dir), None);
        let key = [7u8; 32];
        write_to_dir(&dir, "abc", &encode(&body("abc", 10), &key)).unwrap();
        write_to_dir(&dir, "abc", &encode(&body("abc", 20), &key)).unwrap();
        write_to_dir(&dir, "other", &encode(&body("other", 15), &key)).unwrap();
        std::fs::write(dir.join("notes.txt"), b"unrelated").unwrap();
        std::fs::write(dir.join("broken.nhbackup"), b"garbage").unwrap();
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 4, "no temporary files are left behind");
        let (path, vault_id) = newest_in_dir(&dir).unwrap();
        assert_eq!(vault_id, "abc");
        assert_eq!(peek(&std::fs::read(path).unwrap()), Some(("abc".into(), 20)));
        assert!(write_to_dir(&dir, "../escape", b"x").is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
