//! パソコンの復旧断片を、このスマートフォンが預かる。
//!
//! パソコンは、復旧断片（2-of-3）のうちスマートフォンの分を、ふだんの問い合わせのついでに渡してくる
//! （`approval-link` の預け入れ）。ここは、受け取ったものをどこに置き、どう読み出すかを決める。
//! 利用者には何も見せず、何も控えさせない。
//!
//! 置き場所:
//! - OS の、端末間で暗号化されて同期される置き場所（iOS は iCloud キーチェーン、Android は画面ロックの
//!   ある端末の Block Store）が使えれば、そこに置く。スマートフォンを替えても、同じ Apple / Google の
//!   アカウントで入り直せば戻ってくる。
//! - 使えなければ（シミュレーター、署名していないビルド、画面ロックのない Android など）、端末の鍵で
//!   封印してこの端末の中に置く。後で使えるようになったら、同期される置き場所へ移す。
//! - 端末間で暗号化されない置き場所には置かない（預け入れは 2 個のことがあり、提供元から中身が
//!   見える場所に 2 個置くと、そこだけで復旧鍵がそろう）。
//!
//! 鍵（置き場所の中での名前）は、パソコンの Vault の識別子と番号。先頭に、このスマートフォンの
//! 接続鍵から作った短い札を付ける。同じアカウントの別のスマートフォン（替える前の端末）が
//! 「もう預かっていない」と言われて自分の分を消しても、新しい端末の分を巻き込まないため。
//! 新しい端末が前の端末の分を見つけられるように、同期される置き場所には目印（どのパソコンの、
//! どの Vault の、どの世代か。秘密は含まない）も置く。
//!
//! 暗号化済みのバックアップ（Vault のデータ）は、受け取ったままアプリの中のファイルに置く
//! （大きいので、キーチェーンや Block Store には入らない）。スマートフォンを替えると、これは
//! 付いてこない。
//!
//! 断片もバックアップも、記録（ログ）には出さない。

use std::path::{Path, PathBuf};

use recovery_engine::placement::ShareStore;
use zeroize::Zeroizing;

const META_FILE: &str = "recovery-guard.meta";
const BACKUP_FILE: &str = "recovery-guard.nhbackup";
const BACKUP_META_FILE: &str = "recovery-guard-backup.meta";
/// 同期される置き場所に置く目印の名前（断片の名前とは重ならない）。
const INDEX_KEY: &str = "nohackguardindex";
/// 1 回の預け入れで受け取る断片の上限（通信の約束の上限と同じ）。
pub(crate) const MAX_SLOTS: u8 = approval_link::MAX_SHARES as u8;
/// 断片 1 個の長さの上限。
const MAX_SHARE_CHARS: usize = 512;

/// 預かっているものの覚え書き。秘密は含まない。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct Meta {
    /// パソコンの識別子（接続鍵。16 進）。
    pub computer: String,
    pub vault_id: String,
    pub generation: u64,
    pub count: u8,
    /// 置き場所の中での名前。
    pub key: String,
    /// 同期される置き場所に置いたか（偽なら、この端末の中）。
    pub synced: bool,
    pub updated_ms: u64,
}

/// 預かっているバックアップの覚え書き。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct BackupMeta {
    pub computer: String,
    pub vault_id: String,
    pub hash: Vec<u8>,
    pub updated_ms: u64,
}

fn field<'a>(text: &'a str, name: &str) -> Option<&'a str> {
    text.lines().find_map(|l| l.strip_prefix(name)?.strip_prefix('='))
}

impl Meta {
    fn encode(&self) -> String {
        format!(
            "computer={}\nvault={}\ngeneration={}\ncount={}\nkey={}\nsynced={}\nupdated={}\n",
            self.computer, self.vault_id, self.generation, self.count, self.key, u8::from(self.synced), self.updated_ms
        )
    }

    fn decode(text: &str) -> Option<Self> {
        let meta = Self {
            computer: field(text, "computer")?.to_owned(),
            vault_id: field(text, "vault")?.to_owned(),
            generation: field(text, "generation")?.parse().ok()?,
            count: field(text, "count")?.parse().ok()?,
            key: field(text, "key")?.to_owned(),
            synced: field(text, "synced")? == "1",
            updated_ms: field(text, "updated").and_then(|v| v.parse().ok()).unwrap_or(0),
        };
        (valid_id(&meta.vault_id) && valid_key(&meta.key) && is_hex(&meta.computer) && (1..=MAX_SLOTS).contains(&meta.count)).then_some(meta)
    }
}

fn is_hex(s: &str) -> bool {
    !s.is_empty() && s.len() <= 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

/// Vault の識別子として受け付ける形（置き場所の名前に使うので、英数字だけ）。
fn valid_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= 40 && id.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn valid_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= 64 && key.bytes().all(|b| b.is_ascii_alphanumeric())
}

fn now_ms() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// 所有者だけが読み書きできるファイルとして、書き切ってから名前を付け替える。
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| std::io::Error::other("invalid file name"))?;
    let temp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    let _ = std::fs::remove_file(&temp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = options.open(&temp).and_then(|mut file| {
        file.write_all(bytes)?;
        file.sync_all()
    });
    let replaced = written.and_then(|()| std::fs::rename(&temp, path));
    if replaced.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    replaced
}

/// 預かり場所。`device` はこの端末の中（端末の鍵で封印）、`synced` は OS の同期される置き場所。
pub(crate) struct Guard<'a> {
    pub dir: &'a Path,
    pub device: &'a dyn ShareStore,
    pub synced: Option<&'a dyn ShareStore>,
}

/// 受け取った預け入れを保存できなかった。受け取りの返事はしない（次の問い合わせでやり直す）。
#[derive(Debug)]
pub(crate) struct StoreFailed;

impl Guard<'_> {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.join(name)
    }

    /// 断片を 2 個置いてよい、同期される置き場所（いま使えるときだけ）。
    fn cloud(&self) -> Option<&dyn ShareStore> {
        self.synced.filter(|s| s.is_available() && s.is_end_to_end_encrypted())
    }

    pub fn meta(&self) -> Option<Meta> {
        Meta::decode(&std::fs::read_to_string(self.path(META_FILE)).ok()?)
    }

    fn write_meta(&self, meta: &Meta) -> Result<(), StoreFailed> {
        write_private(&self.path(META_FILE), meta.encode().as_bytes()).map_err(|_| StoreFailed)
    }

    pub fn backup_meta(&self) -> Option<BackupMeta> {
        let text = std::fs::read_to_string(self.path(BACKUP_META_FILE)).ok()?;
        let meta = BackupMeta {
            computer: field(&text, "computer")?.to_owned(),
            vault_id: field(&text, "vault")?.to_owned(),
            hash: hex::decode(field(&text, "hash")?).ok()?,
            updated_ms: field(&text, "updated").and_then(|v| v.parse().ok()).unwrap_or(0),
        };
        // 覚え書きだけが残っていても、中身がなければ「持っていない」。
        (meta.hash.len() == 32 && self.path(BACKUP_FILE).is_file()).then_some(meta)
    }

    fn clear_slots(store: &dyn ShareStore, key: &str, from: u8) {
        for slot in from..MAX_SLOTS {
            let _ = store.remove(key, slot);
        }
    }

    /// 全部を書き、読み戻して確かめる。1 個でもだめなら偽（書きかけは消す）。
    fn put_all(store: &dyn ShareStore, key: &str, shares: &[Zeroizing<String>]) -> bool {
        let ok = shares.iter().enumerate().all(|(slot, share)| {
            store.put(key, slot as u8, share).is_ok() && matches!(store.get(key, slot as u8), Ok(Some(found)) if found.as_str() == share.as_str())
        });
        if !ok {
            Self::clear_slots(store, key, 0);
        }
        ok
    }

    fn index_of(meta: &Meta) -> String {
        Meta { synced: true, ..meta.clone() }.encode()
    }

    /// 預け入れを保存する。前に預かっていたもの（同じパソコンの前の世代も、別のパソコンのものも）は
    /// 残さない。保存できたときだけ Ok（呼び出し側は、そのあとで受け取りの返事をする）。
    ///
    /// `tag` は、このスマートフォンを見分ける短い札（英数字）。
    pub fn store(&self, computer: &str, tag: &str, vault_id: &str, generation: u64, shares: &[Zeroizing<String>]) -> Result<Meta, StoreFailed> {
        let sane = valid_id(vault_id)
            && valid_key(tag)
            && is_hex(computer)
            && !shares.is_empty()
            && shares.len() <= usize::from(MAX_SLOTS)
            && shares.iter().all(|s| !s.is_empty() && s.len() <= MAX_SHARE_CHARS);
        let key = format!("g{tag}{vault_id}");
        if !sane || !valid_key(&key) {
            return Err(StoreFailed);
        }
        let old = self.meta();
        let cloud = self.cloud();
        let synced = cloud.is_some_and(|c| Self::put_all(c, &key, shares));
        if !synced && !Self::put_all(self.device, &key, shares) {
            return Err(StoreFailed);
        }
        let meta = Meta { computer: computer.to_owned(), vault_id: vault_id.to_owned(), generation, count: shares.len() as u8, key: key.clone(), synced, updated_ms: now_ms() };
        self.write_meta(&meta)?;
        // ここから先は片付け。失敗しても、新しい預け入れは保存できている。
        let chosen: &dyn ShareStore = if synced { cloud.unwrap_or(self.device) } else { self.device };
        Self::clear_slots(chosen, &key, shares.len() as u8);
        if synced {
            Self::clear_slots(self.device, &key, 0);
        } else if let Some(other) = self.synced.filter(|s| s.is_available()) {
            Self::clear_slots(other, &key, 0);
        }
        if let Some(old) = old.filter(|old| old.key != key) {
            Self::clear_slots(self.device, &old.key, 0);
            if let Some(other) = self.synced.filter(|s| s.is_available()) {
                Self::clear_slots(other, &old.key, 0);
            }
        }
        if let (true, Some(c)) = (synced, cloud) {
            let _ = c.put(INDEX_KEY, 0, &Self::index_of(&meta));
        }
        Ok(meta)
    }

    /// `computer` から預かっていた断片とバックアップを捨てる（別のパソコンのものには触れない）。
    pub fn discard(&self, computer: &str) {
        if let Some(meta) = self.meta().filter(|m| m.computer == computer) {
            Self::clear_slots(self.device, &meta.key, 0);
            if let Some(other) = self.synced.filter(|s| s.is_available()) {
                Self::clear_slots(other, &meta.key, 0);
                // 目印は、自分の分を指しているときだけ消す。
                if matches!(other.get(INDEX_KEY, 0), Ok(Some(index)) if Meta::decode(&index).is_some_and(|i| i.key == meta.key)) {
                    let _ = other.remove(INDEX_KEY, 0);
                }
            }
            let _ = std::fs::remove_file(self.path(META_FILE));
        }
        if self.backup_meta().is_some_and(|b| b.computer == computer) || !self.path(BACKUP_META_FILE).exists() {
            self.drop_backup();
        }
    }

    fn drop_backup(&self) {
        let _ = std::fs::remove_file(self.path(BACKUP_META_FILE));
        let _ = std::fs::remove_file(self.path(BACKUP_FILE));
    }

    /// 預かっている断片（全部そろって読めたときだけ返す）。
    pub fn shares(&self, meta: &Meta) -> Option<Vec<Zeroizing<String>>> {
        let store: &dyn ShareStore = if meta.synced { self.synced.filter(|s| s.is_available())? } else { self.device };
        (0..meta.count).map(|slot| store.get(&meta.key, slot).ok().flatten()).collect()
    }

    /// 置き場所の手入れ。問い合わせのついでに、ときどき呼ぶ。
    ///
    /// - この端末の中に置いた断片を、同期される置き場所が使えるようになっていたら、そちらへ移す。
    /// - 同期される置き場所の目印がなくなっていたら、置き直す。
    pub fn tend(&self) {
        let (Some(mut meta), Some(cloud)) = (self.meta(), self.cloud()) else { return };
        if !meta.synced {
            let Some(shares) = self.shares(&meta) else { return };
            if !Self::put_all(cloud, &meta.key, &shares) {
                return;
            }
            meta.synced = true;
            if self.write_meta(&meta).is_err() {
                return;
            }
            Self::clear_slots(self.device, &meta.key, 0);
        }
        if !matches!(cloud.get(INDEX_KEY, 0), Ok(Some(index)) if Meta::decode(&index).is_some_and(|i| i.generation >= meta.generation)) {
            let _ = cloud.put(INDEX_KEY, 0, &Self::index_of(&meta));
        }
    }

    /// この端末に覚え書きがないとき、同期される置き場所に、前の端末が預かっていた断片があれば
    /// 引き継ぐ（スマートフォンを替えたとき）。バックアップは付いてこない。
    pub fn adopt(&self) -> Option<Meta> {
        if let Some(meta) = self.meta() {
            return Some(meta);
        }
        let cloud = self.cloud()?;
        let meta = Meta::decode(&cloud.get(INDEX_KEY, 0).ok().flatten()?)?;
        self.shares(&meta)?;
        self.write_meta(&meta).ok()?;
        Some(meta)
    }

    /// 受け取ったバックアップを保存する（暗号化済みのバイト列を、そのまま）。
    pub fn store_backup(&self, computer: &str, vault_id: &str, hash: &[u8; 32], bytes: &[u8]) -> Result<(), StoreFailed> {
        if !valid_id(vault_id) || !is_hex(computer) {
            return Err(StoreFailed);
        }
        // 先に覚え書きを消す。途中で止まっても、「中身と合わない覚え書き」が残らない。
        let _ = std::fs::remove_file(self.path(BACKUP_META_FILE));
        write_private(&self.path(BACKUP_FILE), bytes).map_err(|_| StoreFailed)?;
        let text = format!("computer={computer}\nvault={vault_id}\nhash={}\nupdated={}\n", hex::encode(hash), now_ms());
        write_private(&self.path(BACKUP_META_FILE), text.as_bytes()).map_err(|_| StoreFailed)
    }

    /// 預かっているバックアップ。覚え書きのハッシュと合うときだけ返す。
    pub fn backup(&self, meta: &BackupMeta) -> Option<Vec<u8>> {
        let bytes = std::fs::read(self.path(BACKUP_FILE)).ok()?;
        (approval_link::backup_hash(&bytes).as_slice() == meta.hash.as_slice()).then_some(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cloud_store::fake::FakeCloud;
    use crate::cloud_store::BlockStoreShareStore;
    use hardware_security::InsecureSoftwareKeys;
    use std::sync::atomic::Ordering;
    use vault_core::device_store::DeviceShareStore;

    fn dir(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("nohack-guard-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    fn shares(texts: &[&str]) -> Vec<Zeroizing<String>> {
        texts.iter().map(|t| Zeroizing::new((*t).to_owned())).collect()
    }

    fn texts(found: Option<Vec<Zeroizing<String>>>) -> Vec<String> {
        found.unwrap_or_default().iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn shares_go_to_the_synced_store_and_a_new_phone_picks_them_up() {
        let (old_dir, new_dir) = (dir("old"), dir("new"));
        let cloud = FakeCloud::new(true);
        let synced = BlockStoreShareStore(cloud.clone());
        let old_device = DeviceShareStore::new(InsecureSoftwareKeys::default(), &old_dir);
        let old = Guard { dir: &old_dir, device: &old_device, synced: Some(&synced) };
        let meta = old.store("aa", "p1", "vault1", 5, &shares(&["nhr1-a", "nhr1-b"])).unwrap();
        assert!(meta.synced && meta.count == 2);
        assert!(cloud.holds("nhr1-a") && cloud.holds("nhr1-b"));
        // 断片 2 個と、目印。この端末の中には置かない。
        assert_eq!(cloud.len(), 3);
        assert!(!old_dir.join("recovery-gp1vault1-0.bin").exists());

        // 新しい世代は 1 個。前の世代の 2 個目は残さない。
        let meta = old.store("aa", "p1", "vault1", 6, &shares(&["nhr1-c"])).unwrap();
        assert_eq!(texts(old.shares(&meta)), ["nhr1-c"]);
        assert!(!cloud.holds("nhr1-a") && !cloud.holds("nhr1-b"));
        assert_eq!(cloud.len(), 2);

        // 新しいスマートフォン（同じアカウント）。覚え書きはないが、目印から引き継げる。
        let new_device = DeviceShareStore::new(InsecureSoftwareKeys::default(), &new_dir);
        let new = Guard { dir: &new_dir, device: &new_device, synced: Some(&synced) };
        assert!(new.meta().is_none());
        let adopted = new.adopt().unwrap();
        assert_eq!((adopted.vault_id.as_str(), adopted.generation, adopted.computer.as_str()), ("vault1", 6, "aa"));
        assert_eq!(texts(new.shares(&adopted)), ["nhr1-c"]);

        // 新しい端末が次の預け入れを受け取ると、前の端末の分は片付く。
        let fresh = new.store("aa", "p2", "vault1", 7, &shares(&["nhr1-d"])).unwrap();
        assert!(!cloud.holds("nhr1-c") && cloud.holds("nhr1-d"));
        // 前の端末が「もう預かっていない」と言われて消すのは、自分の分だけ。
        old.discard("aa");
        assert!(old.meta().is_none());
        assert_eq!(texts(new.shares(&fresh)), ["nhr1-d"]);
        assert!(new.adopt().is_some());
        // 目印は新しい端末の分を指しているので、前の端末は消さない。
        assert_eq!(cloud.len(), 2);
        let _ = (std::fs::remove_dir_all(old_dir), std::fs::remove_dir_all(new_dir));
    }

    #[test]
    fn without_an_end_to_end_store_shares_stay_sealed_on_the_device_until_one_appears() {
        let dir = dir("device");
        // 画面ロックがない: 提供元から中身が見えるので、ここには預けない。
        let cloud = FakeCloud::new(false);
        let synced = BlockStoreShareStore(cloud.clone());
        let device = DeviceShareStore::new(InsecureSoftwareKeys::default(), &dir);
        let guard = Guard { dir: &dir, device: &device, synced: Some(&synced) };
        let meta = guard.store("aa", "p1", "vault1", 1, &shares(&["nhr1-a", "nhr1-b"])).unwrap();
        assert!(!meta.synced);
        assert_eq!(cloud.len(), 0);
        assert_eq!(texts(guard.shares(&meta)), ["nhr1-a", "nhr1-b"]);
        // 端末の中のファイルに、断片はそのままの形では入っていない。
        let raw = std::fs::read(dir.join("recovery-gp1vault1-0.bin")).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"nhr1-a"));
        guard.tend();
        assert!(!guard.meta().unwrap().synced);

        // 画面ロックを設定した: 次の手入れで移す。
        cloud.screen_lock.store(true, Ordering::SeqCst);
        guard.tend();
        let meta = guard.meta().unwrap();
        assert!(meta.synced);
        assert!(cloud.holds("nhr1-a") && cloud.holds("nhr1-b"));
        assert!(!dir.join("recovery-gp1vault1-0.bin").exists());
        assert_eq!(texts(guard.shares(&meta)), ["nhr1-a", "nhr1-b"]);

        // おかしな預け入れは保存しない。
        assert!(guard.store("aa", "p1", "../x", 2, &shares(&["s"])).is_err());
        assert!(guard.store("aa", "p1", "vault1", 2, &[]).is_err());
        assert!(guard.store("aa", "p1", "vault1", 2, &shares(&["1", "2", "3", "4", "5"])).is_err());
        assert_eq!(guard.meta().unwrap().generation, 1);

        // 別のパソコンのものは捨てない。同じパソコンなら、断片もバックアップも捨てる。
        guard.store_backup("aa", "vault1", &approval_link::backup_hash(b"backup"), b"backup").unwrap();
        guard.discard("bb");
        assert!(guard.meta().is_some() && guard.backup_meta().is_some());
        assert_eq!(guard.backup(&guard.backup_meta().unwrap()).as_deref(), Some(b"backup".as_slice()));
        guard.discard("aa");
        assert!(guard.meta().is_none() && guard.backup_meta().is_none());
        assert_eq!(cloud.len(), 0);
        let _ = std::fs::remove_dir_all(dir);
    }
}
