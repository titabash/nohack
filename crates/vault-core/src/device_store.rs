//! 復旧断片を端末の中に預ける置き場所。
//!
//! 断片は Secure Enclave の鍵宛てに封印してファイルに置く。ファイルを持ち出しても、
//! この端末でなければ開けない。本人確認は求めない（復旧の操作そのものが、もう 1 個の
//! 断片を必要とするため）。
//!
//! 端末を失えば、ここに預けた断片も失う。端末の外の置き場所と組み合わせて使う。

use std::path::{Path, PathBuf};

use hardware_security::sealing::{open_on_device, seal_to_device, DeviceSealed};
use hardware_security::{HardwareKeyProvider, KeyHandle, KeyProtection, KeyPurpose};
use rand_core::OsRng;
use recovery_engine::placement::{Provider, ShareStore, StoreError};
use zeroize::Zeroizing;

const AAD: &[u8] = b"nohack/recovery-share/device/v1";

pub struct DeviceShareStore<P: HardwareKeyProvider> {
    provider: P,
    dir: PathBuf,
}

impl<P: HardwareKeyProvider> DeviceShareStore<P> {
    /// `dir` は Vault のデータ置き場。
    pub fn new(provider: P, dir: &Path) -> Self {
        Self { provider, dir: dir.to_owned() }
    }

    fn path(&self, vault_id: &str, slot: u8) -> Option<PathBuf> {
        // ファイル名に使うので、想定した形の識別子だけを受け付ける。
        let safe = !vault_id.is_empty() && vault_id.len() <= 64 && vault_id.bytes().all(|b| b.is_ascii_alphanumeric());
        safe.then(|| self.dir.join(format!("recovery-{vault_id}-{slot}.bin")))
    }
}

/// ファイルを置き換える。所有者だけが読み書きできる別名のファイルに書き切ってから、名前を
/// 付け替える。途中でアプリが終了しても、前の中身か新しい中身のどちらかが残り、書きかけの
/// ファイルにはならない。ほかの利用者が読める権限のファイルが一瞬でもできることもない。
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let name = path.file_name().and_then(|n| n.to_str()).ok_or_else(|| std::io::Error::other("invalid file name"))?;
    let temp = path.with_file_name(format!(".{name}.{}.tmp", std::process::id()));
    // 前回の書きかけが残っていたら捨てる。必ず新しく作る（既にあるものや、リンクの先には書かない）。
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

fn failed(what: &str) -> StoreError {
    StoreError::Failed(what.to_owned())
}

impl<P: HardwareKeyProvider> ShareStore for DeviceShareStore<P> {
    fn label(&self) -> &str {
        "この端末"
    }

    fn provider(&self) -> Provider {
        Provider::Device
    }

    fn is_available(&self) -> bool {
        self.dir.is_dir()
    }

    fn put(&self, vault_id: &str, slot: u8, share: &str) -> Result<(), StoreError> {
        let path = self.path(vault_id, slot).ok_or_else(|| failed("invalid vault id"))?;
        let key = self
            .provider
            .generate(KeyPurpose::KeyAgreement, KeyProtection::DeviceOnly)
            .map_err(|_| failed("key generation"))?;
        let sealed = seal_to_device(&self.provider, &key, &[], AAD, share.as_bytes(), &mut OsRng)
            .map_err(|_| failed("sealing"))?;
        // 形式: 鍵への参照の長さ（2 バイト）、鍵への参照、封印したデータ。
        let handle = key.as_bytes();
        let mut out = (handle.len() as u16).to_le_bytes().to_vec();
        out.extend_from_slice(handle);
        out.extend_from_slice(&sealed.to_bytes());
        write_private(&path, &out).map_err(|_| failed("write"))
    }

    fn get(&self, vault_id: &str, slot: u8) -> Result<Option<Zeroizing<String>>, StoreError> {
        let Some(path) = self.path(vault_id, slot) else { return Ok(None) };
        let Ok(bytes) = std::fs::read(&path) else { return Ok(None) };
        let corrupt = || failed("corrupt file");
        let (len, rest) = bytes.split_first_chunk::<2>().ok_or_else(corrupt)?;
        let len = usize::from(u16::from_le_bytes(*len));
        if rest.len() < len {
            return Err(corrupt());
        }
        let (handle, sealed) = rest.split_at(len);
        let key = KeyHandle::from_bytes(KeyPurpose::KeyAgreement, handle.to_vec());
        let sealed = DeviceSealed::from_bytes(sealed).map_err(|_| corrupt())?;
        let plain = open_on_device(&self.provider, &key, &[], AAD, &sealed, "復旧断片の読み出し")
            .map_err(|_| failed("this share belongs to another device"))?;
        String::from_utf8(plain.to_vec()).map(|s| Some(Zeroizing::new(s))).map_err(|_| corrupt())
    }

    fn remove(&self, vault_id: &str, slot: u8) -> Result<(), StoreError> {
        if let Some(path) = self.path(vault_id, slot) {
            let _ = std::fs::remove_file(path);
        }
        Ok(())
    }
}

#[cfg(test)]
mod write_tests {
    use super::*;

    #[test]
    fn files_are_replaced_whole_and_stay_private() {
        let dir = std::env::temp_dir().join(format!("nohack-device-store-write-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("recovery-abc-0.bin");
        // 書けなかったときは、書きかけを残さない。
        assert!(write_private(&path, b"first").is_err());
        assert!(!dir.exists());

        std::fs::create_dir_all(&dir).unwrap();
        // 前回の書きかけ（中断の跡）が残っていても、その上には書かず、置き換えは成功する。
        let stale = dir.join(format!(".recovery-abc-0.bin.{}.tmp", std::process::id()));
        std::fs::write(&stale, b"half-written").unwrap();
        write_private(&path, b"first").unwrap();
        write_private(&path, b"second").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"second");
        let names: Vec<_> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name()).collect();
        assert_eq!(names, ["recovery-abc-0.bin"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(std::fs::metadata(&path).unwrap().permissions().mode() & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use hardware_security::SecureEnclave;

    #[test]
    fn share_round_trips_and_is_not_readable_on_disk() {
        let Ok(se) = SecureEnclave::new() else {
            eprintln!("Secure Enclave is not available here; skipping");
            return;
        };
        let dir = std::env::temp_dir().join(format!("nohack-device-store-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let store = DeviceShareStore::new(se, &dir);
        assert!(!store.is_available());
        std::fs::create_dir_all(&dir).unwrap();
        assert!(store.is_available());

        assert_eq!(store.get("abc123", 0).unwrap(), None);
        store.put("abc123", 0, "nhr1-1-secret-share").unwrap();
        assert_eq!(store.get("abc123", 0).unwrap().as_deref().map(String::as_str), Some("nhr1-1-secret-share"));
        assert_eq!(store.get("abc123", 1).unwrap(), None);
        assert_eq!(store.get("other", 0).unwrap(), None);

        let raw = std::fs::read(dir.join("recovery-abc123-0.bin")).unwrap();
        assert!(!raw.windows(6).any(|w| w == b"secret"));
        // 途中で切れたファイルは、黙って「無い」扱いにせずエラーにする
        std::fs::write(dir.join("recovery-abc123-0.bin"), &raw[..raw.len() / 2]).unwrap();
        assert!(store.get("abc123", 0).is_err());

        // 置き換えても、前の中身か新しい中身のどちらかが読める。書きかけの別名のファイルは残らない。
        store.put("abc123", 0, "nhr1-1-secret-share").unwrap();
        store.put("abc123", 0, "nhr1-1-newer-share").unwrap();
        assert_eq!(store.get("abc123", 0).unwrap().as_deref().map(String::as_str), Some("nhr1-1-newer-share"));
        let names: Vec<String> = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).collect();
        assert_eq!(names, ["recovery-abc123-0.bin"]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(dir.join("recovery-abc123-0.bin")).unwrap().permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }

        // ファイル名に使えない識別子は受け付けない
        assert!(store.put("../escape", 0, "x").is_err());
        store.remove("abc123", 0).unwrap();
        assert_eq!(store.get("abc123", 0).unwrap(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
