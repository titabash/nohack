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
        std::fs::write(&path, out).map_err(|_| failed("write"))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600));
        }
        Ok(())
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

        // ファイル名に使えない識別子は受け付けない
        assert!(store.put("../escape", 0, "x").is_err());
        store.remove("abc123", 0).unwrap();
        assert_eq!(store.get("abc123", 0).unwrap(), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
