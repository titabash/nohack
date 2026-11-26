//! Vault 本体（Standard モード: 端末 1 台で復号できる構成）。
//!
//! 鍵の構造:
//!
//! ```text
//! パスフレーズ ─Argon2id─┐
//!                        ├─ HKDF ─ 鍵 ─ 封印を開く ─ Vault 秘密鍵
//! Secure Enclave の鍵合意 ┘                              │
//!                                                        └─ 項目ごとの DEK の鍵包を開く ─ 項目
//! ```
//!
//! - Vault 秘密鍵は「この端末のハードウェア鍵」と「パスフレーズ」の両方がないと取り出せない。
//!   データベースのファイルだけを盗んでも、パスフレーズだけを知っていても開けない。
//! - 項目は題名など（meta）と秘密（secret）を別々の DEK で暗号化する。一覧や検索では
//!   meta だけを復号し、パスワードは表示やコピーを求められた項目だけ復号する。
//! - 各 DEK は Vault 公開鍵と復旧公開鍵の両方に包む。保存は公開鍵だけでできる。
//! - Advanced モードでは Vault 公開鍵を閾値公開鍵に差し替える。保存形式は同じ。
//!
//! Standard モードは単独で復号できる。ロック解除中に端末を乗っ取られれば全項目を読まれる。
//!
//! 未監査。実際の認証情報に使わないこと。

#![forbid(unsafe_code)]

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use argon2::{Algorithm, Argon2, Params, Version};
use crypto_core::{encoding, open_record, seal_record, Dek, RecordAad, Sealed, NONCE_LEN};
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use hardware_security::sealing::{open_on_device, seal_to_device, DeviceSealed};
use hardware_security::{HardwareError, HardwareKeyProvider, KeyHandle, KeyPurpose};
use rand_core::{CryptoRng, RngCore};
use recovery_engine::{reconstruct, wrap_dek, RecoveryError, RecoveryPublicKey, RecoverySecret, RecoveryShare};
use serde::{Deserialize, Serialize};
use storage::{RecordRow, StorageError, Store};
use threshold::tpke::{self, Ciphertext};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const FORMAT: u32 = 1;
const SCHEMA_META: u32 = 1;
const SCHEMA_SECRET: u32 = 2;
const MIN_PASSPHRASE_CHARS: usize = 8;
const RECOVERY_THRESHOLD: usize = 2;
const RECOVERY_SHARES: u8 = 3;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("vault is locked")]
    Locked,
    #[error("a vault already exists at this location")]
    AlreadyExists,
    #[error("no vault exists at this location")]
    NoVault,
    #[error("passphrase must be at least {MIN_PASSPHRASE_CHARS} characters")]
    WeakPassphrase,
    /// パスフレーズが違うのか端末が違うのかは区別できない。
    #[error("wrong passphrase, or this vault belongs to another device")]
    Unlock,
    #[error("item not found")]
    NotFound,
    #[error("vault data is corrupt: {0}")]
    Corrupt(&'static str),
    #[error(transparent)]
    Storage(#[from] StorageError),
    #[error(transparent)]
    Hardware(#[from] HardwareError),
    #[error(transparent)]
    Recovery(#[from] RecoveryError),
}

/// Argon2id のパラメータ。Vault ごとに保存するので、後から強くできる。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub memory_kib: u32,
    pub iterations: u32,
    pub parallelism: u32,
}

impl Default for KdfParams {
    fn default() -> Self {
        Self { memory_kib: 64 * 1024, iterations: 3, parallelism: 1 }
    }
}

/// 項目の入力。Drop 時に消す。
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct ItemInput {
    pub title: String,
    pub username: String,
    pub url: String,
    pub password: String,
    pub notes: String,
}

/// 一覧に出す情報。パスワードは含まない。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ItemSummary {
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub updated_at: u64,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct MetaPart {
    title: String,
    username: String,
    url: String,
}

/// 項目の秘密の部分。Drop 時に消す。
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ItemSecret {
    pub password: String,
    pub notes: String,
}

struct Header {
    vault_id: String,
    vault_public: RistrettoPoint,
    recovery_public: RecoveryPublicKey,
    kdf: KdfParams,
    salt: [u8; 16],
    device_key: KeyHandle,
    sealed_vault_key: DeviceSealed,
}

impl Header {
    /// 封印に結び付ける値。公開鍵の差し替えを解錠時に検出する。
    fn seal_aad(vault_id: &str, vault_public: &RistrettoPoint, recovery_public: &RecoveryPublicKey) -> Vec<u8> {
        encoding::concat(&[
            b"nohack/vault-header/v1",
            vault_id.as_bytes(),
            vault_public.compress().as_bytes(),
            recovery_public.0.compress().as_bytes(),
        ])
    }

    fn load(store: &Store) -> Result<Option<Self>, VaultError> {
        let Some(format) = store.header("format")? else { return Ok(None) };
        if format != FORMAT.to_le_bytes() {
            return Err(VaultError::Corrupt("unsupported format version"));
        }
        let get = |key: &'static str| -> Result<Vec<u8>, VaultError> {
            store.header(key)?.ok_or(VaultError::Corrupt("missing header field"))
        };
        let point = |bytes: Vec<u8>| -> Result<RistrettoPoint, VaultError> {
            CompressedRistretto::from_slice(&bytes)
                .ok()
                .and_then(|c| c.decompress())
                .ok_or(VaultError::Corrupt("invalid public key"))
        };
        let kdf_bytes = get("kdf")?;
        if kdf_bytes.len() != 28 {
            return Err(VaultError::Corrupt("invalid kdf parameters"));
        }
        let word = |i: usize| u32::from_le_bytes(kdf_bytes[16 + 4 * i..20 + 4 * i].try_into().expect("4 bytes"));
        Ok(Some(Self {
            vault_id: String::from_utf8(get("vault_id")?).map_err(|_| VaultError::Corrupt("invalid vault id"))?,
            vault_public: point(get("vault_public")?)?,
            recovery_public: RecoveryPublicKey(point(get("recovery_public")?)?),
            kdf: KdfParams { memory_kib: word(0), iterations: word(1), parallelism: word(2) },
            salt: kdf_bytes[..16].try_into().expect("16 bytes"),
            device_key: KeyHandle::from_bytes(KeyPurpose::KeyAgreement, get("device_key")?),
            sealed_vault_key: DeviceSealed::from_bytes(&get("sealed_vault_key")?)
                .map_err(|_| VaultError::Corrupt("invalid sealed vault key"))?,
        }))
    }

    fn save(&self, store: &Store) -> Result<(), VaultError> {
        let mut kdf = self.salt.to_vec();
        for w in [self.kdf.memory_kib, self.kdf.iterations, self.kdf.parallelism] {
            kdf.extend_from_slice(&w.to_le_bytes());
        }
        store.set_header("format", &FORMAT.to_le_bytes())?;
        store.set_header("vault_id", self.vault_id.as_bytes())?;
        store.set_header("vault_public", self.vault_public.compress().as_bytes())?;
        store.set_header("recovery_public", self.recovery_public.0.compress().as_bytes())?;
        store.set_header("kdf", &kdf)?;
        store.set_header("device_key", self.device_key.as_bytes())?;
        store.set_header("sealed_vault_key", &self.sealed_vault_key.to_bytes())?;
        Ok(())
    }
}

fn stretch(passphrase: &str, salt: &[u8; 16], kdf: KdfParams) -> Result<Zeroizing<[u8; 32]>, VaultError> {
    let params = Params::new(kdf.memory_kib, kdf.iterations, kdf.parallelism, Some(32))
        .map_err(|_| VaultError::Corrupt("invalid kdf parameters"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(passphrase.as_bytes(), salt, out.as_mut())
        .map_err(|_| VaultError::Corrupt("key derivation failed"))?;
    Ok(out)
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn random_id(rng: &mut impl RngCore) -> String {
    let mut bytes = [0u8; 16];
    rng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

/// 暗号化した 1 部分（meta または secret）の保存形:
/// 通常用の鍵包、復旧用の鍵包、Nonce、暗号文。
struct SealedPart {
    normal: Ciphertext,
    recovery: Ciphertext,
    sealed: Sealed,
}

impl SealedPart {
    fn to_bytes(&self) -> Vec<u8> {
        let mut out = encoding::concat(&[&self.normal.to_bytes(), &self.recovery.to_bytes()]);
        out.extend_from_slice(&self.sealed.nonce);
        out.extend_from_slice(&self.sealed.ciphertext);
        out
    }

    fn from_bytes(mut bytes: &[u8]) -> Result<Self, VaultError> {
        const BAD: VaultError = VaultError::Corrupt("invalid record encoding");
        let take = |bytes: &mut &[u8]| -> Result<Vec<u8>, VaultError> {
            let (len, rest) = bytes.split_first_chunk::<8>().ok_or(BAD)?;
            let len = usize::try_from(u64::from_le_bytes(*len)).map_err(|_| BAD)?;
            if rest.len() < len {
                return Err(BAD);
            }
            let (item, rest) = rest.split_at(len);
            *bytes = rest;
            Ok(item.to_vec())
        };
        let normal = Ciphertext::from_bytes(&take(&mut bytes)?).map_err(|_| BAD)?;
        let recovery = Ciphertext::from_bytes(&take(&mut bytes)?).map_err(|_| BAD)?;
        let (nonce, ciphertext) = bytes.split_first_chunk::<NONCE_LEN>().ok_or(BAD)?;
        Ok(Self { normal, recovery, sealed: Sealed { nonce: *nonce, ciphertext: ciphertext.to_vec() } })
    }
}

/// 鍵包を開く手段。通常は Vault 秘密鍵、復旧時は復旧秘密鍵。
enum Opener<'a> {
    Vault(&'a Scalar),
    Recovery(&'a RecoverySecret),
}

struct Keys<'a> {
    vault_id: &'a str,
    vault_public: &'a RistrettoPoint,
    recovery_public: &'a RecoveryPublicKey,
}

impl Keys<'_> {
    fn aad(&self, record_id: &str, version: u64, key_epoch: u64, schema: u32) -> RecordAad {
        RecordAad { vault_id: self.vault_id.to_owned(), record_id: record_id.to_owned(), version, key_epoch, schema }
    }

    fn seal_part(&self, aad: &RecordAad, plaintext: &[u8], rng: &mut (impl RngCore + CryptoRng)) -> Result<Vec<u8>, VaultError> {
        const FAIL: VaultError = VaultError::Corrupt("encryption failed");
        let label = aad.encode();
        let dek = Dek::generate(rng);
        let part = SealedPart {
            normal: tpke::encrypt(self.vault_public, &label, dek.expose(), rng).map_err(|_| FAIL)?,
            recovery: wrap_dek(self.recovery_public, &label, dek.expose(), rng)?,
            sealed: seal_record(&dek, aad, plaintext, rng).map_err(|_| FAIL)?,
        };
        Ok(part.to_bytes())
    }

    fn open_part(aad: &RecordAad, bytes: &[u8], opener: &Opener<'_>) -> Result<Zeroizing<Vec<u8>>, VaultError> {
        const FAIL: VaultError = VaultError::Corrupt("record failed authentication");
        let part = SealedPart::from_bytes(bytes)?;
        let label = aad.encode();
        let dek = match opener {
            Opener::Vault(secret) => tpke::decrypt_with_secret(secret, &part.normal, &label).map_err(|_| FAIL)?,
            Opener::Recovery(secret) => secret.unwrap_dek(&part.recovery, &label).map_err(|_| FAIL)?,
        };
        let dek = Dek::from_slice(&dek).ok_or(FAIL)?;
        open_record(&dek, aad, &part.sealed).map_err(|_| FAIL)
    }

    /// 項目全体を新しい DEK で暗号化して保存形にする。
    fn seal_row(
        &self,
        id: &str,
        version: u64,
        key_epoch: u64,
        meta: &MetaPart,
        secret: &ItemSecret,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<RecordRow, VaultError> {
        const FAIL: VaultError = VaultError::Corrupt("serialization failed");
        let meta_json = Zeroizing::new(serde_json::to_vec(meta).map_err(|_| FAIL)?);
        let secret_json = Zeroizing::new(serde_json::to_vec(secret).map_err(|_| FAIL)?);
        Ok(RecordRow {
            id: id.to_owned(),
            version,
            key_epoch,
            deleted: false,
            meta: self.seal_part(&self.aad(id, version, key_epoch, SCHEMA_META), &meta_json, rng)?,
            secret: self.seal_part(&self.aad(id, version, key_epoch, SCHEMA_SECRET), &secret_json, rng)?,
            updated_at: now(),
        })
    }

    fn open_meta(&self, row: &RecordRow, opener: &Opener<'_>) -> Result<MetaPart, VaultError> {
        let plain = Self::open_part(&self.aad(&row.id, row.version, row.key_epoch, SCHEMA_META), &row.meta, opener)?;
        serde_json::from_slice(&plain).map_err(|_| VaultError::Corrupt("invalid item metadata"))
    }

    fn open_secret(&self, row: &RecordRow, opener: &Opener<'_>) -> Result<ItemSecret, VaultError> {
        let plain = Self::open_part(&self.aad(&row.id, row.version, row.key_epoch, SCHEMA_SECRET), &row.secret, opener)?;
        serde_json::from_slice(&plain).map_err(|_| VaultError::Corrupt("invalid item secret"))
    }
}

/// 解錠中だけ存在する Vault 秘密鍵。
#[derive(Zeroize, ZeroizeOnDrop)]
struct VaultSecret(Scalar);

pub struct Vault<P: HardwareKeyProvider> {
    store: Store,
    provider: P,
    header: Header,
    unlocked: Option<VaultSecret>,
}

/// 新しい Vault 鍵・端末鍵・復旧鍵を作り、ヘッダーと復旧断片を返す。
fn new_keys<P: HardwareKeyProvider>(
    provider: &P,
    vault_id: String,
    passphrase: &str,
    kdf: KdfParams,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(Header, VaultSecret, Vec<Zeroizing<String>>), VaultError> {
    if passphrase.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(VaultError::WeakPassphrase);
    }
    let secret = VaultSecret(Scalar::random(rng));
    let vault_public = RistrettoPoint::mul_base(&secret.0);
    let (recovery_secret, recovery_public) = RecoverySecret::generate(rng);
    let shares = recovery_secret
        .split(RECOVERY_THRESHOLD, RECOVERY_SHARES, rng)?
        .iter()
        .map(RecoveryShare::encode)
        .collect();
    drop(recovery_secret);

    let mut salt = [0u8; 16];
    rng.fill_bytes(&mut salt);
    let stretched = stretch(passphrase, &salt, kdf)?;
    let device_key = provider.generate(KeyPurpose::KeyAgreement)?;
    let sealed_vault_key = seal_to_device(
        provider,
        &device_key,
        stretched.as_slice(),
        &Header::seal_aad(&vault_id, &vault_public, &recovery_public),
        secret.0.as_bytes(),
        rng,
    )?;
    let header = Header { vault_id, vault_public, recovery_public, kdf, salt, device_key, sealed_vault_key };
    Ok((header, secret, shares))
}

impl<P: HardwareKeyProvider> Vault<P> {
    /// その場所に Vault があるか。
    pub fn exists(path: &Path) -> bool {
        path.exists() && Store::open(path).ok().and_then(|s| s.header("format").ok().flatten()).is_some()
    }

    /// 新しい Vault を作る。解錠済みの Vault と復旧断片（2-of-3）を返す。
    ///
    /// 復旧断片はここでしか得られない。利用者が控えたことを確かめてから先へ進むこと。
    pub fn create(
        path: &Path,
        provider: P,
        passphrase: &str,
        kdf: KdfParams,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(Self, Vec<Zeroizing<String>>), VaultError> {
        let store = Store::open(path)?;
        if store.header("format")?.is_some() {
            return Err(VaultError::AlreadyExists);
        }
        let (header, secret, shares) = new_keys(&provider, random_id(rng), passphrase, kdf, rng)?;
        store.transaction(|s| header.save(s))?;
        Ok((Self { store, provider, header, unlocked: Some(secret) }, shares))
    }

    /// 既存の Vault を施錠状態で開く。
    pub fn open(path: &Path, provider: P) -> Result<Self, VaultError> {
        if !path.exists() {
            return Err(VaultError::NoVault);
        }
        let store = Store::open(path)?;
        let header = Header::load(&store)?.ok_or(VaultError::NoVault)?;
        Ok(Self { store, provider, header, unlocked: None })
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    pub fn unlock(&mut self, passphrase: &str) -> Result<(), VaultError> {
        let h = &self.header;
        let stretched = stretch(passphrase, &h.salt, h.kdf)?;
        let aad = Header::seal_aad(&h.vault_id, &h.vault_public, &h.recovery_public);
        let bytes = open_on_device(&self.provider, &h.device_key, stretched.as_slice(), &aad, &h.sealed_vault_key)
            .map_err(|_| VaultError::Unlock)?;
        let bytes: [u8; 32] = bytes.as_slice().try_into().map_err(|_| VaultError::Unlock)?;
        let secret = Option::<Scalar>::from(Scalar::from_canonical_bytes(bytes)).ok_or(VaultError::Unlock)?;
        let secret = VaultSecret(secret);
        if RistrettoPoint::mul_base(&secret.0) != h.vault_public {
            return Err(VaultError::Corrupt("vault key does not match the stored public key"));
        }
        self.unlocked = Some(secret);
        Ok(())
    }

    /// 施錠する。Vault 秘密鍵をメモリから消す。
    pub fn lock(&mut self) {
        self.unlocked = None;
    }

    fn keys(&self) -> Keys<'_> {
        Keys {
            vault_id: &self.header.vault_id,
            vault_public: &self.header.vault_public,
            recovery_public: &self.header.recovery_public,
        }
    }

    fn secret(&self) -> Result<&Scalar, VaultError> {
        self.unlocked.as_ref().map(|s| &s.0).ok_or(VaultError::Locked)
    }

    fn live_row(&self, id: &str) -> Result<RecordRow, VaultError> {
        self.store.record(id)?.filter(|r| !r.deleted).ok_or(VaultError::NotFound)
    }

    /// 項目を追加する。
    pub fn add(&mut self, input: &ItemInput, rng: &mut (impl RngCore + CryptoRng)) -> Result<String, VaultError> {
        self.secret()?;
        let id = random_id(rng);
        let meta = MetaPart { title: input.title.clone(), username: input.username.clone(), url: input.url.clone() };
        let secret = ItemSecret { password: input.password.clone(), notes: input.notes.clone() };
        self.store.put_record(&self.keys().seal_row(&id, 1, 1, &meta, &secret, rng)?)?;
        Ok(id)
    }

    /// 項目を置き換える。版を 1 つ進め、新しい DEK で暗号化し直す。
    pub fn update(&mut self, id: &str, input: &ItemInput, rng: &mut (impl RngCore + CryptoRng)) -> Result<(), VaultError> {
        self.secret()?;
        let row = self.live_row(id)?;
        let meta = MetaPart { title: input.title.clone(), username: input.username.clone(), url: input.url.clone() };
        let secret = ItemSecret { password: input.password.clone(), notes: input.notes.clone() };
        self.store.put_record(&self.keys().seal_row(id, row.version + 1, row.key_epoch, &meta, &secret, rng)?)?;
        Ok(())
    }

    /// 項目を削除する。暗号文を消し、削除の印だけを残す。
    pub fn delete(&mut self, id: &str) -> Result<(), VaultError> {
        self.secret()?;
        let row = self.live_row(id)?;
        self.store.put_record(&RecordRow {
            version: row.version + 1,
            deleted: true,
            meta: Vec::new(),
            secret: Vec::new(),
            updated_at: now(),
            ..row
        })?;
        Ok(())
    }

    /// 一覧。題名など（meta）だけを復号し、パスワードには触れない。
    pub fn list(&self) -> Result<Vec<ItemSummary>, VaultError> {
        let opener = Opener::Vault(self.secret()?);
        let keys = self.keys();
        let mut items = Vec::new();
        for row in self.store.records(false)? {
            let meta = keys.open_meta(&row, &opener)?;
            items.push(ItemSummary {
                id: row.id,
                title: meta.title.clone(),
                username: meta.username.clone(),
                url: meta.url.clone(),
                updated_at: row.updated_at,
            });
        }
        items.sort_by_key(|item| item.title.to_lowercase());
        Ok(items)
    }

    /// 1 項目の秘密を復号する。
    pub fn reveal(&self, id: &str) -> Result<ItemSecret, VaultError> {
        let opener = Opener::Vault(self.secret()?);
        self.keys().open_secret(&self.live_row(id)?, &opener)
    }

    /// 復旧断片で Vault を復旧する（端末の紛失・交換、パスフレーズ忘れ）。
    ///
    /// 復旧秘密鍵を一時的に復元して全項目を開き、新しい Vault 鍵・端末鍵・復旧鍵の下で
    /// 暗号化し直す。古い復旧断片はこれ以降使えない。新しい復旧断片を返す。
    /// 途中で失敗した場合は何も書き換えない。
    pub fn recover(
        path: &Path,
        provider: P,
        shares: &[&str],
        new_passphrase: &str,
        kdf: KdfParams,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(Self, Vec<Zeroizing<String>>), VaultError> {
        if !path.exists() {
            return Err(VaultError::NoVault);
        }
        let store = Store::open(path)?;
        let old = Header::load(&store)?.ok_or(VaultError::NoVault)?;
        let decoded = shares.iter().map(|s| RecoveryShare::decode(s)).collect::<Result<Vec<_>, _>>()?;
        let recovery_secret = reconstruct(&decoded, RECOVERY_THRESHOLD, &old.recovery_public)?;

        let (header, secret, new_shares) = new_keys(&provider, old.vault_id.clone(), new_passphrase, kdf, rng)?;
        let old_keys = Keys { vault_id: &old.vault_id, vault_public: &old.vault_public, recovery_public: &old.recovery_public };
        let new_keys = Keys { vault_id: &header.vault_id, vault_public: &header.vault_public, recovery_public: &header.recovery_public };
        let opener = Opener::Recovery(&recovery_secret);
        store.transaction(|s| -> Result<(), VaultError> {
            for row in s.records(false)? {
                let meta = old_keys.open_meta(&row, &opener)?;
                let item_secret = old_keys.open_secret(&row, &opener)?;
                let mut rewritten = new_keys.seal_row(&row.id, row.version + 1, row.key_epoch + 1, &meta, &item_secret, rng)?;
                rewritten.updated_at = row.updated_at;
                s.put_record(&rewritten)?;
            }
            header.save(s)
        })?;
        Ok((Self { store, provider, header, unlocked: Some(secret) }, new_shares))
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use hardware_security::SecureEnclave;
    use rand_core::OsRng;
    use std::path::PathBuf;

    /// テスト用の軽いパラメータ。本番の既定値は `KdfParams::default()`。
    const FAST: KdfParams = KdfParams { memory_kib: 64, iterations: 1, parallelism: 1 };
    const PASS: &str = "correct horse battery";

    struct TempDir(PathBuf);

    impl TempDir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("nohack-vault-test-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn db(&self) -> PathBuf {
            self.0.join("vault.db")
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn se() -> Option<SecureEnclave> {
        let se = SecureEnclave::new().ok();
        if se.is_none() {
            eprintln!("Secure Enclave is not available here; skipping");
        }
        se
    }

    fn item(title: &str, password: &str) -> ItemInput {
        ItemInput {
            title: title.into(),
            username: "titabash".into(),
            url: format!("https://{title}.example"),
            password: password.into(),
            notes: "note".into(),
        }
    }

    #[test]
    fn create_add_lock_unlock_reveal() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("basic");
        let (mut vault, shares) = Vault::create(&dir.db(), provider, PASS, FAST, &mut OsRng).unwrap();
        assert_eq!(shares.len(), 3);
        let id = vault.add(&item("github", "hunter2"), &mut OsRng).unwrap();
        vault.add(&item("Bank", "p@ss"), &mut OsRng).unwrap();
        drop(vault);

        let mut vault = Vault::open(&dir.db(), se().unwrap()).unwrap();
        assert!(matches!(vault.list(), Err(VaultError::Locked)));
        assert!(matches!(vault.reveal(&id), Err(VaultError::Locked)));
        assert!(matches!(vault.add(&item("x", "y"), &mut OsRng), Err(VaultError::Locked)));
        assert!(matches!(vault.unlock("wrong passphrase"), Err(VaultError::Unlock)));
        vault.unlock(PASS).unwrap();
        let titles: Vec<_> = vault.list().unwrap().into_iter().map(|i| i.title).collect();
        assert_eq!(titles, ["Bank", "github"]);
        assert_eq!(vault.reveal(&id).unwrap().password, "hunter2");
        vault.lock();
        assert!(matches!(vault.reveal(&id), Err(VaultError::Locked)));
    }

    #[test]
    fn update_and_delete() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("update");
        let (mut vault, _) = Vault::create(&dir.db(), provider, PASS, FAST, &mut OsRng).unwrap();
        let id = vault.add(&item("github", "old"), &mut OsRng).unwrap();
        vault.update(&id, &item("github", "new"), &mut OsRng).unwrap();
        assert_eq!(vault.reveal(&id).unwrap().password, "new");
        vault.delete(&id).unwrap();
        assert!(vault.list().unwrap().is_empty());
        assert!(matches!(vault.reveal(&id), Err(VaultError::NotFound)));
        assert!(matches!(vault.update(&id, &item("a", "b"), &mut OsRng), Err(VaultError::NotFound)));
    }

    #[test]
    fn nothing_readable_is_written_to_disk() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("disk");
        let (mut vault, shares) = Vault::create(&dir.db(), provider, PASS, FAST, &mut OsRng).unwrap();
        vault.add(&item("needle-title", "needle-password"), &mut OsRng).unwrap();
        drop(vault);
        let mut haystack = Vec::new();
        for entry in std::fs::read_dir(&dir.0).unwrap() {
            haystack.extend(std::fs::read(entry.unwrap().path()).unwrap());
        }
        let contains = |needle: &[u8]| haystack.windows(needle.len()).any(|w| w == needle);
        for needle in ["needle-title", "needle-password", "titabash", "needle-title.example", PASS] {
            assert!(!contains(needle.as_bytes()), "{needle} was found on disk");
        }
        // 復旧断片も保存されない
        assert!(!contains(shares[0].as_bytes()));
    }

    #[test]
    fn records_cannot_be_swapped_or_rolled_back() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("swap");
        let (mut vault, _) = Vault::create(&dir.db(), provider, PASS, FAST, &mut OsRng).unwrap();
        let a = vault.add(&item("a", "password-a"), &mut OsRng).unwrap();
        let b = vault.add(&item("b", "password-b"), &mut OsRng).unwrap();
        let old_a = vault.store.record(&a).unwrap().unwrap();
        vault.update(&a, &item("a", "password-a2"), &mut OsRng).unwrap();

        // ファイルを書き換えられる攻撃者が、b の暗号文を a の行に置く
        let row_b = vault.store.record(&b).unwrap().unwrap();
        let current_a = vault.store.record(&a).unwrap().unwrap();
        vault.store.put_record(&RecordRow { secret: row_b.secret, ..current_a.clone() }).unwrap();
        assert!(matches!(vault.reveal(&a), Err(VaultError::Corrupt(_))));
        // 古い版の暗号文を今の版として置く
        vault.store.put_record(&RecordRow { secret: old_a.secret.clone(), ..current_a.clone() }).unwrap();
        assert!(matches!(vault.reveal(&a), Err(VaultError::Corrupt(_))));
        // meta と secret を入れ替える
        vault.store.put_record(&RecordRow { secret: current_a.meta.clone(), ..current_a }).unwrap();
        assert!(matches!(vault.reveal(&a), Err(VaultError::Corrupt(_))));
        // 行ごと古い版に戻すことは、この層だけでは検出できない（同期時に他の端末の状態と照合する）。
        vault.store.put_record(&old_a).unwrap();
        assert_eq!(vault.reveal(&a).unwrap().password, "password-a");
    }

    #[test]
    fn swapped_public_keys_are_detected_at_unlock() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("pubkey");
        let (vault, _) = Vault::create(&dir.db(), provider, PASS, FAST, &mut OsRng).unwrap();
        // 攻撃者が自分の復旧公開鍵に差し替える（以後の項目を自分でも開けるようにする狙い）
        let (_, attacker) = RecoverySecret::generate(&mut OsRng);
        vault.store.set_header("recovery_public", attacker.0.compress().as_bytes()).unwrap();
        drop(vault);
        let mut vault = Vault::open(&dir.db(), se().unwrap()).unwrap();
        assert!(matches!(vault.unlock(PASS), Err(VaultError::Unlock)));
    }

    #[test]
    fn recovery_restores_everything_and_retires_old_credentials() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("recover");
        let (mut vault, shares) = Vault::create(&dir.db(), provider, PASS, FAST, &mut OsRng).unwrap();
        let id = vault.add(&item("github", "hunter2"), &mut OsRng).unwrap();
        let deleted = vault.add(&item("old", "gone"), &mut OsRng).unwrap();
        vault.delete(&deleted).unwrap();
        drop(vault);

        // 断片 1 個では復旧できない。失敗しても元の Vault はそのまま使える。
        let one = Vault::recover(&dir.db(), se().unwrap(), &[&shares[0]], "new passphrase 1", FAST, &mut OsRng);
        assert!(matches!(one, Err(VaultError::Recovery(RecoveryError::NotEnoughShares { .. }))));
        let mut vault = Vault::open(&dir.db(), se().unwrap()).unwrap();
        vault.unlock(PASS).unwrap();
        drop(vault);

        // 端末の鍵もパスフレーズも使わず、断片 2 個だけで復旧する
        let (vault, new_shares) =
            Vault::recover(&dir.db(), se().unwrap(), &[&shares[0], &shares[2]], "new passphrase 1", FAST, &mut OsRng).unwrap();
        assert_eq!(vault.reveal(&id).unwrap().password, "hunter2");
        assert_eq!(vault.list().unwrap().len(), 1);
        drop(vault);

        let mut vault = Vault::open(&dir.db(), se().unwrap()).unwrap();
        assert!(matches!(vault.unlock(PASS), Err(VaultError::Unlock)));
        vault.unlock("new passphrase 1").unwrap();
        assert_eq!(vault.reveal(&id).unwrap().password, "hunter2");
        drop(vault);

        // 古い復旧断片はもう使えない。新しい断片は使える。
        let stale = Vault::recover(&dir.db(), se().unwrap(), &[&shares[0], &shares[1]], "new passphrase 2", FAST, &mut OsRng);
        assert!(matches!(stale, Err(VaultError::Recovery(RecoveryError::WrongKey))));
        assert!(Vault::recover(&dir.db(), se().unwrap(), &[&new_shares[1], &new_shares[2]], "new passphrase 2", FAST, &mut OsRng).is_ok());
    }

    #[test]
    fn creation_guards() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("guards");
        assert!(!Vault::<SecureEnclave>::exists(&dir.db()));
        assert!(matches!(Vault::open(&dir.db(), se().unwrap()), Err(VaultError::NoVault)));
        assert!(matches!(
            Vault::create(&dir.db(), se().unwrap(), "short", FAST, &mut OsRng),
            Err(VaultError::WeakPassphrase)
        ));
        Vault::create(&dir.db(), provider, PASS, FAST, &mut OsRng).unwrap();
        assert!(Vault::<SecureEnclave>::exists(&dir.db()));
        assert!(matches!(
            Vault::create(&dir.db(), se().unwrap(), PASS, FAST, &mut OsRng),
            Err(VaultError::AlreadyExists)
        ));
    }
}
