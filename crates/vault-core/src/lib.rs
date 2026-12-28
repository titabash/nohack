//! Vault 本体（Standard モード: 端末 1 台で復号できる構成）。
//!
//! 鍵の構造:
//!
//! ```text
//! 本人確認（生体認証、または端末のパスワード）
//!        │ 通ったときだけ Secure Enclave が鍵合意に応じる
//!        ▼
//! Secure Enclave の鍵 ─ 封印を開く ─ Vault 秘密鍵 ─ 項目ごとの DEK の鍵包を開く ─ 項目
//! ```
//!
//! - アプリ独自のパスワードはない。解錠は端末の本人確認だけで行う（パスキーと同じ考え方）。
//!   本人確認の条件は鍵そのものに結び付いていて、Secure Enclave が強制する。
//! - Vault 秘密鍵はこの端末の Secure Enclave でしか取り出せない。データベースのファイルを
//!   盗んでも開けない。端末を失ったら復旧断片で復旧する。
//! - 項目は題名など（meta）と秘密（secret）を別々の DEK で暗号化する。一覧や検索では
//!   meta だけを復号し、パスワードは表示やコピーを求められた項目だけ復号する。
//! - 各 DEK は Vault 公開鍵と復旧公開鍵の両方に包む。保存は公開鍵だけでできる。
//! - Advanced モードでは Vault 公開鍵を閾値公開鍵に差し替える。保存形式は同じ。
//!
//! Standard モードは単独で復号できる。ロック解除中に端末を乗っ取られれば全項目を読まれる。
//!
//! 未監査。実際の認証情報に使わないこと。

#![forbid(unsafe_code)]

pub mod backup;
pub mod device_store;
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub mod keychain_store;
pub mod sync;
mod capsule;

use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};

use crypto_core::{encoding, open_record, seal_record, Dek, RecordAad, Sealed, NONCE_LEN};
use curve25519_dalek::ristretto::{CompressedRistretto, RistrettoPoint};
use curve25519_dalek::scalar::Scalar;
use hardware_security::sealing::{open_on_device, seal_to_device, DeviceSealed};
use hardware_security::{HardwareError, HardwareKeyProvider, KeyHandle, KeyProtection, KeyPurpose};
use rand_core::{CryptoRng, RngCore};
use recovery_engine::{reconstruct, wrap_dek, RecoveryError, RecoveryPublicKey, RecoverySecret, RecoveryShare};
use serde::{Deserialize, Serialize};
use storage::{RecordRow, StorageError, Store};
use threshold::tpke::{self, Ciphertext};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const FORMAT: u32 = 1;
const SCHEMA_META: u32 = 1;
const SCHEMA_SECRET: u32 = 2;
const RECOVERY_THRESHOLD: usize = 2;
const RECOVERY_SHARES: u8 = 3;

/// 項目の URL が、パスキーのサイト（rp_id）に当たるか。サブドメインは含める。
fn url_host_matches(url: &str, rp_id: &str) -> bool {
    let host = url.split("://").nth(1).unwrap_or(url).split(['/', ':', '?']).next().unwrap_or("").to_lowercase();
    !host.is_empty() && (host == rp_id || host.ends_with(&format!(".{rp_id}")))
}

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("vault is locked")]
    Locked,
    #[error("the site icon is not a small PNG")]
    InvalidIcon,
    #[error("a vault already exists at this location")]
    AlreadyExists,
    #[error("no vault exists at this location")]
    NoVault,
    /// 利用者が本人確認を取り消した、または本人確認に失敗した。
    #[error("user verification was cancelled or failed")]
    UserVerification,
    /// この端末の鍵では開けない（別の端末の Vault、またはデータの改ざん）。
    #[error("this vault cannot be opened on this device")]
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
    #[error(transparent)]
    Passkey(#[from] passkey::PasskeyError),
}

/// 項目の入力。Drop 時に消す。
#[derive(Clone, Default, Zeroize, ZeroizeOnDrop)]
pub struct ItemInput {
    pub title: String,
    pub username: String,
    pub url: String,
    pub password: String,
    pub notes: String,
    /// 確認コード（2FA）の秘密鍵、または otpauth:// の URI。なければ空。
    pub totp: String,
}

/// 一覧に出す情報。パスワードは含まない。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ItemSummary {
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: String,
    /// 確認コード（2FA）の秘密鍵があるか。一覧にコードのボタンを出すために持つ。
    pub has_totp: bool,
    /// パスキーを持つか。
    pub has_passkey: bool,
    /// サイトのアイコン（64×64 の PNG）。取れていなければ空。
    pub icon: Vec<u8>,
    pub updated_at: u64,
}

/// 項目のどこが読めないか。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Damage {
    /// 題名など（一覧に出す部分）が読めない。一覧に出せず、何の項目かも分からない。
    Meta,
    /// 題名は読めるが、秘密（パスワードなど）が読めない。
    Secret,
    /// いまは読めるが、復旧用の鍵包が壊れている。このままだと、復旧やバックアップからの
    /// 復元でこの項目だけ失われる。[`Vault::repair_recovery`] か、項目の保存し直しで直る。
    RecoveryOnly,
}

/// 読めなかった（または復旧に使えない）項目。画面で「N 件の項目を読めませんでした」と
/// 伝え、利用者が削除できるようにするために返す。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct DamagedItem {
    pub id: String,
    /// 題名。題名が読めた場合だけ入る。
    pub title: Option<String>,
    pub damage: Damage,
}

/// 一覧と、一覧に出せなかった項目。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ListReport {
    pub items: Vec<ItemSummary>,
    /// 題名などが読めず、一覧に出せなかった項目。空でなければ、その件数を利用者に伝えること。
    pub damaged: Vec<DamagedItem>,
}

#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
struct MetaPart {
    title: String,
    username: String,
    url: String,
    #[serde(default)]
    has_totp: bool,
    #[serde(default)]
    has_passkey: bool,
    /// サイトのアイコン（作り直した 64×64 の PNG）。題名などと一緒に暗号化する。
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    icon: Vec<u8>,
}

/// 項目に付けられるアイコンの大きさの上限（64×64 の PNG なら十分に収まる）。
pub const MAX_ICON_BYTES: usize = 32 * 1024;

/// 2 つの URL が同じサイト（ホスト名）か。
fn same_site(a: &str, b: &str) -> bool {
    fn host(url: &str) -> String {
        let rest = url.trim().split_once("://").map_or(url.trim(), |(_, r)| r);
        let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
        let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
        host.split(':').next().unwrap_or("").trim_start_matches("www.").to_ascii_lowercase()
    }
    let (a, b) = (host(a), host(b));
    !a.is_empty() && a == b
}

/// 項目の秘密の部分。Drop 時に消す。
#[derive(Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct ItemSecret {
    pub password: String,
    pub notes: String,
    /// 確認コード（2FA）の秘密鍵、または otpauth:// の URI。なければ空。以前の版で作った項目には無い。
    #[serde(default)]
    pub totp: String,
    /// この項目のパスキー（サイトとユーザーごとに 1 つ）。秘密鍵を含む。
    #[serde(default)]
    pub passkeys: Vec<passkey::Passkey>,
}

struct Header {
    vault_id: String,
    vault_public: RistrettoPoint,
    recovery_public: RecoveryPublicKey,
    device_key: KeyHandle,
    sealed_vault_key: DeviceSealed,
    /// 鍵の世代。端末を外すなどして Vault 鍵を作り直すたびに進む（[`sync`]）。
    key_epoch: u64,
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
        Ok(Some(Self {
            vault_id: String::from_utf8(get("vault_id")?).map_err(|_| VaultError::Corrupt("invalid vault id"))?,
            vault_public: point(get("vault_public")?)?,
            recovery_public: RecoveryPublicKey(point(get("recovery_public")?)?),
            device_key: KeyHandle::from_bytes(KeyPurpose::KeyAgreement, get("device_key")?),
            sealed_vault_key: DeviceSealed::from_bytes(&get("sealed_vault_key")?)
                .map_err(|_| VaultError::Corrupt("invalid sealed vault key"))?,
            // 以前の版が作った Vault には無い。
            key_epoch: match store.header("key_epoch")? {
                Some(bytes) => u64::from_le_bytes(bytes.try_into().map_err(|_| VaultError::Corrupt("invalid key epoch"))?),
                None => 1,
            },
        }))
    }

    fn save(&self, store: &Store) -> Result<(), VaultError> {
        store.set_header("format", &FORMAT.to_le_bytes())?;
        store.set_header("vault_id", self.vault_id.as_bytes())?;
        store.set_header("vault_public", self.vault_public.compress().as_bytes())?;
        store.set_header("recovery_public", self.recovery_public.0.compress().as_bytes())?;
        store.set_header("device_key", self.device_key.as_bytes())?;
        store.set_header("sealed_vault_key", &self.sealed_vault_key.to_bytes())?;
        store.set_header("key_epoch", &self.key_epoch.to_le_bytes())?;
        Ok(())
    }
}

/// 次の版。保存先は符号付き 64 ビットで持つので、その範囲を超える版は作らない
/// （あふれて小さい版に戻ることはない）。
fn next_version(current: u64) -> Result<u64, VaultError> {
    current.checked_add(1).filter(|v| *v < i64::MAX as u64).ok_or(VaultError::Corrupt("item version is out of range"))
}

/// 復旧断片の文字列から復旧秘密鍵を復元する。
///
/// 断片は利用者の入力と、預け先から集めたものが混ざって届く。空のもの（書き込みに失敗した
/// 預け先が返す）と読めないものは飛ばし、残りで復元を試みる。古い断片が混じっていてもよい。
/// どうしても復元できず、読めない断片があった場合は、書き写しの誤りとして伝える。
fn recovery_secret_from(shares: &[&str], expected: &RecoveryPublicKey) -> Result<RecoverySecret, RecoveryError> {
    let mut malformed = false;
    let mut decoded = Vec::new();
    for text in shares.iter().filter(|text| !text.trim().is_empty()) {
        // クラウドに断片を預けているときは、外側の鍵が添えてある。
        match RecoveryShare::decode(recovery_engine::assisted::split_outer(text).0) {
            Ok(share) => decoded.push(share),
            Err(_) => malformed = true,
        }
    }
    reconstruct(&decoded, RECOVERY_THRESHOLD, expected).map_err(|e| if malformed { RecoveryError::MalformedShare } else { e })
}

/// 項目 1 行を、別の鍵の下で暗号化し直す（復旧鍵の作り直し、復旧、バックアップからの復元）。
///
/// 開けない行は書き換えず、どこが読めないかを返す。呼び出し側は、その行を元のまま残して
/// 続ける。捨てないのは、暗号文が残っていれば、別の手段（その行を作ったときの鍵や、
/// 壊れる前のバックアップ）で開ける余地が残るため。行はそれぞれ独立に暗号化されているので、
/// 開けない行が残っていても、ほかの行や Vault 全体の整合には影響しない。
fn reseal_row(
    old: &Keys<'_>,
    new: &Keys<'_>,
    row: &RecordRow,
    opener: &Opener<'_>,
    key_epoch: u64,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Result<RecordRow, DamagedItem>, VaultError> {
    let (meta, secret) = match old.open_row(row, opener) {
        Ok(parts) => parts,
        Err(damaged) => return Ok(Err(damaged)),
    };
    // 版を進められない行（上限に達している）も、書き換えずに残して伝える。
    let Ok(version) = next_version(row.version) else {
        return Ok(Err(DamagedItem { id: row.id.clone(), title: Some(meta.title.clone()), damage: Damage::RecoveryOnly }));
    };
    let mut rewritten = new.seal_row(&row.id, version, key_epoch, &meta, &secret, rng)?;
    rewritten.updated_at = row.updated_at;
    Ok(Ok(rewritten))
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
    /// 共同復号など、別の手段で取り出した DEK。
    Dek(&'a [u8]),
}

struct Keys<'a> {
    vault_id: &'a str,
    /// 題名など（meta）の DEK を包む先。
    vault_public: &'a RistrettoPoint,
    /// 秘密（secret）の DEK を包む先。Standard モードでは `vault_public` と同じ、
    /// 分散モードでは閾値公開鍵。
    secret_public: &'a RistrettoPoint,
    recovery_public: &'a RecoveryPublicKey,
}

impl Keys<'_> {
    fn aad(&self, record_id: &str, version: u64, key_epoch: u64, schema: u32) -> RecordAad {
        RecordAad { vault_id: self.vault_id.to_owned(), record_id: record_id.to_owned(), version, key_epoch, schema }
    }

    fn seal_part(
        &self,
        to: &RistrettoPoint,
        aad: &RecordAad,
        plaintext: &[u8],
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Vec<u8>, VaultError> {
        const FAIL: VaultError = VaultError::Corrupt("encryption failed");
        let label = aad.encode();
        let dek = Dek::generate(rng);
        let part = SealedPart {
            normal: tpke::encrypt(to, &label, dek.expose(), rng).map_err(|_| FAIL)?,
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
            Opener::Dek(dek) => Zeroizing::new(dek.to_vec()),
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
            meta: self.seal_part(self.vault_public, &self.aad(id, version, key_epoch, SCHEMA_META), &meta_json, rng)?,
            secret: self.seal_part(self.secret_public, &self.aad(id, version, key_epoch, SCHEMA_SECRET), &secret_json, rng)?,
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

    /// 項目の両方の部分を開く。開けなければ、どこが読めないかを返す。
    ///
    /// 開けない理由は、その行のデータの破損だけ（鍵が合っていることは、呼び出す前に確かめてある）。
    /// 1 行の破損で全体を止めないために、エラーではなく値として返す。
    fn open_row(&self, row: &RecordRow, opener: &Opener<'_>) -> Result<(MetaPart, ItemSecret), DamagedItem> {
        let meta = self
            .open_meta(row, opener)
            .map_err(|_| DamagedItem { id: row.id.clone(), title: None, damage: Damage::Meta })?;
        match self.open_secret(row, opener) {
            Ok(secret) => Ok((meta, secret)),
            Err(_) => Err(DamagedItem { id: row.id.clone(), title: Some(meta.title.clone()), damage: Damage::Secret }),
        }
    }

    /// 復旧用の鍵包が、壊れておらず、この項目に結び付いているか。復旧秘密鍵なしで確かめられる
    /// （鍵包に付いている証明を検証する。鍵包のどのバイトが変わっても通らない）。
    ///
    /// 確かめられないこと: 鍵包の宛先が今の復旧公開鍵であること（証明は宛先を含まない）。
    /// 宛先は保存時に Vault のヘッダーから取り、ヘッダーの復旧公開鍵は解錠時に封印で確かめている。
    fn recovery_wraps_are_intact(&self, row: &RecordRow) -> bool {
        [(SCHEMA_META, &row.meta), (SCHEMA_SECRET, &row.secret)].into_iter().all(|(schema, bytes)| {
            let label = self.aad(&row.id, row.version, row.key_epoch, schema).encode();
            SealedPart::from_bytes(bytes).is_ok_and(|part| tpke::verify_ciphertext(&part.recovery, &label).is_ok())
        })
    }
}

/// 解錠中だけ存在する秘密。Vault 秘密鍵と、バックアップの認証に使う鍵。
#[derive(Zeroize, ZeroizeOnDrop)]
struct VaultSecret(Scalar, [u8; 32]);

/// 復旧・復元の結果: 解錠済みの Vault、新しい復旧断片、持ち越せなかった項目。
pub type Reopened<P> = (Vault<P>, Vec<Zeroizing<String>>, Vec<DamagedItem>);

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
    protection: KeyProtection,
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<(Header, VaultSecret, Vec<Zeroizing<String>>), VaultError> {
    let (recovery_secret, recovery_public) = RecoverySecret::generate(rng);
    let secret = VaultSecret(Scalar::random(rng), *recovery_secret.backup_auth_key());
    let vault_public = RistrettoPoint::mul_base(&secret.0);
    let shares = recovery_secret
        .split(RECOVERY_THRESHOLD, RECOVERY_SHARES, rng)?
        .iter()
        .map(RecoveryShare::encode)
        .collect();
    drop(recovery_secret);

    // 封印は公開鍵だけでできるので、ここでは本人確認を求めない。
    let device_key = provider.generate(KeyPurpose::KeyAgreement, protection)?;
    let sealed_vault_key = seal_to_device(
        provider,
        &device_key,
        &[],
        &Header::seal_aad(&vault_id, &vault_public, &recovery_public),
        // Vault 秘密鍵と、バックアップの認証鍵をまとめて封印する。
        &Zeroizing::new([secret.0.as_bytes().as_slice(), &secret.1].concat()),
        rng,
    )?;
    let header = Header { vault_id, vault_public, recovery_public, device_key, sealed_vault_key, key_epoch: 1 };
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
    /// `protection` は解錠の条件。人が使う端末では `UserVerification` にする。
    pub fn create(
        path: &Path,
        provider: P,
        protection: KeyProtection,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(Self, Vec<Zeroizing<String>>), VaultError> {
        let store = Store::open(path)?;
        if store.header("format")?.is_some() {
            return Err(VaultError::AlreadyExists);
        }
        let (header, secret, shares) = new_keys(&provider, random_id(rng), protection, rng)?;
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

    /// Vault の識別子。復旧断片の置き場所で、どの Vault のものかを区別するのに使う。
    pub fn vault_id(&self) -> &str {
        &self.header.vault_id
    }

    /// 施錠したままでも読める、保存済みの Vault の識別子。
    pub fn stored_vault_id(path: &Path) -> Option<String> {
        let store = Store::open(path).ok()?;
        Header::load(&store).ok().flatten().map(|h| h.vault_id)
    }

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    /// 解錠する。鍵が本人確認を求める場合はここで端末の確認画面が出る。
    /// `reason` はその画面に出す説明。
    pub fn unlock(&mut self, reason: &str) -> Result<(), VaultError> {
        let h = &self.header;
        let aad = Header::seal_aad(&h.vault_id, &h.vault_public, &h.recovery_public);
        let bytes = open_on_device(&self.provider, &h.device_key, &[], &aad, &h.sealed_vault_key, reason).map_err(
            |e| match e {
                HardwareError::UserVerification => VaultError::UserVerification,
                _ => VaultError::Unlock,
            },
        )?;
        let (key, auth) = bytes.split_first_chunk::<32>().ok_or(VaultError::Unlock)?;
        let auth: [u8; 32] = auth.try_into().map_err(|_| VaultError::Unlock)?;
        let secret = Option::<Scalar>::from(Scalar::from_canonical_bytes(*key)).ok_or(VaultError::Unlock)?;
        let secret = VaultSecret(secret, auth);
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
            secret_public: &self.header.vault_public,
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
        let meta = MetaPart { title: input.title.clone(), username: input.username.clone(), url: input.url.clone(), has_totp: !input.totp.is_empty(), has_passkey: false, icon: Vec::new() };
        let secret = ItemSecret { password: input.password.clone(), notes: input.notes.clone(), totp: input.totp.clone(), passkeys: Vec::new() };
        self.store.put_record(&self.keys().seal_row(&id, 1, self.header.key_epoch, &meta, &secret, rng)?)?;
        Ok(id)
    }

    /// 項目を置き換える。版を 1 つ進め、新しい DEK で暗号化し直す。
    pub fn update(&mut self, id: &str, input: &ItemInput, rng: &mut (impl RngCore + CryptoRng)) -> Result<(), VaultError> {
        self.secret()?;
        let row = self.live_row(id)?;
        // 画面から編集しても、パスキーは消えない。
        let passkeys = self.keys().open_secret(&row, &Opener::Vault(self.secret()?))?.passkeys.clone();
        // アイコンは、サイトが変わらない限り持ち越す。
        let old = self.keys().open_meta(&row, &Opener::Vault(self.secret()?))?;
        let icon = if same_site(&old.url, &input.url) { old.icon.clone() } else { Vec::new() };
        let meta = MetaPart { title: input.title.clone(), username: input.username.clone(), url: input.url.clone(), has_totp: !input.totp.is_empty(), has_passkey: !passkeys.is_empty(), icon };
        let secret = ItemSecret { password: input.password.clone(), notes: input.notes.clone(), totp: input.totp.clone(), passkeys };
        self.store.put_record(&self.keys().seal_row(id, next_version(row.version)?, row.key_epoch, &meta, &secret, rng)?)?;
        Ok(())
    }

    /// 項目にサイトのアイコンを付ける（空なら外す）。site-icon で作り直した PNG だけを受け取る。
    pub fn set_icon(&mut self, id: &str, png: &[u8], rng: &mut (impl RngCore + CryptoRng)) -> Result<(), VaultError> {
        if !png.is_empty() && (png.len() > MAX_ICON_BYTES || !png.starts_with(b"\x89PNG\r\n\x1a\n")) {
            return Err(VaultError::InvalidIcon);
        }
        let opener = Opener::Vault(self.secret()?);
        let row = self.live_row(id)?;
        let keys = self.keys();
        let old = keys.open_meta(&row, &opener)?;
        if old.icon == png {
            return Ok(());
        }
        let secret = keys.open_secret(&row, &opener)?;
        let meta = MetaPart { title: old.title.clone(), username: old.username.clone(), url: old.url.clone(), has_totp: old.has_totp, has_passkey: old.has_passkey, icon: png.to_vec() };
        let sealed = keys.seal_row(id, next_version(row.version)?, row.key_epoch, &meta, &secret, rng)?;
        self.store.put_record(&sealed)?;
        Ok(())
    }

    /// 項目を削除する。暗号文を消し、削除の印だけを残す。
    pub fn delete(&mut self, id: &str) -> Result<(), VaultError> {
        self.secret()?;
        let row = self.live_row(id)?;
        self.store.put_record(&RecordRow {
            version: next_version(row.version)?,
            deleted: true,
            meta: Vec::new(),
            secret: Vec::new(),
            updated_at: now(),
            ..row
        })?;
        Ok(())
    }

    /// 一覧。題名など（meta）だけを復号し、パスワードには触れない。
    ///
    /// 読めない項目は飛ばして、残りを返す（1 件の破損で全体を使えなくしない）。飛ばした項目を
    /// 利用者に伝えるには [`Vault::list_report`] を使う。
    pub fn list(&self) -> Result<Vec<ItemSummary>, VaultError> {
        Ok(self.list_report()?.items)
    }

    /// 一覧と、題名などが読めずに一覧へ出せなかった項目。
    ///
    /// 読めなかった項目は黙って隠さず、件数を画面に出すこと。その項目は [`Vault::delete`] で
    /// 片付けられる（表示や編集は、その項目だけが [`VaultError::Corrupt`] になる）。
    pub fn list_report(&self) -> Result<ListReport, VaultError> {
        let opener = Opener::Vault(self.secret()?);
        let keys = self.keys();
        let mut items = Vec::new();
        let mut damaged = Vec::new();
        for row in self.store.records(false)? {
            let Ok(meta) = keys.open_meta(&row, &opener) else {
                damaged.push(DamagedItem { id: row.id, title: None, damage: Damage::Meta });
                continue;
            };
            items.push(ItemSummary {
                id: row.id,
                title: meta.title.clone(),
                username: meta.username.clone(),
                url: meta.url.clone(),
                has_totp: meta.has_totp,
                has_passkey: meta.has_passkey,
                icon: meta.icon.clone(),
                updated_at: row.updated_at,
            });
        }
        items.sort_by_key(|item| item.title.to_lowercase());
        Ok(ListReport { items, damaged })
    }

    /// 全項目を調べて、読めない項目と、復旧に使えない項目を返す。解錠の直後などに 1 回呼ぶ。
    ///
    /// 一覧（[`Vault::list_report`]）と違い、秘密の部分と復旧用の鍵包も確かめる。復旧用の鍵包は
    /// 復旧のときまで使われないので、ここで確かめないと、壊れていても復旧のときまで気付けない。
    /// 秘密は確かめるために一時的に復号するだけで、返さない。
    pub fn damaged(&self) -> Result<Vec<DamagedItem>, VaultError> {
        let opener = Opener::Vault(self.secret()?);
        let keys = self.keys();
        let mut damaged = Vec::new();
        for row in self.store.records(false)? {
            match keys.open_row(&row, &opener) {
                Err(item) => damaged.push(item),
                Ok((meta, _)) if !keys.recovery_wraps_are_intact(&row) => {
                    damaged.push(DamagedItem { id: row.id, title: Some(meta.title.clone()), damage: Damage::RecoveryOnly });
                }
                Ok(_) => {}
            }
        }
        Ok(damaged)
    }

    /// いまは読めるが復旧用の鍵包が壊れている項目を、保存し直して直す。直した項目を返す。
    ///
    /// 中身は変えない（版を 1 つ進め、新しい DEK で暗号化し直す）。読めない項目には触れない。
    pub fn repair_recovery(&mut self, rng: &mut (impl RngCore + CryptoRng)) -> Result<Vec<DamagedItem>, VaultError> {
        let vault_key = Zeroizing::new(*self.secret()?);
        let opener = Opener::Vault(&vault_key);
        let keys = self.keys();
        let mut repaired = Vec::new();
        self.store.transaction(|s| -> Result<(), VaultError> {
            for row in s.records(false)? {
                if keys.recovery_wraps_are_intact(&row) {
                    continue;
                }
                let Ok((meta, secret)) = keys.open_row(&row, &opener) else { continue };
                let Ok(version) = next_version(row.version) else { continue };
                let mut rewritten = keys.seal_row(&row.id, version, row.key_epoch, &meta, &secret, rng)?;
                rewritten.updated_at = row.updated_at;
                s.put_record(&rewritten)?;
                repaired.push(DamagedItem { id: row.id, title: Some(meta.title.clone()), damage: Damage::RecoveryOnly });
            }
            Ok(())
        })?;
        Ok(repaired)
    }

    /// サイトでパスキーを作る。同じサイトとユーザー名の項目があればそこに足し、なければ新しい項目を作る。
    /// 返すのは、ブラウザや OS に渡す登録情報（秘密鍵は含まない）。
    #[allow(clippy::too_many_arguments)]
    pub fn create_passkey(
        &mut self,
        rp_id: &str,
        user_name: &str,
        display_name: &str,
        user_handle: &[u8],
        client_data_hash: &[u8],
        now: u64,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<passkey::Registration, VaultError> {
        let (passkey, registration) = passkey::Passkey::create(rp_id, user_name, display_name, user_handle, client_data_hash, now, rng)?;
        let rp = passkey.rp_id.clone();
        let existing = self
            .list()?
            .into_iter()
            .find(|i| url_host_matches(&i.url, &rp) && i.username.eq_ignore_ascii_case(user_name))
            .map(|i| i.id);
        let id = match existing {
            Some(id) => id,
            None => self.add(
                &ItemInput {
                    title: rp.clone(),
                    username: user_name.to_owned(),
                    url: format!("https://{rp}"),
                    password: String::new(),
                    notes: String::new(),
                    totp: String::new(),
                },
                rng,
            )?,
        };
        self.add_passkey(&id, passkey, rng)?;
        Ok(registration)
    }

    /// パスキーで署名する。サイトと資格情報 ID が一致するものだけが対象。
    pub fn sign_passkey(&self, rp_id: &str, credential_id: &[u8], client_data_hash: &[u8]) -> Result<passkey::Assertion, VaultError> {
        let rp = rp_id.trim().to_lowercase();
        let found = self.passkeys()?.into_iter().map(|(_, p)| p).find(|p| p.credential_id == credential_id && p.rp_id == rp);
        Ok(found.ok_or(VaultError::NotFound)?.assert(client_data_hash)?)
    }

    /// 項目にパスキーを足す。同じサイトの同じユーザーのパスキーがあれば置き換える（WebAuthn の決まり）。
    pub fn add_passkey(&mut self, id: &str, passkey: passkey::Passkey, rng: &mut (impl RngCore + CryptoRng)) -> Result<(), VaultError> {
        let opener = Opener::Vault(self.secret()?);
        let row = self.live_row(id)?;
        let mut meta = self.keys().open_meta(&row, &opener)?;
        let mut secret = self.keys().open_secret(&row, &opener)?;
        secret.passkeys.retain(|p| !(p.rp_id == passkey.rp_id && p.user_handle == passkey.user_handle));
        secret.passkeys.push(passkey);
        meta.has_passkey = true;
        self.store.put_record(&self.keys().seal_row(id, next_version(row.version)?, row.key_epoch, &meta, &secret, rng)?)?;
        Ok(())
    }

    /// 項目からパスキーを外す。
    pub fn remove_passkey(&mut self, id: &str, credential_id: &[u8], rng: &mut (impl RngCore + CryptoRng)) -> Result<(), VaultError> {
        let opener = Opener::Vault(self.secret()?);
        let row = self.live_row(id)?;
        let mut meta = self.keys().open_meta(&row, &opener)?;
        let mut secret = self.keys().open_secret(&row, &opener)?;
        secret.passkeys.retain(|p| p.credential_id != credential_id);
        meta.has_passkey = !secret.passkeys.is_empty();
        self.store.put_record(&self.keys().seal_row(id, next_version(row.version)?, row.key_epoch, &meta, &secret, rng)?)?;
        Ok(())
    }

    /// すべてのパスキーを（項目の id とともに）返す。パスキーのある項目だけ復号する。
    pub fn passkeys(&self) -> Result<Vec<(String, passkey::Passkey)>, VaultError> {
        let opener = Opener::Vault(self.secret()?);
        let keys = self.keys();
        let mut found = Vec::new();
        for row in self.store.records(false)? {
            // 読めない項目は飛ばす（1 件の破損で、ほかのサイトのパスキーまで使えなくしない）。
            if !keys.open_meta(&row, &opener).is_ok_and(|meta| meta.has_passkey) {
                continue;
            }
            let Ok(secret) = keys.open_secret(&row, &opener) else { continue };
            for passkey in secret.passkeys.iter() {
                found.push((row.id.clone(), passkey.clone()));
            }
        }
        Ok(found)
    }

    /// 1 項目の秘密を復号する。
    pub fn reveal(&self, id: &str) -> Result<ItemSecret, VaultError> {
        let opener = Opener::Vault(self.secret()?);
        self.keys().open_secret(&self.live_row(id)?, &opener)
    }

    /// 復旧鍵を作り直す。復旧断片の預け先を変えるとき（守りの段階を上げ下げするとき）に使う。
    ///
    /// 全項目の復旧用の鍵包を新しい復旧公開鍵で作り直し、新しい復旧断片を返す。
    /// 古い復旧断片は、これ以降この Vault にも新しいバックアップにも使えない。
    ///
    /// 読めない項目があっても止まらない（[`Vault::rotate_recovery_report`] と同じ）。
    pub fn rotate_recovery(&mut self, rng: &mut (impl RngCore + CryptoRng)) -> Result<Vec<Zeroizing<String>>, VaultError> {
        Ok(self.rotate_recovery_report(rng)?.0)
    }

    /// [`Vault::rotate_recovery`] と同じことをして、作り直せなかった項目も返す。
    ///
    /// 読めない項目は元のまま残して先へ進む（1 件の破損で、復旧の守りの変更を止めない）。
    /// 残した項目の復旧用の鍵包は古い復旧鍵宛てのままなので、新しい復旧断片では復旧できない。
    /// 返した項目は画面で伝えること。
    pub fn rotate_recovery_report(
        &mut self,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(Vec<Zeroizing<String>>, Vec<DamagedItem>), VaultError> {
        let vault_key = Zeroizing::new(*self.secret()?);
        let (recovery_secret, recovery_public) = RecoverySecret::generate(rng);
        let shares: Vec<Zeroizing<String>> = recovery_secret
            .split(RECOVERY_THRESHOLD, RECOVERY_SHARES, rng)?
            .iter()
            .map(RecoveryShare::encode)
            .collect();
        let backup_auth = *recovery_secret.backup_auth_key();
        drop(recovery_secret);

        // Vault 秘密鍵とバックアップの認証鍵を、新しい復旧公開鍵に結び付けて封印し直す。
        // 封印は公開鍵だけでできるので、本人確認は求めない。
        let sealed_vault_key = seal_to_device(
            &self.provider,
            &self.header.device_key,
            &[],
            &Header::seal_aad(&self.header.vault_id, &self.header.vault_public, &recovery_public),
            &Zeroizing::new([vault_key.as_bytes().as_slice(), &backup_auth].concat()),
            rng,
        )?;
        let old_keys = self.keys();
        let new_keys = Keys { recovery_public: &recovery_public, ..self.keys() };
        let opener = Opener::Vault(&vault_key);
        let mut skipped = Vec::new();
        self.store.transaction(|s| -> Result<(), VaultError> {
            for row in s.records(false)? {
                match reseal_row(&old_keys, &new_keys, &row, &opener, row.key_epoch, rng)? {
                    Ok(rewritten) => s.put_record(&rewritten)?,
                    Err(damaged) => skipped.push(damaged),
                }
            }
            s.set_header("recovery_public", recovery_public.0.compress().as_bytes())?;
            s.set_header("sealed_vault_key", &sealed_vault_key.to_bytes())?;
            Ok(())
        })?;
        self.header.recovery_public = recovery_public;
        self.header.sealed_vault_key = sealed_vault_key;
        self.unlocked = Some(VaultSecret(*vault_key, backup_auth));
        Ok((shares, skipped))
    }

    /// バックアップを作る。暗号化済みの項目と公開情報だけを含み、鍵は含まない。
    /// 利用者自身のクラウドなど、信頼できない場所に置いてよい。
    pub fn export_backup(&self) -> Result<Vec<u8>, VaultError> {
        let secret = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let body = backup::Body {
            format: FORMAT,
            vault_id: self.header.vault_id.clone(),
            vault_public: self.header.vault_public.compress().to_bytes(),
            recovery_public: self.header.recovery_public.0.compress().to_bytes(),
            created_at: now(),
            records: self.store.records(true)?.into_iter().map(Into::into).collect(),
        };
        Ok(backup::encode(&body, &secret.1))
    }

    /// バックアップから、新しい端末に Vault を復元する。
    ///
    /// 復旧断片で復旧鍵を復元し、バックアップが本物であることを確かめてから、全項目を
    /// 新しい Vault 鍵・端末鍵・復旧鍵の下で暗号化し直す。新しい復旧断片を返す。
    /// 既に Vault がある場所には復元しない。
    ///
    /// 読めない項目があっても止まらない（[`Vault::restore_from_backup_report`] と同じ）。
    pub fn restore_from_backup(
        path: &Path,
        provider: P,
        backup_bytes: &[u8],
        shares: &[&str],
        protection: KeyProtection,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(Self, Vec<Zeroizing<String>>), VaultError> {
        let (vault, new_shares, _) = Self::restore_from_backup_report(path, provider, backup_bytes, shares, protection, rng)?;
        Ok((vault, new_shares))
    }

    /// [`Vault::restore_from_backup`] と同じことをして、復元できなかった項目も返す。
    ///
    /// 復旧鍵で開けない項目は、暗号文を元のまま新しい Vault に写して先へ進む（1 件の破損で、
    /// 残りの項目の復元を止めない）。写した項目は新しい鍵では読めず、一覧では「読めない項目」
    /// として数えられる。返した項目は画面で伝えること。
    pub fn restore_from_backup_report(
        path: &Path,
        provider: P,
        backup_bytes: &[u8],
        shares: &[&str],
        protection: KeyProtection,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Reopened<P>, VaultError> {
        const BAD: VaultError = VaultError::Corrupt("backup is malformed");
        let unverified = backup::parse(backup_bytes).ok_or(BAD)?;
        let point = |bytes: &[u8; 32]| CompressedRistretto(*bytes).decompress().ok_or(BAD);
        let recovery_public = RecoveryPublicKey(point(&unverified.recovery_public)?);
        let recovery_secret = recovery_secret_from(shares, &recovery_public)?;
        // ここから先は、復旧断片の持ち主が作ったバックアップであることが確かめられた内容だけを使う。
        let body = backup::verify(backup_bytes, &recovery_secret.backup_auth_key())
            .ok_or(VaultError::Corrupt("backup failed authentication"))?;
        // 読み方を知らない形式（新しい版が作ったもの）を、今の形式のつもりで読み進めない。
        if body.format != FORMAT {
            return Err(VaultError::Corrupt("backup format is not supported"));
        }
        let old_vault_public = point(&body.vault_public)?;

        let store = Store::open(path)?;
        if store.header("format")?.is_some() {
            return Err(VaultError::AlreadyExists);
        }
        let (mut header, secret, new_shares) = new_keys(&provider, body.vault_id.clone(), protection, rng)?;
        header.key_epoch = body.records.iter().map(|r| r.key_epoch).max().unwrap_or(0).saturating_add(1);
        let old_keys = Keys {
            vault_id: &body.vault_id,
            vault_public: &old_vault_public,
            secret_public: &old_vault_public,
            recovery_public: &recovery_public,
        };
        let new_keys = Keys {
            vault_id: &header.vault_id,
            vault_public: &header.vault_public,
            secret_public: &header.vault_public,
            recovery_public: &header.recovery_public,
        };
        let opener = Opener::Recovery(&recovery_secret);
        let mut skipped = Vec::new();
        store.transaction(|s| -> Result<(), VaultError> {
            for row in body.records {
                let row: RecordRow = row.into();
                if row.deleted {
                    s.put_record(&row)?;
                    continue;
                }
                match reseal_row(&old_keys, &new_keys, &row, &opener, row.key_epoch.saturating_add(1), rng)? {
                    Ok(rewritten) => s.put_record(&rewritten)?,
                    Err(damaged) => {
                        s.put_record(&row)?;
                        skipped.push(damaged);
                    }
                }
            }
            header.save(s)
        })?;
        Ok((Self { store, provider, header, unlocked: Some(secret) }, new_shares, skipped))
    }

    /// 復旧断片で Vault を復旧する（端末の紛失・交換、本人確認の手段を失った場合）。
    ///
    /// 復旧秘密鍵を一時的に復元して全項目を開き、新しい Vault 鍵・端末鍵・復旧鍵の下で
    /// 暗号化し直す。古い復旧断片はこれ以降使えない。新しい復旧断片を返す。
    /// 途中で失敗した場合は何も書き換えない。
    ///
    /// 読めない項目があっても止まらない（[`Vault::recover_report`] と同じ）。
    pub fn recover(
        path: &Path,
        provider: P,
        shares: &[&str],
        protection: KeyProtection,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(Self, Vec<Zeroizing<String>>), VaultError> {
        let (vault, new_shares, _) = Self::recover_report(path, provider, shares, protection, rng)?;
        Ok((vault, new_shares))
    }

    /// [`Vault::recover`] と同じことをして、復旧できなかった項目も返す。
    ///
    /// 復旧鍵で開けない項目（復旧用の鍵包や暗号文が壊れている）は、元のまま残して先へ進む
    /// （1 件の破損で、残りの項目の復旧を止めない）。残した項目は新しい鍵では読めず、一覧では
    /// 「読めない項目」として数えられる。返した項目は画面で伝えること。
    pub fn recover_report(
        path: &Path,
        provider: P,
        shares: &[&str],
        protection: KeyProtection,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Reopened<P>, VaultError> {
        if !path.exists() {
            return Err(VaultError::NoVault);
        }
        let store = Store::open(path)?;
        let old = Header::load(&store)?.ok_or(VaultError::NoVault)?;
        let recovery_secret = recovery_secret_from(shares, &old.recovery_public)?;

        let (mut header, secret, new_shares) = new_keys(&provider, old.vault_id.clone(), protection, rng)?;
        // 鍵が変わるので、世代も進める（同期していた端末の古い鍵と取り違えない）。
        header.key_epoch = old.key_epoch.saturating_add(1);
        let old_keys = Keys {
            vault_id: &old.vault_id,
            vault_public: &old.vault_public,
            secret_public: &old.vault_public,
            recovery_public: &old.recovery_public,
        };
        let new_keys = Keys {
            vault_id: &header.vault_id,
            vault_public: &header.vault_public,
            secret_public: &header.vault_public,
            recovery_public: &header.recovery_public,
        };
        let opener = Opener::Recovery(&recovery_secret);
        let mut skipped = Vec::new();
        store.transaction(|s| -> Result<(), VaultError> {
            for row in s.records(false)? {
                match reseal_row(&old_keys, &new_keys, &row, &opener, row.key_epoch.saturating_add(1), rng)? {
                    Ok(rewritten) => s.put_record(&rewritten)?,
                    Err(damaged) => skipped.push(damaged),
                }
            }
            header.save(s)
        })?;
        Ok((Self { store, provider, header, unlocked: Some(secret) }, new_shares, skipped))
    }
}

/// 分散モード（複数端末）のための項目の暗号化と復号。
///
/// 保存形式は Standard モードと同じで、DEK を包む先だけが違う:
/// 題名など（meta）は端末が各自持つ「一覧用の鍵」宛て、秘密（パスワードとメモ）は
/// 閾値公開鍵宛てに包む。一覧や検索は端末単独ででき、秘密を開くには他の端末の協力が要る。
pub mod records {
    use super::*;

    /// 秘密の部分を指す値。共同復号を依頼するときのラベルに使う。
    pub const SCHEMA_SECRET: u32 = super::SCHEMA_SECRET;

    /// 包む先の公開鍵。
    pub struct RecordKeys<'a> {
        pub vault_id: &'a str,
        pub index_public: &'a RistrettoPoint,
        pub threshold_public: &'a RistrettoPoint,
        pub recovery_public: &'a RecoveryPublicKey,
    }

    impl<'a> RecordKeys<'a> {
        fn keys(&self) -> Keys<'a> {
            Keys {
                vault_id: self.vault_id,
                vault_public: self.index_public,
                secret_public: self.threshold_public,
                recovery_public: self.recovery_public,
            }
        }
    }

    pub fn new_id(rng: &mut impl RngCore) -> String {
        random_id(rng)
    }

    /// 項目を暗号化して保存形にする。公開鍵だけでできる。
    pub fn seal(
        keys: &RecordKeys<'_>,
        id: &str,
        version: u64,
        key_epoch: u64,
        input: &ItemInput,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<RecordRow, VaultError> {
        let meta = MetaPart { title: input.title.clone(), username: input.username.clone(), url: input.url.clone(), has_totp: !input.totp.is_empty(), has_passkey: false, icon: Vec::new() };
        let secret = ItemSecret { password: input.password.clone(), notes: input.notes.clone(), totp: input.totp.clone(), passkeys: Vec::new() };
        keys.keys().seal_row(id, version, key_epoch, &meta, &secret, rng)
    }

    /// 一覧用の鍵で題名などを開く。その行がこの Vault のものであることの確認にもなる。
    pub fn open_summary(keys: &RecordKeys<'_>, row: &RecordRow, index_secret: &Scalar) -> Result<ItemSummary, VaultError> {
        let meta = keys.keys().open_meta(row, &Opener::Vault(index_secret))?;
        Ok(ItemSummary {
            id: row.id.clone(),
            title: meta.title.clone(),
            username: meta.username.clone(),
            url: meta.url.clone(),
            has_totp: meta.has_totp,
            has_passkey: meta.has_passkey,
            icon: meta.icon.clone(),
            updated_at: row.updated_at,
        })
    }

    /// 秘密の部分の鍵包（閾値公開鍵宛て）。共同復号に出すのはこれだけ。
    pub fn secret_envelope(row: &RecordRow) -> Result<Vec<u8>, VaultError> {
        Ok(SealedPart::from_bytes(&row.secret)?.normal.to_bytes())
    }

    /// 共同復号で得た DEK で秘密を開く。
    pub fn open_secret(keys: &RecordKeys<'_>, row: &RecordRow, dek: &[u8]) -> Result<ItemSecret, VaultError> {
        keys.keys().open_secret(row, &Opener::Dek(dek))
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use hardware_security::SecureEnclave;
    use rand_core::OsRng;
    use std::path::PathBuf;

    /// 自動テストでは本人確認の画面を出さない鍵を使う。
    const AUTO: KeyProtection = KeyProtection::DeviceOnly;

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
            totp: String::new(),
        }
    }

    #[test]
    fn site_icons_are_kept_until_the_site_changes() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("icons");
        let (mut vault, _shares) = Vault::create(&dir.db(), provider, AUTO, &mut OsRng).unwrap();
        let mut input = item("example", "pw");
        input.url = "https://example.com/login".into();
        let id = vault.add(&input, &mut OsRng).unwrap();
        assert!(vault.list().unwrap()[0].icon.is_empty());

        let png = b"\x89PNG\r\n\x1a\nfake-but-shaped-like-png".to_vec();
        vault.set_icon(&id, &png, &mut OsRng).unwrap();
        assert_eq!(vault.list().unwrap()[0].icon, png);
        // PNG でないもの・大きすぎるものは受け取らない
        assert!(matches!(vault.set_icon(&id, b"<svg/>", &mut OsRng), Err(VaultError::InvalidIcon)));
        assert!(matches!(vault.set_icon(&id, &[0x89; MAX_ICON_BYTES + 1], &mut OsRng), Err(VaultError::InvalidIcon)));

        // 同じサイトのまま編集しても残る。パスワードも変わらない。
        input.title = "renamed".into();
        input.url = "https://www.example.com/other".into();
        vault.update(&id, &input, &mut OsRng).unwrap();
        assert_eq!(vault.list().unwrap()[0].icon, png);
        assert_eq!(vault.reveal(&id).unwrap().password, "pw");

        // サイトを変えたら外れる
        input.url = "https://another.example".into();
        vault.update(&id, &input, &mut OsRng).unwrap();
        assert!(vault.list().unwrap()[0].icon.is_empty());
    }

    #[test]
    fn passkeys_are_stored_replaced_and_survive_edits() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("passkeys");
        let (mut vault, _shares) = Vault::create(&dir.db(), provider, AUTO, &mut OsRng).unwrap();
        let id = vault.add(&item("example", "pw"), &mut OsRng).unwrap();
        assert!(!vault.list().unwrap()[0].has_passkey);

        let hash = [7u8; 32];
        let (first, _) = passkey::Passkey::create("example.com", "alice", "Alice", b"u1", &hash, 1, &mut OsRng).unwrap();
        let (second, _) = passkey::Passkey::create("example.com", "alice", "Alice", b"u1", &hash, 2, &mut OsRng).unwrap();
        let second_id = second.credential_id.clone();
        vault.add_passkey(&id, first, &mut OsRng).unwrap();
        vault.add_passkey(&id, second, &mut OsRng).unwrap();
        // 同じサイト・同じユーザーは置き換わる
        let all = vault.passkeys().unwrap();
        assert_eq!(all.len(), 1);
        assert_eq!(all[0].0, id);
        assert_eq!(all[0].1.credential_id, second_id);
        assert!(vault.list().unwrap()[0].has_passkey);

        // 画面からの編集では、パスキーは消えない
        vault.update(&id, &item("example renamed", "new-pw"), &mut OsRng).unwrap();
        assert_eq!(vault.passkeys().unwrap().len(), 1);
        assert!(vault.list().unwrap()[0].has_passkey);
        assert_eq!(vault.reveal(&id).unwrap().password, "new-pw");

        vault.remove_passkey(&id, &second_id, &mut OsRng).unwrap();
        assert!(vault.passkeys().unwrap().is_empty());
        assert!(!vault.list().unwrap()[0].has_passkey);
    }

    #[test]
    fn create_add_lock_unlock_reveal() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("basic");
        let (mut vault, shares) = Vault::create(&dir.db(), provider, AUTO, &mut OsRng).unwrap();
        assert_eq!(shares.len(), 3);
        let id = vault.add(&item("github", "hunter2"), &mut OsRng).unwrap();
        vault.add(&item("Bank", "p@ss"), &mut OsRng).unwrap();
        drop(vault);

        let mut vault = Vault::open(&dir.db(), se().unwrap()).unwrap();
        assert!(matches!(vault.list(), Err(VaultError::Locked)));
        assert!(matches!(vault.reveal(&id), Err(VaultError::Locked)));
        assert!(matches!(vault.add(&item("x", "y"), &mut OsRng), Err(VaultError::Locked)));
        vault.unlock("test").unwrap();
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
        let (mut vault, _) = Vault::create(&dir.db(), provider, AUTO, &mut OsRng).unwrap();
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
        let (mut vault, shares) = Vault::create(&dir.db(), provider, AUTO, &mut OsRng).unwrap();
        vault.add(&item("needle-title", "needle-password"), &mut OsRng).unwrap();
        drop(vault);
        let mut haystack = Vec::new();
        for entry in std::fs::read_dir(&dir.0).unwrap() {
            haystack.extend(std::fs::read(entry.unwrap().path()).unwrap());
        }
        let contains = |needle: &[u8]| haystack.windows(needle.len()).any(|w| w == needle);
        for needle in ["needle-title", "needle-password", "titabash", "needle-title.example"] {
            assert!(!contains(needle.as_bytes()), "{needle} was found on disk");
        }
        // 復旧断片も保存されない
        assert!(!contains(shares[0].as_bytes()));
    }

    #[test]
    fn records_cannot_be_swapped_or_rolled_back() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("swap");
        let (mut vault, _) = Vault::create(&dir.db(), provider, AUTO, &mut OsRng).unwrap();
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
        let (vault, _) = Vault::create(&dir.db(), provider, AUTO, &mut OsRng).unwrap();
        // 攻撃者が自分の復旧公開鍵に差し替える（以後の項目を自分でも開けるようにする狙い）
        let (_, attacker) = RecoverySecret::generate(&mut OsRng);
        vault.store.set_header("recovery_public", attacker.0.compress().as_bytes()).unwrap();
        drop(vault);
        let mut vault = Vault::open(&dir.db(), se().unwrap()).unwrap();
        assert!(matches!(vault.unlock("test"), Err(VaultError::Unlock)));
    }

    #[test]
    fn recovery_restores_everything_and_retires_old_credentials() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("recover");
        let (mut vault, shares) = Vault::create(&dir.db(), provider, AUTO, &mut OsRng).unwrap();
        let id = vault.add(&item("github", "hunter2"), &mut OsRng).unwrap();
        let deleted = vault.add(&item("old", "gone"), &mut OsRng).unwrap();
        vault.delete(&deleted).unwrap();
        drop(vault);

        // 断片 1 個では復旧できない。失敗しても元の Vault はそのまま使える。
        let one = Vault::recover(&dir.db(), se().unwrap(), &[&shares[0]], AUTO, &mut OsRng);
        assert!(matches!(one, Err(VaultError::Recovery(RecoveryError::NotEnoughShares { .. }))));
        let mut vault = Vault::open(&dir.db(), se().unwrap()).unwrap();
        vault.unlock("test").unwrap();
        drop(vault);

        // 元の端末の鍵を使わず、断片 2 個だけで復旧する
        let (vault, new_shares) =
            Vault::recover(&dir.db(), se().unwrap(), &[&shares[0], &shares[2]], AUTO, &mut OsRng).unwrap();
        assert_eq!(vault.reveal(&id).unwrap().password, "hunter2");
        assert_eq!(vault.list().unwrap().len(), 1);
        drop(vault);

        let mut vault = Vault::open(&dir.db(), se().unwrap()).unwrap();
        vault.unlock("test").unwrap();
        assert_eq!(vault.reveal(&id).unwrap().password, "hunter2");
        drop(vault);

        // 古い復旧断片はもう使えない。新しい断片は使える。
        let stale = Vault::recover(&dir.db(), se().unwrap(), &[&shares[0], &shares[1]], AUTO, &mut OsRng);
        assert!(matches!(stale, Err(VaultError::Recovery(RecoveryError::WrongKey))));
        assert!(Vault::recover(&dir.db(), se().unwrap(), &[&new_shares[1], &new_shares[2]], AUTO, &mut OsRng).is_ok());
    }

    #[test]
    fn backup_restores_on_a_new_device_and_rejects_tampering() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("backup");
        let (mut vault, shares) = Vault::create(&dir.db(), provider, AUTO, &mut OsRng).unwrap();
        let id = vault.add(&item("github", "hunter2"), &mut OsRng).unwrap();
        let gone = vault.add(&item("old", "x"), &mut OsRng).unwrap();
        vault.delete(&gone).unwrap();
        let bytes = vault.export_backup().unwrap();
        vault.lock();
        assert!(matches!(vault.export_backup(), Err(VaultError::Locked)));
        let two: Vec<&str> = vec![&shares[0], &shares[2]];

        // バックアップに平文は入っていない
        for needle in ["github", "hunter2", "titabash"] {
            assert!(!bytes.windows(needle.len()).any(|w| w == needle.as_bytes()), "{needle}");
        }
        let (vault_id, _) = backup::peek(&bytes).unwrap();
        assert_eq!(vault_id, vault.vault_id());

        // 新しい端末（別の場所）に復元する。元の端末のファイルは使わない。
        let new_device = TempDir::new("backup-restore");
        let restore = |path: &Path, bytes: &[u8], shares: &[&str]| {
            Vault::restore_from_backup(path, se().unwrap(), bytes, shares, AUTO, &mut OsRng)
        };
        // 断片が足りない、改ざんされている、途中で切れている場合は復元しない
        assert!(matches!(restore(&new_device.db(), &bytes, &[&shares[0]]), Err(VaultError::Recovery(_))));
        let mut flipped = bytes.clone();
        let middle = flipped.len() / 2;
        flipped[middle] ^= 1;
        assert!(matches!(restore(&new_device.db(), &flipped, &two), Err(VaultError::Corrupt(_))));
        assert!(matches!(restore(&new_device.db(), &bytes[..bytes.len() - 5], &two), Err(VaultError::Corrupt(_))));
        assert!(!Vault::<SecureEnclave>::exists(&new_device.db()), "a failed restore leaves no vault behind");

        let (restored, new_shares) = restore(&new_device.db(), &bytes, &two).unwrap();
        assert_eq!(restored.reveal(&id).unwrap().password, "hunter2");
        assert_eq!(restored.list().unwrap().len(), 1);
        assert_eq!(restored.vault_id(), vault.vault_id());
        assert_eq!(new_shares.len(), 3);
        // 既に Vault がある場所には復元しない
        assert!(matches!(restore(&new_device.db(), &bytes, &two), Err(VaultError::AlreadyExists)));
        // 復元後のバックアップは新しい断片で守られ、古い断片では開けない
        let newer = restored.export_backup().unwrap();
        let third = TempDir::new("backup-third");
        assert!(matches!(restore(&third.db(), &newer, &two), Err(VaultError::Recovery(_))));
        let new_two: Vec<&str> = vec![&new_shares[0], &new_shares[1]];
        assert!(restore(&third.db(), &newer, &new_two).is_ok());
    }

    #[test]
    fn a_backup_in_an_unknown_format_is_not_restored() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("backup-format");
        let (mut vault, shares) = Vault::create(&dir.db(), provider, AUTO, &mut OsRng).unwrap();
        vault.add(&item("github", "hunter2"), &mut OsRng).unwrap();
        // 本物の認証鍵で作られた（認証は通る）が、形式の番号がこの版の知らないもの
        let mut body = backup::parse(&vault.export_backup().unwrap()).unwrap();
        body.format = FORMAT + 1;
        let newer = backup::encode(&body, &vault.unlocked.as_ref().unwrap().1);
        let two: Vec<&str> = vec![&shares[0], &shares[1]];
        let new_device = TempDir::new("backup-format-restore");
        let result = Vault::restore_from_backup(&new_device.db(), se().unwrap(), &newer, &two, AUTO, &mut OsRng);
        assert!(matches!(result, Err(VaultError::Corrupt("backup format is not supported"))));
        assert!(!Vault::<SecureEnclave>::exists(&new_device.db()));
    }

    #[test]
    fn blank_stale_and_unreadable_shares_do_not_block_recovery() {
        let split = || {
            let (secret, public) = RecoverySecret::generate(&mut OsRng);
            let shares: Vec<_> = secret.split(RECOVERY_THRESHOLD, RECOVERY_SHARES, &mut OsRng).unwrap().iter().map(RecoveryShare::encode).collect();
            (shares, public)
        };
        let (old, _) = split();
        let (new, public) = split();
        let recover = |shares: &[&str]| recovery_secret_from(shares, &public).map(|_| ()).map_err(Some);

        // 預け先から集めた中に、書き込みに失敗した空の値、壊れた値、作り直す前の古い断片（番号が同じ）が
        // 混じっていても、正しい 2 個があれば復元できる。
        assert_eq!(recover(&["", "  \n", "not a share", &old[0], &new[0], &old[1], &new[2]]), Ok(()));
        assert_eq!(recover(&[&old[1], &new[1], &new[0]]), Ok(()));

        // 復元できないときの理由は今までどおり区別する。
        assert_eq!(recover(&[&new[0]]), Err(Some(RecoveryError::NotEnoughShares { needed: 2, got: 1 })));
        assert_eq!(recover(&["", &new[0], &new[0]]), Err(Some(RecoveryError::NotEnoughShares { needed: 2, got: 1 })));
        assert_eq!(recover(&[&old[0], &old[1]]), Err(Some(RecoveryError::WrongKey)));
        assert_eq!(recover(&[&new[0], &old[1]]), Err(Some(RecoveryError::WrongKey)));
        // 利用者の書き写しの誤りは、復元できなかったときに伝える。
        let typo = new[1].replacen("nhr1-2-", "nhr1-3-", 1);
        assert_eq!(recover(&[&new[0], &typo]), Err(Some(RecoveryError::MalformedShare)));
        assert_eq!(recover(&[&new[0], &typo, &new[2]]), Ok(()));
    }

    #[test]
    fn versions_stop_at_the_limit_instead_of_wrapping() {
        assert_eq!(next_version(1).ok(), Some(2));
        assert_eq!(next_version(i64::MAX as u64 - 2).ok(), Some(i64::MAX as u64 - 1));
        for at_limit in [i64::MAX as u64 - 1, i64::MAX as u64, u64::MAX] {
            assert!(matches!(next_version(at_limit), Err(VaultError::Corrupt(_))));
        }
    }

    #[test]
    fn a_backup_forged_with_only_public_keys_is_rejected() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("backup-forge");
        let (mut vault, shares) = Vault::create(&dir.db(), provider, AUTO, &mut OsRng).unwrap();
        vault.add(&item("github", "hunter2"), &mut OsRng).unwrap();
        let genuine = vault.export_backup().unwrap();
        // クラウドに書き込める攻撃者は公開鍵を知っているので、正しく暗号化された偽の項目を作れる。
        let keys = vault.keys();
        let meta = MetaPart { title: "bank".into(), username: "victim".into(), url: "https://bank.example".into(), has_totp: false, has_passkey: false, icon: Vec::new() };
        let secret = ItemSecret { password: "attacker-chosen".into(), notes: String::new(), totp: String::new(), passkeys: Vec::new() };
        let planted = keys.seal_row("planted", 1, 1, &meta, &secret, &mut OsRng).unwrap();
        let mut body = backup::parse(&genuine).unwrap();
        body.records.push(planted.into());
        // 認証鍵を知らないので、でたらめな鍵で認証コードを付けるしかない
        let forged = backup::encode(&body, &[0u8; 32]);
        let two: Vec<&str> = vec![&shares[0], &shares[1]];
        let new_device = TempDir::new("backup-forge-restore");
        let result = Vault::restore_from_backup(&new_device.db(), se().unwrap(), &forged, &two, AUTO, &mut OsRng);
        assert!(matches!(result, Err(VaultError::Corrupt("backup failed authentication"))));
    }

    #[test]
    fn rotating_recovery_retires_the_old_shares_everywhere() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("rotate");
        let (mut vault, old_shares) = Vault::create(&dir.db(), provider, AUTO, &mut OsRng).unwrap();
        let id = vault.add(&item("github", "hunter2"), &mut OsRng).unwrap();
        let old_backup = vault.export_backup().unwrap();
        vault.lock();
        assert!(matches!(vault.rotate_recovery(&mut OsRng), Err(VaultError::Locked)));
        vault.unlock("test").unwrap();

        let new_shares = vault.rotate_recovery(&mut OsRng).unwrap();
        assert_eq!(new_shares.len(), 3);
        assert_eq!(vault.reveal(&id).unwrap().password, "hunter2");
        let new_backup = vault.export_backup().unwrap();
        // 封印し直した鍵で、再起動後も解錠できる
        drop(vault);
        let mut vault = Vault::open(&dir.db(), se().unwrap()).unwrap();
        vault.unlock("test").unwrap();
        assert_eq!(vault.reveal(&id).unwrap().password, "hunter2");
        drop(vault);

        let old_two: Vec<&str> = vec![&old_shares[0], &old_shares[1]];
        let new_two: Vec<&str> = vec![&new_shares[0], &new_shares[1]];
        let restore = |name: &str, bytes: &[u8], shares: &[&str]| {
            let target = TempDir::new(name);
            Vault::restore_from_backup(&target.db(), se().unwrap(), bytes, shares, AUTO, &mut OsRng).map(|(v, _)| v.list().unwrap().len())
        };
        // 新しいバックアップは新しい断片だけで開ける
        assert!(restore("rotate-a", &new_backup, &old_two).is_err());
        assert_eq!(restore("rotate-b", &new_backup, &new_two).unwrap(), 1);
        // 作り直す前のバックアップは、古い断片で開ける（既に外に出たものは取り消せない）
        assert_eq!(restore("rotate-c", &old_backup, &old_two).unwrap(), 1);
        // この端末の Vault そのものも、古い断片では復旧できない
        assert!(matches!(
            Vault::recover(&dir.db(), se().unwrap(), &old_two, AUTO, &mut OsRng),
            Err(VaultError::Recovery(RecoveryError::WrongKey))
        ));
        assert!(Vault::recover(&dir.db(), se().unwrap(), &new_two, AUTO, &mut OsRng).is_ok());
    }

    /// 保存済みの行を壊す。`flip` は行を受け取って書き換える。
    fn damage(vault: &Vault<SecureEnclave>, id: &str, flip: impl FnOnce(&mut RecordRow)) -> RecordRow {
        let mut row = vault.store.record(id).unwrap().unwrap();
        flip(&mut row);
        vault.store.put_record(&row).unwrap();
        row
    }

    /// 暗号文の最後の 1 バイトを変える（ディスクの劣化や、書きかけの跡のつもり）。
    fn flip_last(bytes: &mut [u8]) {
        *bytes.last_mut().unwrap() ^= 1;
    }

    /// 復旧用の鍵包だけを壊す。通常の解錠では気付かない場所。
    fn flip_recovery_wrap(bytes: &mut Vec<u8>) {
        let mut part = SealedPart::from_bytes(bytes).unwrap();
        flip_last(&mut part.recovery.sealed.ciphertext);
        *bytes = part.to_bytes();
    }

    fn found(id: &str, title: Option<&str>, damage: Damage) -> DamagedItem {
        DamagedItem { id: id.into(), title: title.map(Into::into), damage }
    }

    #[test]
    fn one_damaged_item_does_not_hide_the_rest() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("damaged-list");
        let (mut vault, _) = Vault::create(&dir.db(), provider, AUTO, &mut OsRng).unwrap();
        let a = vault.add(&item("alpha", "pw-a"), &mut OsRng).unwrap();
        let b = vault.add(&item("bravo", "pw-b"), &mut OsRng).unwrap();
        let c = vault.add(&item("charlie", "pw-c"), &mut OsRng).unwrap();
        assert!(vault.list_report().unwrap().damaged.is_empty());
        assert!(vault.damaged().unwrap().is_empty());

        // b は題名などが、c は秘密が壊れる。
        damage(&vault, &b, |row| flip_last(&mut row.meta));
        damage(&vault, &c, |row| flip_last(&mut row.secret));

        // 一覧は残りを返し、読めなかった項目を数えられる。
        let titles: Vec<_> = vault.list().unwrap().into_iter().map(|i| i.title).collect();
        assert_eq!(titles, ["alpha", "charlie"]);
        let report = vault.list_report().unwrap();
        assert_eq!(report.items.len(), 2);
        assert_eq!(report.damaged, [found(&b, None, Damage::Meta)]);
        // 全項目の点検は、秘密だけが壊れた項目も見つける（題名が分かるものは題名も返す）。
        let mut all = vault.damaged().unwrap();
        all.sort_by(|x, y| x.title.cmp(&y.title));
        assert_eq!(all, [found(&b, None, Damage::Meta), found(&c, Some("charlie"), Damage::Secret)]);

        // 壊れた項目の操作は、その項目だけが失敗する。ほかの項目は今までどおり使える。
        assert!(matches!(vault.update(&b, &item("bravo", "x"), &mut OsRng), Err(VaultError::Corrupt(_))));
        assert!(matches!(vault.reveal(&c), Err(VaultError::Corrupt(_))));
        assert!(matches!(vault.update(&c, &item("charlie", "x"), &mut OsRng), Err(VaultError::Corrupt(_))));
        assert_eq!(vault.reveal(&a).unwrap().password, "pw-a");
        vault.update(&a, &item("alpha", "pw-a2"), &mut OsRng).unwrap();
        // パスキーの一覧と作成も、壊れた項目で止まらない。
        assert!(vault.passkeys().unwrap().is_empty());
        vault.create_passkey("example.com", "alice", "Alice", b"u1", &[7u8; 32], 1, &mut OsRng).unwrap();
        assert_eq!(vault.passkeys().unwrap().len(), 1);

        // 壊れた項目は削除して片付けられる。再起動後も同じ。
        drop(vault);
        let mut vault = Vault::open(&dir.db(), se().unwrap()).unwrap();
        vault.unlock("test").unwrap();
        assert_eq!(vault.list_report().unwrap().damaged.len(), 1);
        vault.delete(&b).unwrap();
        vault.delete(&c).unwrap();
        assert!(vault.list_report().unwrap().damaged.is_empty());
        assert!(vault.damaged().unwrap().is_empty());
        assert_eq!(vault.list().unwrap().len(), 2);
    }

    #[test]
    fn a_damaged_recovery_wrap_is_found_and_repaired_before_recovery_is_needed() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("damaged-wrap");
        let (mut vault, shares) = Vault::create(&dir.db(), provider, AUTO, &mut OsRng).unwrap();
        let a = vault.add(&item("alpha", "pw-a"), &mut OsRng).unwrap();
        let b = vault.add(&item("bravo", "pw-b"), &mut OsRng).unwrap();
        damage(&vault, &b, |row| flip_recovery_wrap(&mut row.secret));

        // ふだんの操作では気付かない。点検では見つかる。
        assert!(vault.list_report().unwrap().damaged.is_empty());
        assert_eq!(vault.reveal(&b).unwrap().password, "pw-b");
        assert_eq!(vault.damaged().unwrap(), [found(&b, Some("bravo"), Damage::RecoveryOnly)]);

        // 直すと、中身はそのままで、復旧でも失われない。
        assert_eq!(vault.repair_recovery(&mut OsRng).unwrap(), [found(&b, Some("bravo"), Damage::RecoveryOnly)]);
        assert!(vault.damaged().unwrap().is_empty());
        assert!(vault.repair_recovery(&mut OsRng).unwrap().is_empty());
        assert_eq!(vault.reveal(&b).unwrap().password, "pw-b");
        drop(vault);
        let two: Vec<&str> = vec![&shares[0], &shares[1]];
        let (vault, _, skipped) = Vault::recover_report(&dir.db(), se().unwrap(), &two, AUTO, &mut OsRng).unwrap();
        assert!(skipped.is_empty());
        assert_eq!(vault.reveal(&a).unwrap().password, "pw-a");
        assert_eq!(vault.reveal(&b).unwrap().password, "pw-b");
    }

    #[test]
    fn recovery_carries_over_what_it_can_and_reports_the_rest() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("damaged-recover");
        let (mut vault, shares) = Vault::create(&dir.db(), provider, AUTO, &mut OsRng).unwrap();
        let a = vault.add(&item("alpha", "pw-a"), &mut OsRng).unwrap();
        let b = vault.add(&item("bravo", "pw-b"), &mut OsRng).unwrap();
        let c = vault.add(&item("charlie", "pw-c"), &mut OsRng).unwrap();
        // b は秘密の復旧用の鍵包が、c は題名などの暗号文が壊れている。
        let kept_b = damage(&vault, &b, |row| flip_recovery_wrap(&mut row.secret));
        let kept_c = damage(&vault, &c, |row| flip_last(&mut row.meta));
        drop(vault);

        let two: Vec<&str> = vec![&shares[0], &shares[2]];
        let (mut vault, new_shares, mut skipped) =
            Vault::recover_report(&dir.db(), se().unwrap(), &two, AUTO, &mut OsRng).unwrap();
        skipped.sort_by(|x, y| x.title.cmp(&y.title));
        assert_eq!(skipped, [found(&c, None, Damage::Meta), found(&b, Some("bravo"), Damage::Secret)]);
        // 読めた項目は復旧できている。
        assert_eq!(vault.reveal(&a).unwrap().password, "pw-a");
        assert_eq!(vault.list().unwrap().len(), 1);
        // 読めなかった項目は、暗号文を捨てずに元のまま残し、一覧では「読めない項目」として数える。
        assert_eq!(vault.store.record(&b).unwrap(), Some(kept_b));
        assert_eq!(vault.store.record(&c).unwrap(), Some(kept_c));
        assert_eq!(vault.list_report().unwrap().damaged.len(), 2);
        vault.delete(&b).unwrap();
        vault.delete(&c).unwrap();
        assert!(vault.list_report().unwrap().damaged.is_empty());
        drop(vault);

        // 以前からの呼び出し方でも、同じように先へ進む。
        let new_two: Vec<&str> = vec![&new_shares[0], &new_shares[1]];
        let (vault, _) = Vault::recover(&dir.db(), se().unwrap(), &new_two, AUTO, &mut OsRng).unwrap();
        assert_eq!(vault.reveal(&a).unwrap().password, "pw-a");
    }

    #[test]
    fn rotating_recovery_keeps_damaged_items_untouched_and_reports_them() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("damaged-rotate");
        let (mut vault, _) = Vault::create(&dir.db(), provider, AUTO, &mut OsRng).unwrap();
        let a = vault.add(&item("alpha", "pw-a"), &mut OsRng).unwrap();
        let b = vault.add(&item("bravo", "pw-b"), &mut OsRng).unwrap();
        let c = vault.add(&item("charlie", "pw-c"), &mut OsRng).unwrap();
        let kept = damage(&vault, &a, |row| flip_last(&mut row.secret));
        // c は復旧用の鍵包だけが壊れている。作り直しで鍵包を作り直すので、直る。
        damage(&vault, &c, |row| flip_recovery_wrap(&mut row.meta));

        let (new_shares, skipped) = vault.rotate_recovery_report(&mut OsRng).unwrap();
        assert_eq!(skipped, [found(&a, Some("alpha"), Damage::Secret)]);
        assert_eq!(vault.store.record(&a).unwrap(), Some(kept.clone()), "the damaged row is neither rewritten nor dropped");
        assert_eq!(vault.damaged().unwrap(), [found(&a, Some("alpha"), Damage::Secret)]);
        assert_eq!(vault.list().unwrap().len(), 3);
        // 以前からの呼び出し方でも止まらない。
        let newer_shares = vault.rotate_recovery(&mut OsRng).unwrap();
        assert_eq!(vault.store.record(&a).unwrap(), Some(kept));
        drop(vault);

        // 新しい断片で、読めた項目は復旧できる。作り直す前の断片は使えない。
        let stale: Vec<&str> = vec![&new_shares[0], &new_shares[1]];
        assert!(Vault::recover(&dir.db(), se().unwrap(), &stale, AUTO, &mut OsRng).is_err());
        let two: Vec<&str> = vec![&newer_shares[0], &newer_shares[1]];
        let (vault, _, skipped) = Vault::recover_report(&dir.db(), se().unwrap(), &two, AUTO, &mut OsRng).unwrap();
        assert_eq!(skipped.iter().map(|d| d.id.as_str()).collect::<Vec<_>>(), [a.as_str()]);
        assert_eq!(vault.reveal(&b).unwrap().password, "pw-b");
        assert_eq!(vault.reveal(&c).unwrap().password, "pw-c");
    }

    #[test]
    fn a_backup_with_a_damaged_item_restores_the_rest() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("damaged-backup");
        let (mut vault, shares) = Vault::create(&dir.db(), provider, AUTO, &mut OsRng).unwrap();
        let a = vault.add(&item("alpha", "pw-a"), &mut OsRng).unwrap();
        let b = vault.add(&item("bravo", "pw-b"), &mut OsRng).unwrap();
        let kept = damage(&vault, &b, |row| flip_recovery_wrap(&mut row.meta));
        let bytes = vault.export_backup().unwrap();
        let two: Vec<&str> = vec![&shares[0], &shares[1]];

        let new_device = TempDir::new("damaged-backup-restore");
        let (restored, _, skipped) =
            Vault::restore_from_backup_report(&new_device.db(), se().unwrap(), &bytes, &two, AUTO, &mut OsRng).unwrap();
        assert_eq!(skipped, [found(&b, None, Damage::Meta)]);
        assert_eq!(restored.reveal(&a).unwrap().password, "pw-a");
        assert_eq!(restored.store.record(&b).unwrap(), Some(kept), "the unreadable row is carried over as it was");
        assert_eq!(restored.list_report().unwrap().damaged, [found(&b, None, Damage::Meta)]);

        // 以前からの呼び出し方でも、読める項目は復元できる。
        let other = TempDir::new("damaged-backup-restore-2");
        let (restored, _) = Vault::restore_from_backup(&other.db(), se().unwrap(), &bytes, &two, AUTO, &mut OsRng).unwrap();
        assert_eq!(restored.list().unwrap().len(), 1);
    }

    #[test]
    fn creation_guards() {
        let Some(provider) = se() else { return };
        let dir = TempDir::new("guards");
        assert!(!Vault::<SecureEnclave>::exists(&dir.db()));
        assert!(matches!(Vault::open(&dir.db(), se().unwrap()), Err(VaultError::NoVault)));
        Vault::create(&dir.db(), provider, AUTO, &mut OsRng).unwrap();
        assert!(Vault::<SecureEnclave>::exists(&dir.db()));
        assert!(matches!(
            Vault::create(&dir.db(), se().unwrap(), AUTO, &mut OsRng),
            Err(VaultError::AlreadyExists)
        ));
    }
}
