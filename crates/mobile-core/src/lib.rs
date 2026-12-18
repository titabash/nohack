//! モバイルアプリ（iOS の SwiftUI、のちに Android の Kotlin）から使うコア。
//!
//! 暗号・Vault・復旧断片の処理は、デスクトップと同じ Rust の実装をそのまま使う。画面と OS の
//! 連携（自動入力など）だけを各 OS のネイティブで書き、この層を UniFFI で呼ぶ。
//! 画面側は鍵も Vault も持たない。
//!
//! 鍵の保護は、実機では Secure Enclave（本人確認つき）。iOS のシミュレーターには Secure
//! Enclave がないため、シミュレーター向けのビルドだけがソフトウェア鍵を使う（画面の確認用。
//! 実機のビルドには入らず、実機で黙ってソフトウェア鍵に切り替えることもしない）。
//!
//! 未監査。

#![forbid(unsafe_code)]

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};

use hardware_security::KeyProtection;
use rand_core::{OsRng, RngCore};
use recovery_engine::kit;
use recovery_engine::placement::{self, ShareStore, Tier};
use recovery_engine::RecoveryError;
use vault_core::device_store::DeviceShareStore;
#[cfg(any(target_os = "macos", target_os = "ios"))]
use vault_core::keychain_store::KeychainShareStore;
use vault_core::{ItemInput, Vault, VaultError};
use zeroize::Zeroizing;

#[cfg(target_os = "android")]
mod android_keys;
mod approval;
mod import;
mod shared;
#[cfg(target_os = "android")]
pub use android_keys::*;
pub use approval::*;
pub use shared::*;

uniffi::setup_scaffolding!();

// ソフトウェア鍵を使うのは、シミュレーター向けのビルドと、このクレート自身のテストだけ。
#[cfg(any(test, all(target_os = "ios", target_abi = "sim")))]
type Platform = hardware_security::InsecureSoftwareKeys;
#[cfg(all(not(test), target_os = "android"))]
type Platform = android_keys::AndroidKeys;
#[cfg(all(
    not(any(test, target_os = "android", all(target_os = "ios", target_abi = "sim"))),
    any(target_os = "macos", target_os = "ios", windows)
))]
type Platform = hardware_security::PlatformKeys;
// ハードウェア鍵ストアのない OS（Linux など）。Android の結び付けコードを作るとき、ビルドする機械の上で
// コンパイルが通るためだけにある。どの操作も「使えない」と答え、platform() も必ず断る。
#[cfg(not(any(test, target_os = "android", target_os = "macos", target_os = "ios", windows)))]
type Platform = NoHardwareKeys;

#[cfg(not(any(test, target_os = "android", target_os = "macos", target_os = "ios", windows)))]
struct NoHardwareKeys;

#[cfg(not(any(test, target_os = "android", target_os = "macos", target_os = "ios", windows)))]
impl hardware_security::HardwareKeyProvider for NoHardwareKeys {
    fn generate(
        &self,
        _purpose: hardware_security::KeyPurpose,
        _protection: hardware_security::KeyProtection,
    ) -> Result<hardware_security::KeyHandle, hardware_security::HardwareError> {
        Err(hardware_security::HardwareError::Unavailable)
    }
    fn public_key(&self, _key: &hardware_security::KeyHandle) -> Result<Vec<u8>, hardware_security::HardwareError> {
        Err(hardware_security::HardwareError::Unavailable)
    }
    fn sign(&self, _key: &hardware_security::KeyHandle, _message: &[u8], _reason: &str) -> Result<Vec<u8>, hardware_security::HardwareError> {
        Err(hardware_security::HardwareError::Unavailable)
    }
    fn key_agreement(
        &self,
        _key: &hardware_security::KeyHandle,
        _peer_public_key: &[u8],
        _reason: &str,
    ) -> Result<Zeroizing<[u8; 32]>, hardware_security::HardwareError> {
        Err(hardware_security::HardwareError::Unavailable)
    }
}

// 鍵を守る仕組みについての、画面に出す文言。
/// 直前の失敗が「鍵が無効になった」（Android で、画面ロックを外した・設定し直したなど）なら、その説明。
/// やり直しても開かないので、復旧のしかたを伝える。
#[cfg(target_os = "android")]
fn key_invalidated() -> Option<&'static str> {
    android_keys::take_invalidated().then(|| {
        i18n::tr!(
            "画面ロックの設定が変わったため、この端末の鍵が使えなくなりました。Vault は復旧断片で復旧してください（パソコンの承認に使っていた場合は、登録し直してください）。",
            "This device's key can no longer be used because the screen lock settings changed. Restore your vault with your recovery shares (if you approve actions for your computer, pair this device again)."
        )
    })
}
#[cfg(not(target_os = "android"))]
fn key_invalidated() -> Option<&'static str> {
    None
}
#[cfg(target_os = "android")]
pub(crate) fn key_store_failed() -> &'static str {
    key_invalidated().unwrap_or(i18n::tr!("端末の鍵ストアの操作に失敗しました。", "The device key store operation failed."))
}
#[cfg(not(target_os = "android"))]
pub(crate) fn key_store_failed() -> &'static str {
    i18n::tr!("Secure Enclave の操作に失敗しました。", "The Secure Enclave operation failed.")
}
#[cfg(all(not(test), target_os = "android"))]
fn key_store_unavailable() -> &'static str {
    i18n::tr!("端末の鍵ストアを使えません。画面ロックが設定されているか確かめてください。ソフトウェアの鍵には切り替えません。", "The device key store is unavailable. Check that a screen lock is set. NoHack does not fall back to software keys.")
}
#[cfg(not(any(test, target_os = "android", all(target_os = "ios", target_abi = "sim"))))]
fn key_store_unavailable() -> &'static str {
    i18n::tr!("この端末では Secure Enclave を使えません。ソフトウェアの鍵には切り替えません。", "The Secure Enclave is unavailable on this device. NoHack does not fall back to software keys.")
}

fn platform() -> Result<Platform, MobileError> {
    #[cfg(any(test, all(target_os = "ios", target_abi = "sim")))]
    return Ok(Platform::default());
    #[cfg(not(any(test, target_os = "android", target_os = "macos", target_os = "ios", windows)))]
    return Err(MobileError::failed(key_store_unavailable()));
    #[cfg(all(not(any(test, all(target_os = "ios", target_abi = "sim"))), any(target_os = "android", target_os = "macos", target_os = "ios", windows)))]
    Platform::new().map_err(|_| MobileError::failed(key_store_unavailable()))
}

/// 端末の外の置き場所（復旧断片を預ける先）。iOS は iCloud キーチェーン。Android には、まだない。
#[cfg(any(target_os = "macos", target_os = "ios"))]
fn clouds() -> Vec<Box<dyn ShareStore>> {
    vec![Box::new(KeychainShareStore::icloud())]
}
#[cfg(not(any(target_os = "macos", target_os = "ios")))]
fn clouds() -> Vec<Box<dyn ShareStore>> {
    Vec::new()
}

/// この端末と、端末の外の置き場所のすべて。
fn everywhere<'a>(device: &'a dyn ShareStore, clouds: &'a [Box<dyn ShareStore>]) -> Vec<&'a dyn ShareStore> {
    std::iter::once(device).chain(clouds.iter().map(|c| c.as_ref())).collect()
}

/// 人が使う端末なので、使うたびに本人確認を求める（Face ID / Touch ID、使えなければパスコード）。
const PROTECTION: KeyProtection = KeyProtection::UserVerification;
fn unlock_reason() -> &'static str {
    i18n::tr!("Vault のロックを解除", "Unlock your vault")
}

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum MobileError {
    /// 施錠されている。解錠画面へ戻す。
    #[error("locked")]
    Locked,
    /// 利用者が本人確認を取り消した。エラーとしては見せない。
    #[error("cancelled")]
    Cancelled,
    /// 利用者に見せてよい説明つきの失敗。
    // 欄の名前は `message` にしない（Kotlin の例外の `message` とぶつかる）。
    #[error("{detail}")]
    Failed { detail: String },
}

impl MobileError {
    fn failed(message: &str) -> Self {
        Self::Failed { detail: message.to_owned() }
    }
}

impl From<VaultError> for MobileError {
    fn from(e: VaultError) -> Self {
        let message = match e {
            VaultError::Locked => return Self::Locked,
            VaultError::UserVerification => return Self::Cancelled,
            VaultError::AlreadyExists => i18n::tr!("Vault は既に作成されています。", "A vault already exists."),
            VaultError::NoVault => i18n::tr!("Vault がまだありません。", "There is no vault yet."),
            VaultError::Unlock => key_invalidated()
                .unwrap_or(i18n::tr!("この端末の鍵ではこの Vault を開けません。復旧断片で復旧してください。", "This device's key cannot open this vault. Restore it with your recovery shares.")),
            VaultError::NotFound => i18n::tr!("項目が見つかりません。", "Item not found."),
            VaultError::InvalidIcon => i18n::tr!("サイトのアイコンを読み込めませんでした。", "Could not load the site icon."),
            VaultError::Recovery(RecoveryError::MalformedShare) => {
                i18n::tr!("復旧断片の形式が正しくありません。書き写しの誤りがないか確かめてください。", "The recovery share is not valid. Check it for copying mistakes.")
            }
            VaultError::Recovery(RecoveryError::NotEnoughShares { .. }) => i18n::tr!("復旧断片が足りません。異なる断片が 2 個必要です。", "Not enough recovery shares. Two different shares are needed."),
            VaultError::Recovery(_) => i18n::tr!("この断片ではこの Vault を復旧できません。", "These shares cannot restore this vault."),
            VaultError::Corrupt(_) => i18n::tr!("Vault のデータを検証できません。", "The vault data could not be verified."),
            VaultError::Storage(_) => i18n::tr!("データベースの読み書きに失敗しました。", "Reading or writing the database failed."),
            VaultError::Hardware(_) => key_store_failed(),
            VaultError::Passkey(_) => i18n::tr!("パスキーの処理に失敗しました。", "The passkey operation failed."),
        };
        Self::failed(message)
    }
}

#[derive(uniffi::Record)]
pub struct VaultStatus {
    pub exists: bool,
    pub unlocked: bool,
}

/// 一覧に出す項目。パスワードは含まない。
#[derive(uniffi::Record)]
pub struct Item {
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub has_totp: bool,
    pub has_passkey: bool,
    /// 同梱しているサービスのロゴ。あればこれを出す。
    pub brand: Option<BrandIcon>,
    /// サイトから取ったアイコン（64×64 の PNG）。ロゴがないときに出す。空なら頭文字の箱。
    pub icon: Vec<u8>,
}

/// サービスのロゴ（24×24 の SVG の path と、暗い画面向けに整えた色）。
#[derive(uniffi::Record, Clone)]
pub struct BrandIcon {
    pub title: String,
    pub path: String,
    /// ロゴの色（#RRGGBB）。
    pub fg: String,
    /// ロゴを置く箱の色（#RRGGBB）。
    pub bg: String,
}

impl From<brand_icons::BrandIcon> for BrandIcon {
    fn from(b: brand_icons::BrandIcon) -> Self {
        Self { title: b.title, path: b.path, fg: b.fg, bg: b.bg }
    }
}

/// URL から、同梱しているサービスのロゴを引く。通信はしない。
#[uniffi::export]
pub fn brand_icon(url: String) -> Option<BrandIcon> {
    brand_icons::lookup(&url).map(Into::into)
}

/// アイコンを探しに行くページ（そのサイトの最上位、https）。社内の名前などには None。
#[uniffi::export]
pub fn icon_home_page(url: String) -> Option<String> {
    site_icon::home_page(&url)
}

/// ページの HTML から、アイコンの候補の URL を、よさそうな順に返す（https だけ）。
/// `page_url` は、転送されたあとの最終的なページの URL。
#[uniffi::export]
pub fn icon_candidates(page_url: String, html: String) -> Vec<String> {
    site_icon::candidates(&page_url, &html)
}

/// 表示言語を決める（端末の言語タグ。"ja-JP"、"en-US" など）。日本語以外は英語になる。
/// アプリが起動時に 1 回呼ぶ。呼ばなければ英語。
#[uniffi::export]
pub fn set_language(tag: String) {
    i18n::set_language(&tag);
}

/// 見出しに出すサイト名（登録ドメイン。`accounts.google.com` → `google.com`）。
#[uniffi::export]
pub fn site_name(url: String) -> String {
    site_icon::site_name(&url)
}

/// 取ってきてよい大きさの上限（バイト）。これを超えたら読むのをやめる。
#[uniffi::export]
pub fn icon_max_bytes() -> u32 {
    site_icon::MAX_BYTES as u32
}

/// OS に登録するパスキーの情報。秘密鍵は含まない。
#[derive(uniffi::Record)]
pub struct PasskeyInfo {
    pub item_id: String,
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub user_name: String,
    pub user_handle: Vec<u8>,
}

/// パスキーを作ったときに OS へ返すもの。
#[derive(uniffi::Record)]
pub struct PasskeyRegistration {
    pub credential_id: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

/// パスキーでログインするときに OS へ返すもの。
#[derive(uniffi::Record)]
pub struct PasskeyAssertion {
    pub credential_id: Vec<u8>,
    pub user_handle: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub signature: Vec<u8>,
}

#[derive(uniffi::Record)]
pub struct ItemForm {
    pub title: String,
    pub username: String,
    pub url: String,
    pub password: String,
    pub notes: String,
    /// 確認コード（2FA）の秘密鍵、または otpauth:// の URI。なければ空。
    pub totp: String,
}

#[derive(uniffi::Record)]
pub struct ItemSecret {
    pub password: String,
    pub notes: String,
    pub totp: String,
}

/// まだ保存していない秘密鍵（QR から読んだ直後など）のコードを出して、正しいか確かめる。
#[uniffi::export]
pub fn totp_preview(secret: String) -> Result<TotpCode, MobileError> {
    let t = totp::Totp::parse(secret.trim()).map_err(|_| MobileError::failed(i18n::tr!("2FA の秘密鍵の形式が正しくありません。", "The 2FA setup key is not valid.")))?;
    let c = t.at(now());
    Ok(TotpCode { code: c.code, seconds_left: c.seconds_left, period: c.period })
}

/// いまの確認コードと、あと何秒で切り替わるか。
#[derive(uniffi::Record)]
pub struct TotpCode {
    pub code: String,
    pub seconds_left: u64,
    pub period: u64,
}

/// 復旧断片をどこに預けたかと、利用者が控える必要がある断片。
#[derive(uniffi::Record)]
pub struct RecoveryInfo {
    /// 利用者が控える断片。空なら何も控えなくてよい。
    pub manual: Vec<String>,
    /// 自動で預けた先の名前。
    pub stored_in: Vec<String>,
    /// "manual" | "single_cloud" | "two_clouds"
    pub tier: String,
}

#[derive(uniffi::Object)]
pub struct MobileVault {
    dir: PathBuf,
    vault: Mutex<Option<Vault<Platform>>>,
}

impl MobileVault {
    fn path(&self) -> PathBuf {
        self.dir.join("vault.db")
    }

    fn lock_state(&self) -> MutexGuard<'_, Option<Vault<Platform>>> {
        self.vault.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn with_vault<T>(&self, f: impl FnOnce(&mut Vault<Platform>) -> Result<T, VaultError>) -> Result<T, MobileError> {
        let mut state = self.lock_state();
        let vault = state.as_mut().ok_or(MobileError::Locked)?;
        f(vault).map_err(Into::into)
    }

    /// 復旧断片を預ける。預けられなかった分だけを利用者に見せる。
    fn place_shares(&self, vault_id: &str, shares: Vec<Zeroizing<String>>) -> Result<RecoveryInfo, MobileError> {
        let device = DeviceShareStore::new(platform()?, &self.dir);
        let clouds = clouds();
        let cloud_refs: Vec<&dyn ShareStore> = clouds.iter().map(|c| c.as_ref()).collect();
        // 先に新しい断片を書き、うまく書けたあとで古いものを片付ける（途中で止まっても、預け先が空にならないように）。
        let placed = placement::replace(vault_id, shares, &device, &cloud_refs, &everywhere(&device, &clouds));
        // 控える断片が残っている間は、一覧で「復旧の備えがまだ」と知らせる。
        if placed.manual.is_empty() {
            kit::clear_pending(&self.dir);
        } else {
            kit::mark_pending(&self.dir);
        }
        Ok(RecoveryInfo {
            manual: placed.manual.iter().map(|s| s.to_string()).collect(),
            stored_in: placed.stored_in,
            tier: match placed.tier {
                Tier::Manual => "manual",
                Tier::SingleCloud => "single_cloud",
                Tier::TwoClouds => "two_clouds",
            }
            .to_owned(),
        })
    }
}

fn input(form: ItemForm) -> Result<ItemInput, MobileError> {
    let totp = form.totp.trim().to_owned();
    if !totp.is_empty() && totp::Totp::parse(&totp).is_err() {
        return Err(MobileError::failed(i18n::tr!("2FA の秘密鍵の形式が正しくありません。英数字の秘密鍵か、otpauth:// で始まる文字列を入れてください。", "The 2FA setup key is not valid. Enter the letters-and-digits key, or a link that starts with otpauth://.")));
    }
    Ok(ItemInput { title: form.title, username: form.username, url: form.url, password: form.password, notes: form.notes, totp })
}

fn now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[uniffi::export]
impl MobileVault {
    /// `data_dir` は、アプリのデータ置き場（なければ作る）。
    #[uniffi::constructor]
    pub fn new(data_dir: String) -> Result<Arc<Self>, MobileError> {
        let dir = Path::new(&data_dir).to_owned();
        std::fs::create_dir_all(&dir).map_err(|_| MobileError::failed(i18n::tr!("データ置き場を作れません。", "Could not create the data folder.")))?;
        Ok(Arc::new(Self { dir, vault: Mutex::new(None) }))
    }

    pub fn status(&self) -> VaultStatus {
        VaultStatus { exists: Vault::<Platform>::exists(&self.path()), unlocked: self.lock_state().is_some() }
    }

    /// 新しい Vault を作る（解錠済みになる）。
    pub fn create(&self) -> Result<RecoveryInfo, MobileError> {
        let (vault, shares) = Vault::create(&self.path(), platform()?, PROTECTION, &mut OsRng)?;
        let vault_id = vault.vault_id().to_owned();
        *self.lock_state() = Some(vault);
        self.place_shares(&vault_id, shares)
    }

    /// 本人確認（Face ID など）をして解錠する。確認の画面が出ている間は状態の鍵を握らない。
    pub fn unlock(&self) -> Result<(), MobileError> {
        let mut vault = Vault::open(&self.path(), platform()?)?;
        vault.unlock(unlock_reason())?;
        *self.lock_state() = Some(vault);
        Ok(())
    }

    pub fn lock(&self) {
        *self.lock_state() = None;
    }

    pub fn list(&self) -> Result<Vec<Item>, MobileError> {
        self.with_vault(|v| {
            Ok(v.list()?
                .into_iter()
                .map(|i| Item {
                    brand: brand_icons::lookup(&i.url).map(Into::into),
                    id: i.id,
                    title: i.title,
                    username: i.username,
                    url: i.url,
                    has_totp: i.has_totp,
                    has_passkey: i.has_passkey,
                    icon: i.icon,
                })
                .collect())
        })
    }

    /// 取ってきたサイトのアイコンを、確かめて作り直してから項目に付ける。
    /// 画像として読めなければ false を返し、何も変えない。
    pub fn set_icon(&self, id: String, bytes: Vec<u8>) -> Result<bool, MobileError> {
        let Some(png) = site_icon::sanitize(&bytes) else { return Ok(false) };
        self.with_vault(|v| v.set_icon(&id, &png, &mut OsRng))?;
        Ok(true)
    }

    pub fn add(&self, form: ItemForm) -> Result<String, MobileError> {
        let input = input(form)?;
        self.with_vault(|v| v.add(&input, &mut OsRng))
    }

    /// 移行の確かめ待ち（[`import::import_preview`]）を、この端末の Vault に保存する。保存した数を返す。
    pub fn import_commit(&self, include_duplicates: bool) -> Result<u32, MobileError> {
        let items = import::take(include_duplicates)?;
        self.with_vault(|v| {
            for item in &items {
                v.add(item, &mut OsRng)?;
            }
            Ok(items.len() as u32)
        })
    }

    pub fn update(&self, id: String, form: ItemForm) -> Result<(), MobileError> {
        let input = input(form)?;
        self.with_vault(|v| v.update(&id, &input, &mut OsRng))
    }

    /// 登録済みのパスキー（OS の候補に出すため）。
    pub fn passkeys(&self) -> Result<Vec<PasskeyInfo>, MobileError> {
        self.with_vault(|v| {
            Ok(v.passkeys()?
                .into_iter()
                .map(|(item_id, p)| PasskeyInfo {
                    item_id,
                    credential_id: p.credential_id.clone(),
                    rp_id: p.rp_id.clone(),
                    user_name: p.user_name.clone(),
                    user_handle: p.user_handle.clone(),
                })
                .collect())
        })
    }

    /// サイトでパスキーを作る。同じサイトとユーザー名の項目があればそこに足し、なければ新しい項目を作る。
    pub fn passkey_create(
        &self,
        rp_id: String,
        user_name: String,
        display_name: String,
        user_handle: Vec<u8>,
        client_data_hash: Vec<u8>,
    ) -> Result<PasskeyRegistration, MobileError> {
        let registration = self.with_vault(|v| {
            v.create_passkey(&rp_id, &user_name, &display_name, &user_handle, &client_data_hash, now(), &mut OsRng)
        })?;
        Ok(PasskeyRegistration { credential_id: registration.credential_id, attestation_object: registration.attestation_object })
    }

    /// パスキーでログインする（署名する）。
    pub fn passkey_assert(&self, rp_id: String, credential_id: Vec<u8>, client_data_hash: Vec<u8>) -> Result<PasskeyAssertion, MobileError> {
        let a = self.with_vault(|v| v.sign_passkey(&rp_id, &credential_id, &client_data_hash))?;
        Ok(PasskeyAssertion { credential_id: a.credential_id, user_handle: a.user_handle, authenticator_data: a.authenticator_data, signature: a.signature })
    }

    pub fn remove_passkey(&self, item_id: String, credential_id: Vec<u8>) -> Result<(), MobileError> {
        self.with_vault(|v| v.remove_passkey(&item_id, &credential_id, &mut OsRng))
    }

    pub fn delete(&self, id: String) -> Result<(), MobileError> {
        self.with_vault(|v| v.delete(&id))
    }

    /// 項目のパスワードとメモ。編集画面を開いたときと、コピーするときにだけ呼ぶ。
    pub fn reveal(&self, id: String) -> Result<ItemSecret, MobileError> {
        self.with_vault(|v| {
            let secret = v.reveal(&id)?;
            Ok(ItemSecret { password: secret.password.clone(), notes: secret.notes.clone(), totp: secret.totp.clone() })
        })
    }

    /// 項目の確認コード（2FA）。コードは Vault を開いたまま、その場で計算する。
    pub fn totp_code(&self, id: String) -> Result<TotpCode, MobileError> {
        self.with_vault(|v| {
            let secret = v.reveal(&id)?;
            if secret.totp.is_empty() {
                return Ok(None);
            }
            Ok(totp::Totp::parse(&secret.totp).ok().map(|t| t.at(now())))
        })
        .and_then(|code| match code {
            Some(c) => Ok(TotpCode { code: c.code, seconds_left: c.seconds_left, period: c.period }),
            None => Err(MobileError::failed(i18n::tr!("この項目には 2FA が設定されていません。", "This item has no 2FA set up."))),
        })
    }

    /// 実機での自動確認の後始末。預けた復旧断片を消し、データを削除する。デバッグビルドだけ。
    /// UniFFI の橋渡しは常に作られるので、関数は残し、リリースビルドでは何もせず断る。
    pub fn destroy_for_testing(&self) -> Result<(), MobileError> {
        if !cfg!(debug_assertions) {
            return Err(MobileError::failed(i18n::tr!("デバッグビルドでだけ使えます。", "Only available in debug builds.")));
        }
        if let Some(vault_id) = Vault::<Platform>::stored_vault_id(&self.path()) {
            let device = DeviceShareStore::new(platform()?, &self.dir);
            placement::clear(&vault_id, &everywhere(&device, &clouds()));
        }
        *self.lock_state() = None;
        std::fs::remove_dir_all(&self.dir).map_err(|_| MobileError::failed(i18n::tr!("データを消せません。", "Could not delete the data.")))
    }

    /// 復旧断片で Vault を開き直し、この端末の新しい鍵に結び付ける。
    /// この端末に預けてある断片があれば、それも使う（入力するのは残りだけでよい）。
    ///
    /// `shares` には、復旧キットの文章をそのまま入れてもよい（断片だけを拾う）。
    pub fn recover(&self, shares: Vec<String>) -> Result<RecoveryInfo, MobileError> {
        let mut inputs: Vec<Zeroizing<String>> = Vec::new();
        for raw in shares.into_iter().map(Zeroizing::new) {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                continue;
            }
            let found = kit::find_shares(trimmed);
            if found.is_empty() {
                // 断片として読めない入力は、そのまま渡す（形式の誤りを、復旧の側で知らせる）。
                inputs.push(Zeroizing::new(trimmed.to_owned()));
            } else {
                inputs.extend(found);
            }
        }
        let mut shares = inputs;
        let vault_id = Vault::<Platform>::stored_vault_id(&self.path()).ok_or(VaultError::NoVault)?;
        let device = DeviceShareStore::new(platform()?, &self.dir);
        shares.extend(placement::collect(&vault_id, &everywhere(&device, &clouds())));
        // 復旧はファイルを開き直すので、開いている Vault を先に閉じる。
        *self.lock_state() = None;
        let refs: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
        let (vault, new_shares) = Vault::recover(&self.path(), platform()?, &refs, PROTECTION, &mut OsRng)?;
        *self.lock_state() = Some(vault);
        self.place_shares(&vault_id, new_shares)
    }

    /// 利用者に渡した復旧断片が、まだ控えられていないか。真の間は、一覧で知らせる。
    pub fn recovery_pending(&self) -> bool {
        kit::is_pending(&self.dir)
    }

    /// 利用者が復旧キットを保存した（控えた）。
    pub fn confirm_recovery(&self) {
        kit::clear_pending(&self.dir);
    }

    /// 復旧鍵を作り直し、断片を預け直す。控えるのを後回しにした利用者に、新しいキットを出すために使う。
    /// これまでの断片（古いキット）は使えなくなる。解錠していること。
    pub fn refresh_recovery(&self) -> Result<RecoveryInfo, MobileError> {
        let (vault_id, shares) = self.with_vault(|v| Ok((v.vault_id().to_owned(), v.rotate_recovery(&mut OsRng)?)))?;
        self.place_shares(&vault_id, shares)
    }

    /// 復旧キットの文章（いまの表示言語）。ファイルに保存する・共有する・印刷するのに使う。
    pub fn recovery_kit(&self, manual: Vec<String>, stored_in: Vec<String>) -> String {
        kit::text(&manual, &stored_in, i18n::is_ja()).to_string()
    }
}

/// 推測されにくいパスワードを作る。
#[uniffi::export]
pub fn generate_password(length: u32) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#$%&*+-=?@^_";
    let length = length.clamp(8, 128) as usize;
    // 256 を文字数で割り切れない分は捨てる（剰余の偏りを避ける）。
    let limit = 256 - (256 % CHARSET.len());
    let mut out = String::with_capacity(length);
    let mut buf = [0u8; 64];
    while out.len() < length {
        OsRng.fill_bytes(&mut buf);
        for &b in &buf {
            if usize::from(b) < limit && out.len() < length {
                out.push(char::from(CHARSET[usize::from(b) % CHARSET.len()]));
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn form(title: &str, password: &str) -> ItemForm {
        ItemForm { title: title.into(), username: "me".into(), url: "https://example.com".into(), password: password.into(), notes: "memo".into(), totp: String::new() }
    }

    #[test]
    fn create_use_lock_unlock_and_recover() {
        let dir = std::env::temp_dir().join(format!("nohack-mobile-{}", generate_password(12).replace(|c: char| !c.is_ascii_alphanumeric(), "x")));
        let vault = MobileVault::new(dir.to_string_lossy().into_owned()).unwrap();
        assert!(!vault.status().exists);
        assert!(matches!(vault.list(), Err(MobileError::Locked)));

        let info = vault.create().unwrap();
        // 署名していないテストでは iCloud キーチェーンを使えないので、2 個を利用者に見せる
        assert_eq!(info.tier, "manual");
        assert_eq!(info.manual.len(), 2);
        assert!(vault.status().exists && vault.status().unlocked);

        let id = vault.add(form("GitHub", "s3cret")).unwrap();
        vault.update(id.clone(), form("GitHub", "n3w")).unwrap();
        assert_eq!(vault.list().unwrap().len(), 1);
        assert_eq!(vault.reveal(id.clone()).unwrap().password, "n3w");

        // 2FA: 不正な秘密鍵は弾き、正しければコードが出る
        let mut bad = form("GitHub", "n3w");
        bad.totp = "!!!".into();
        assert!(vault.update(id.clone(), bad).is_err());
        assert!(vault.totp_code(id.clone()).is_err());
        let mut good = form("GitHub", "n3w");
        good.totp = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ".into();
        vault.update(id.clone(), good).unwrap();
        assert_eq!(vault.totp_code(id.clone()).unwrap().code.len(), 6);

        // パスキー: 同じサイト・ユーザー名の項目に足され、署名でき、画面から編集しても残る
        let hash = vec![9u8; 32];
        let reg = vault.passkey_create("example.com".into(), "me".into(), "Me".into(), b"handle".to_vec(), hash.clone()).unwrap();
        assert_eq!(vault.list().unwrap().len(), 1);
        assert!(vault.list().unwrap()[0].has_passkey);
        let listed = vault.passkeys().unwrap();
        assert_eq!(listed.len(), 1);
        assert_eq!(listed[0].item_id, id);
        assert_eq!(listed[0].credential_id, reg.credential_id);
        let asserted = vault.passkey_assert("example.com".into(), reg.credential_id.clone(), hash.clone()).unwrap();
        assert_eq!(asserted.user_handle, b"handle");
        assert!(vault.passkey_assert("evil.example".into(), reg.credential_id.clone(), hash.clone()).is_err());
        vault.update(id.clone(), form("GitHub", "n3w")).unwrap();
        assert_eq!(vault.passkeys().unwrap().len(), 1);
        // 別のユーザー名なら別の項目になる
        vault.passkey_create("example.com".into(), "other".into(), "O".into(), b"h2".to_vec(), hash).unwrap();
        let items = vault.list().unwrap();
        assert_eq!(items.len(), 2);
        // 後の確認を単純にするため、別項目は消しておく
        vault.delete(items.iter().find(|i| i.title == "example.com").unwrap().id.clone()).unwrap();
        assert_eq!(vault.list().unwrap().len(), 1);

        vault.lock();
        assert!(matches!(vault.reveal(id.clone()), Err(MobileError::Locked)));
        vault.unlock().unwrap();
        assert_eq!(vault.list().unwrap()[0].title, "GitHub");

        // この端末に預けた 1 個と、控えた 1 個で復旧できる
        let again = vault.recover(vec![info.manual[0].clone()]).unwrap();
        assert_eq!(again.manual.len(), 2);
        assert_eq!(vault.reveal(id.clone()).unwrap().password, "n3w");
        // 古い断片は使えなくなる
        assert!(vault.recover(vec![info.manual[1].clone()]).is_err());
        // 失敗した復旧の後は施錠されている。解錠すれば、データはそのまま残っている
        vault.unlock().unwrap();

        vault.delete(id).unwrap();
        assert!(vault.list().unwrap().is_empty());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn recovery_kit_pending_refresh_and_paste() {
        let dir = std::env::temp_dir().join(format!("nohack-mobile-kit-{}", generate_password(12).replace(|c: char| !c.is_ascii_alphanumeric(), "x")));
        let vault = MobileVault::new(dir.to_string_lossy().into_owned()).unwrap();
        assert!(!vault.recovery_pending());

        // 控える断片があるうちは「まだ」。控えたと答えると消える
        let first = vault.create().unwrap();
        assert_eq!(first.manual.len(), 2);
        assert!(vault.recovery_pending());
        vault.confirm_recovery();
        assert!(!vault.recovery_pending());
        let id = vault.add(form("GitHub", "s3cret")).unwrap();

        // 作り直すと新しい断片になり、また「まだ」に戻る
        let fresh = vault.refresh_recovery().unwrap();
        assert_eq!(fresh.manual.len(), 2);
        assert!(fresh.manual.iter().all(|s| !first.manual.contains(s)));
        assert!(vault.recovery_pending());
        assert_eq!(vault.reveal(id.clone()).unwrap().password, "s3cret");

        // 古い断片では復旧できない（古い 2 個をそろえても）
        assert!(vault.recover(first.manual.clone()).is_err());
        // 断片として読めない入力は、形式の誤りとして断る
        assert!(vault.recover(vec!["  nhr1-not-a-share  ".into()]).is_err());

        // キットの文章を 1 つの欄にそのまま貼り付けて復旧できる（どちらの言語でも拾える）
        let text = vault.recovery_kit(fresh.manual.clone(), fresh.stored_in.clone());
        for share in &fresh.manual {
            assert!(text.contains(share.as_str()));
        }
        let again = vault.recover(vec![format!("\n{text}\n"), String::new()]).unwrap();
        assert_eq!(again.manual.len(), 2);
        assert!(vault.recovery_pending());
        assert_eq!(vault.reveal(id).unwrap().password, "s3cret");

        // 施錠していると作り直せない
        vault.lock();
        assert!(matches!(vault.refresh_recovery(), Err(MobileError::Locked)));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn generated_passwords_have_the_requested_length() {
        assert_eq!(generate_password(20).chars().count(), 20);
        assert_eq!(generate_password(1).chars().count(), 8);
        assert_eq!(generate_password(999).chars().count(), 128);
    }
}
