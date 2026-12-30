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
#[cfg(all(not(test), any(target_os = "macos", target_os = "ios")))]
use vault_core::keychain_store::KeychainShareStore;
use vault_core::{ItemInput, Vault, VaultError};
use zeroize::Zeroizing;

#[cfg(target_os = "android")]
mod android_keys;
mod approval;
#[cfg(any(test, target_os = "android"))]
mod cloud_store;
mod guard;
mod import;
mod shared;
mod passkey_prompt;
mod sync;
#[cfg(target_os = "android")]
pub use android_keys::*;
pub use approval::*;
#[cfg(target_os = "android")]
pub use cloud_store::*;
pub use shared::*;
pub use sync::*;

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
            "画面ロックの設定が変わったため、この端末の鍵が使えなくなりました。解錠の画面の「復旧」から Vault を復旧してください（パソコンの承認に使っていた場合は、登録し直してください）。",
            "This device's key can no longer be used because the screen lock settings changed. Use Recover on the unlock screen to restore your vault (if you approve actions for your computer, pair this device again)."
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

/// 復旧に使うデータ（断片）が、この端末にも OS のクラウドにも足りない。確かめることを伝える。
#[cfg(target_os = "android")]
fn recovery_data_missing() -> &'static str {
    i18n::tr!(
        "復旧に使うデータが見つかりません。この端末に、Vault を作ったときと同じ Google アカウントでサインインしていること、画面ロックを設定していることを確かめてください。",
        "The recovery data was not found. Check that this device is signed in to the same Google account as when the vault was created, and that a screen lock is set."
    )
}
#[cfg(not(target_os = "android"))]
fn recovery_data_missing() -> &'static str {
    i18n::tr!(
        "復旧に使うデータが見つかりません。この iPhone に、Vault を作ったときと同じ Apple Account でサインインしていること、「設定 → 自分の名前 → iCloud → パスワード」（iCloud キーチェーン）がオンになっていることを確かめてください。",
        "The recovery data was not found. Check that this iPhone is signed in to the same Apple Account as when the vault was created, and that iCloud Keychain is on (Settings → your name → iCloud → Passwords)."
    )
}

fn platform() -> Result<Platform, MobileError> {
    #[cfg(any(test, all(target_os = "ios", target_abi = "sim")))]
    return Ok(Platform::default());
    #[cfg(not(any(test, target_os = "android", target_os = "macos", target_os = "ios", windows)))]
    return Err(MobileError::failed(key_store_unavailable()));
    #[cfg(all(not(any(test, all(target_os = "ios", target_abi = "sim"))), any(target_os = "android", target_os = "macos", target_os = "ios", windows)))]
    Platform::new().map_err(|_| MobileError::failed(key_store_unavailable()))
}

/// OS のクラウドの置き場所（復旧断片を預ける先）。利用者の OS のアカウントに載り、OAuth の登録は要らない。
/// iOS は iCloud キーチェーン、Android は Google の Block Store（アプリの起動時に登録されたもの）。
#[cfg(all(not(test), any(target_os = "macos", target_os = "ios")))]
pub(crate) fn os_cloud() -> Option<Box<dyn ShareStore>> {
    Some(Box::new(KeychainShareStore::icloud()))
}
#[cfg(all(not(test), target_os = "android"))]
pub(crate) fn os_cloud() -> Option<Box<dyn ShareStore>> {
    cloud_store::installed().map(|store| Box::new(store) as Box<dyn ShareStore>)
}
#[cfg(all(not(test), not(any(target_os = "macos", target_os = "ios", target_os = "android"))))]
pub(crate) fn os_cloud() -> Option<Box<dyn ShareStore>> {
    None
}

/// この端末と、端末の外の置き場所のすべて。
fn everywhere<'a>(device: &'a dyn ShareStore, clouds: &'a [Box<dyn ShareStore>]) -> Vec<&'a dyn ShareStore> {
    std::iter::once(device).chain(clouds.iter().map(|c| c.as_ref())).collect()
}

/// 人が使う端末なので、使うたびに本人確認を求める（Face ID / Touch ID、使えなければパスコード）。
const PROTECTION: KeyProtection = KeyProtection::UserVerification;

/// 承認・確認する端末としての開き方。スマートフォンのアプリは既定のまま使う。
#[derive(Clone, Copy, Debug)]
pub struct DeviceOptions {
    /// 新しく作る鍵の守り方。既定は、使うたびに本人確認を求める。
    pub protection: KeyProtection,
    /// 中継を使わず、直接の接続だけにする（検証用）。
    pub direct_only: bool,
    /// 預かった復旧断片を、OS の同期される置き場所に置いてよいか。偽なら、この端末の中だけに置く。
    pub synced_storage: bool,
}

impl Default for DeviceOptions {
    fn default() -> Self {
        Self { protection: PROTECTION, direct_only: false, synced_storage: true }
    }
}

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
                .unwrap_or(i18n::tr!("この端末の鍵ではこの Vault を開けません。解錠の画面の「復旧」から復旧してください。", "This device's key cannot open this vault. Use Recover on the unlock screen.")),
            VaultError::KeysChanged => i18n::tr!("確認している間に鍵が変わりました。もう一度お試しください。", "The keys changed in the meantime. Please try again."),
            VaultError::NotFound => i18n::tr!("項目が見つかりません。", "Item not found."),
            VaultError::InvalidIcon => i18n::tr!("サイトのアイコンを読み込めませんでした。", "Could not load the site icon."),
            VaultError::Recovery(RecoveryError::MalformedShare) => {
                i18n::tr!("復旧キットの内容を読み取れません。貼り付けた文章に誤りがないか確かめてください。", "The recovery kit could not be read. Check the text you pasted.")
            }
            VaultError::Recovery(RecoveryError::NotEnoughShares { .. }) => recovery_data_missing(),
            VaultError::Recovery(_) => i18n::tr!("見つかった復旧用のデータでは、この Vault を復旧できません。", "The recovery data that was found cannot restore this vault."),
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

/// 項目の、置き換えられた以前の値。
#[derive(uniffi::Record)]
pub struct PastValue {
    /// "password" | "totp" | "notes" | "username"
    pub field: String,
    pub value: String,
    /// その値が入力された時刻（UNIX 秒）。
    pub at: u64,
}

impl From<&vault_core::Past> for PastValue {
    fn from(p: &vault_core::Past) -> Self {
        Self { field: p.field.name().to_owned(), value: p.value.clone(), at: p.at / 1000 }
    }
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

/// 復旧断片をどこに預けたか。断片そのものは、画面には渡さない（利用者に控えさせるものはない）。
#[derive(uniffi::Record)]
pub struct RecoveryInfo {
    /// 自動で預けた先の名前。
    pub stored_in: Vec<String>,
    /// "incomplete"（預け先が足りない。端末を失うと復旧できない）| "single_cloud" | "two_clouds"
    pub tier: String,
}

#[derive(uniffi::Object)]
pub struct MobileVault {
    dir: PathBuf,
    inner: Arc<Mutex<sync::Inner>>,
    sync: sync::SyncSlot,
    /// テスト用の OS のクラウド（Block Store の代わり）。
    #[cfg(test)]
    cloud: Option<Arc<dyn cloud_store::PlatformCloudStore>>,
}

impl MobileVault {
    fn path(&self) -> PathBuf {
        self.dir.join("vault.db")
    }

    fn lock_state(&self) -> MutexGuard<'_, sync::Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn with_vault<T>(&self, f: impl FnOnce(&mut Vault<Platform>) -> Result<T, VaultError>) -> Result<T, MobileError> {
        let mut state = self.lock_state();
        let vault = state.vault.as_mut().ok_or(MobileError::Locked)?;
        f(vault).map_err(Into::into)
    }

    /// 項目を変える。変えられたら、同期しているほかの端末に知らせる。
    fn edit<T>(&self, f: impl FnOnce(&mut Vault<Platform>) -> Result<T, VaultError>) -> Result<T, MobileError> {
        let done = self.with_vault(f)?;
        self.changed();
        Ok(done)
    }

    /// 端末の外の置き場所（OS のクラウド）。テストでは、実物のキーチェーンにも Block Store にも触れない。
    fn clouds(&self) -> Vec<Box<dyn ShareStore>> {
        #[cfg(test)]
        return self.cloud.iter().map(|c| Box::new(cloud_store::BlockStoreShareStore(Arc::clone(c))) as Box<dyn ShareStore>).collect();
        #[cfg(not(test))]
        os_cloud().into_iter().collect()
    }

    /// 復旧断片を預ける。預け先のない断片は、利用者に渡さずに捨て、「復旧の備えがまだ」と覚えておく。
    fn place_shares(&self, vault_id: &str, shares: Vec<Zeroizing<String>>) -> Result<RecoveryInfo, MobileError> {
        let device = DeviceShareStore::new(platform()?, &self.dir);
        let clouds = self.clouds();
        let cloud_refs: Vec<&dyn ShareStore> = clouds.iter().map(|c| c.as_ref()).collect();
        // 先に新しい断片を書き、うまく書けたあとで古いものを片付ける（途中で止まっても、預け先が空にならないように）。
        let placed = placement::replace(vault_id, shares, &device, &cloud_refs, &everywhere(&device, &clouds));
        // 置き切れなかった断片がある間は、一覧で「復旧の備えがまだ」と知らせる。預け先がそろったら、
        // 復旧鍵を作り直して預け直す（`refresh_recovery`）。
        if placed.manual.is_empty() {
            kit::clear_pending(&self.dir);
        } else {
            kit::mark_pending(&self.dir);
        }
        // 置き切れなかった断片は、ここで消える（`Zeroizing`。画面にも、ファイルにも出さない）。
        drop(placed.manual);
        Ok(RecoveryInfo {
            stored_in: placed.stored_in,
            tier: match placed.tier {
                Tier::Manual => "incomplete",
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
        Ok(Arc::new(Self {
            dir,
            inner: Arc::default(),
            sync: sync::SyncSlot::default(),
            #[cfg(test)]
            cloud: None,
        }))
    }

    pub fn status(&self) -> VaultStatus {
        VaultStatus { exists: Vault::<Platform>::exists(&self.path()), unlocked: self.lock_state().vault.is_some() }
    }

    /// 新しい Vault を作る（解錠済みになる）。
    pub fn create(&self) -> Result<RecoveryInfo, MobileError> {
        let (vault, shares) = Vault::create(&self.path(), platform()?, PROTECTION, &mut OsRng)?;
        let vault_id = vault.vault_id().to_owned();
        self.lock_state().vault = Some(vault);
        self.place_shares(&vault_id, shares)
    }

    /// 本人確認（Face ID など）をして解錠する。確認の画面が出ている間は状態の鍵を握らない。
    pub fn unlock(&self) -> Result<(), MobileError> {
        let mut vault = Vault::open(&self.path(), platform()?)?;
        vault.unlock(unlock_reason())?;
        self.lock_state().vault = Some(vault);
        Ok(())
    }

    pub fn lock(&self) {
        self.close();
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
        self.edit(|v| v.set_icon(&id, &png, &mut OsRng))?;
        Ok(true)
    }

    pub fn add(&self, form: ItemForm) -> Result<String, MobileError> {
        let input = input(form)?;
        self.edit(|v| v.add(&input, &mut OsRng))
    }

    /// 移行: 書き出しファイル、または OS から直接受け取った CXF の JSON を読み、この端末の Vault の
    /// 今の項目と突き合わせて、取り込む前の確認を返す。
    pub fn import_preview(&self, data: Vec<u8>) -> Result<import::ImportPreview, MobileError> {
        let current = self.with_vault(|v| {
            v.list()?
                .into_iter()
                .map(|i| {
                    let s = v.reveal(&i.id)?;
                    Ok(importer::merge::Current {
                        secret: Some(importer::merge::CurrentSecret {
                            password: zeroize::Zeroizing::new(s.password.clone()),
                            notes: zeroize::Zeroizing::new(s.notes.clone()),
                            totp: zeroize::Zeroizing::new(s.totp.clone()),
                            passkey_ids: s.passkeys.iter().map(|p| p.credential_id.clone()).collect(),
                        }),
                        id: i.id,
                        url: i.url,
                        username: i.username,
                        title: i.title,
                    })
                })
                .collect::<Result<Vec<_>, VaultError>>()
        })?;
        import::preview(data, &current, true)
    }

    /// 移行の確かめ待ちを、この端末の Vault に保存する。足した・書き換えた項目の数を返す。
    pub fn import_commit(&self, conflicts: import::ImportChoice) -> Result<u32, MobileError> {
        use importer::merge::Step;
        let planned = import::take()?;
        self.edit(|v| {
            let mut saved = 0u32;
            for p in &planned {
                match p.step(conflicts.into()) {
                    Step::Add(item, passkeys) => {
                        let id = v.add(item, &mut OsRng)?;
                        for pk in passkeys {
                            v.add_passkey(&id, pk.clone(), &mut OsRng)?;
                        }
                    }
                    Step::Update(id, item, passkeys) => {
                        v.update(id, item, &mut OsRng)?;
                        for pk in passkeys {
                            v.add_passkey(id, pk.clone(), &mut OsRng)?;
                        }
                    }
                    Step::AddPasskeys(id, passkeys) => {
                        for pk in passkeys {
                            v.add_passkey(id, pk.clone(), &mut OsRng)?;
                        }
                    }
                    Step::Skip => continue,
                }
                saved += 1;
            }
            Ok(saved)
        })
    }

    pub fn update(&self, id: String, form: ItemForm) -> Result<(), MobileError> {
        let input = input(form)?;
        self.edit(|v| v.update(&id, &input, &mut OsRng))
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
        let registration = self.edit(|v| {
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
        self.edit(|v| v.remove_passkey(&item_id, &credential_id, &mut OsRng))
    }

    pub fn delete(&self, id: String) -> Result<(), MobileError> {
        self.edit(|v| v.delete(&id))
    }

    /// 項目のパスワードとメモ。編集画面を開いたときと、コピーするときにだけ呼ぶ。
    pub fn reveal(&self, id: String) -> Result<ItemSecret, MobileError> {
        self.with_vault(|v| {
            let secret = v.reveal(&id)?;
            Ok(ItemSecret { password: secret.password.clone(), notes: secret.notes.clone(), totp: secret.totp.clone() })
        })
    }

    /// 置き換えられた以前の値（新しい順）。2 台で別々に変えて、採用されなかったほうもここに残る。
    pub fn item_history(&self, id: String) -> Result<Vec<PastValue>, MobileError> {
        self.with_vault(|v| Ok(v.reveal(&id)?.history.iter().map(PastValue::from).collect()))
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
            placement::clear(&vault_id, &everywhere(&device, &self.clouds()));
        }
        self.close();
        std::fs::remove_dir_all(&self.dir).map_err(|_| MobileError::failed(i18n::tr!("データを消せません。", "Could not delete the data.")))
    }

    /// Vault を開き直し、この端末の新しい鍵に結び付ける。
    ///
    /// 復旧断片は、この端末と OS のクラウド（iCloud キーチェーン / Block Store）から自動で集める。
    /// アプリは `shares` を空で呼ぶ（利用者が入力するものはない）。`shares` は、以前の版で保存した
    /// 復旧キットを持っている利用者のために残してある（キットの文章をそのまま入れてもよい。断片だけを拾う）。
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
        shares.extend(placement::collect(&vault_id, &everywhere(&device, &self.clouds())));
        // 復旧はファイルを開き直すので、開いている Vault を先に閉じる。
        self.close();
        let refs: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
        let (vault, new_shares) = Vault::recover(&self.path(), platform()?, &refs, PROTECTION, &mut OsRng)?;
        self.lock_state().vault = Some(vault);
        self.forget_group();
        self.place_shares(&vault_id, new_shares)
    }

    /// 復旧断片を置き切れていないか（預け先が足りない）。真の間は、端末を失うと復旧できないことを
    /// 一覧で知らせる。
    pub fn recovery_pending(&self) -> bool {
        kit::is_pending(&self.dir)
    }

    /// 復旧鍵を作り直し、断片を預け直す。預け先がそろったか（iCloud キーチェーンをオンにした・
    /// 画面ロックを設定した）を確かめ直すために、一覧の知らせから呼ぶ。
    /// これまでの断片は使えなくなる。解錠していること。
    pub fn refresh_recovery(&self) -> Result<RecoveryInfo, MobileError> {
        let vault_id = self.with_vault(|v| Ok(v.vault_id().to_owned()))?;
        let shares = self.renew_recovery()?;
        self.place_shares(&vault_id, shares)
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

    fn temp(name: &str) -> PathBuf {
        std::env::temp_dir().join(format!("nohack-mobile-{name}-{}", generate_password(12).replace(|c: char| !c.is_ascii_alphanumeric(), "x")))
    }

    /// OS のクラウド（Block Store の代わりの見本）をつないだ Vault。
    fn with_cloud(dir: &Path, cloud: &Arc<cloud_store::fake::FakeCloud>) -> MobileVault {
        std::fs::create_dir_all(dir).unwrap();
        MobileVault { dir: dir.to_owned(), inner: Arc::default(), sync: sync::SyncSlot::default(), cloud: Some(cloud.clone() as Arc<dyn cloud_store::PlatformCloudStore>) }
    }

    /// 以前の版と同じ形で Vault を作り、断片を返す（1 個目だけを端末に預ける。残りは「復旧キット」にあった分）。
    fn create_like_an_old_version(vault: &MobileVault) -> Vec<Zeroizing<String>> {
        let (opened, shares) = Vault::create(&vault.path(), platform().unwrap(), PROTECTION, &mut OsRng).unwrap();
        let vault_id = opened.vault_id().to_owned();
        vault.lock_state().vault = Some(opened);
        let info = vault.place_shares(&vault_id, shares.iter().map(|s| Zeroizing::new(s.to_string())).collect()).unwrap();
        assert_eq!(info.stored_in.len(), 1);
        shares
    }

    #[test]
    fn create_use_lock_unlock_and_recover() {
        let dir = temp("vault");
        let vault = MobileVault::new(dir.to_string_lossy().into_owned()).unwrap();
        assert!(!vault.status().exists);
        assert!(matches!(vault.list(), Err(MobileError::Locked)));

        let info = vault.create().unwrap();
        // テストには OS のクラウドがない。置けたのは端末の 1 個だけで、残りは捨てる（利用者には渡さない）。
        assert_eq!(info.tier, "incomplete");
        assert_eq!(info.stored_in.len(), 1);
        assert!(vault.recovery_pending());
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

        // 端末の 1 個だけでは復旧できない。確かめることを伝える。
        let missing = vault.recover(Vec::new()).err().map(|e| e.to_string()).unwrap_or_default();
        assert!(missing.contains("Apple Account") || missing.contains("Google"), "{missing}");
        // 失敗した復旧の後は施錠されている。解錠すれば、データはそのまま残っている
        vault.unlock().unwrap();
        assert_eq!(vault.reveal(id.clone()).unwrap().password, "n3w");

        // 預け先がないままでは、作り直しても「まだ」のまま。施錠していると作り直せない
        assert_eq!(vault.refresh_recovery().unwrap().tier, "incomplete");
        assert!(vault.recovery_pending());
        vault.delete(id).unwrap();
        assert!(vault.list().unwrap().is_empty());
        vault.lock();
        assert!(matches!(vault.refresh_recovery(), Err(MobileError::Locked)));
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 以前の版で保存した復旧キットは、いまも復旧に使える（画面からは、ほかに手がないときだけ入れる）。
    #[test]
    fn a_recovery_kit_from_an_old_version_still_recovers() {
        let dir = temp("kit");
        let vault = MobileVault::new(dir.to_string_lossy().into_owned()).unwrap();
        let old = create_like_an_old_version(&vault);
        let id = vault.add(form("GitHub", "s3cret")).unwrap();

        // 断片として読めない入力は、形式の誤りとして断る
        assert!(vault.recover(vec!["  nhr1-not-a-share  ".into()]).is_err());
        // キットの文章を、そのまま貼り付けて復旧できる（端末に預けた 1 個と合わせて 2 個）
        let text = kit::text(&[old[1].to_string(), old[2].to_string()], &[], true).to_string();
        let again = vault.recover(vec![format!("\n{text}\n"), String::new()]).unwrap();
        assert_eq!(again.tier, "incomplete");
        assert_eq!(vault.reveal(id.clone()).unwrap().password, "s3cret");
        // 復旧すると復旧鍵が作り直され、古い断片は使えなくなる（古い 2 個をそろえても）
        assert!(vault.recover(vec![old[1].to_string(), old[2].to_string()]).is_err());
        vault.unlock().unwrap();
        assert_eq!(vault.reveal(id).unwrap().password, "s3cret");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// Android を単独で使う場合: 画面ロックがあれば、端末に 1 個・Block Store に 2 個。
    /// 端末の断片（端末の鍵）を失っても、Block Store の分だけで復旧できる。
    #[test]
    fn a_phone_on_its_own_recovers_from_the_os_cloud_alone() {
        let dir = temp("cloud");
        let cloud = cloud_store::fake::FakeCloud::new(true);
        let vault = with_cloud(&dir, &cloud);
        let info = vault.create().unwrap();
        assert_eq!(info.tier, "single_cloud");
        assert_eq!(info.stored_in.len(), 3);
        assert!(!vault.recovery_pending(), "nothing is left for the user to keep");
        assert_eq!(cloud.len(), 2);
        let id = vault.add(form("GitHub", "s3cret")).unwrap();

        // 端末の断片を失う（鍵ストアの鍵が無効になった、と同じ）。
        let device_share = std::fs::read_dir(&dir).unwrap().filter_map(|e| e.ok()).map(|e| e.path()).find(|p| p.file_name().is_some_and(|n| n.to_string_lossy().starts_with("recovery-")));
        std::fs::remove_file(device_share.expect("the device holds one share")).unwrap();
        let again = vault.recover(Vec::new()).unwrap();
        assert_eq!(again.tier, "single_cloud");
        assert!(!vault.recovery_pending());
        assert_eq!(vault.reveal(id.clone()).unwrap().password, "s3cret");
        // 預け直しても、Block Store に残るのは新しい 2 個だけ
        assert_eq!(cloud.len(), 2);

        // クラウドが使えなければ、端末の 1 個では足りない
        cloud.available.store(false, std::sync::atomic::Ordering::SeqCst);
        assert!(vault.recover(Vec::new()).is_err());
        cloud.available.store(true, std::sync::atomic::Ordering::SeqCst);
        vault.unlock().unwrap();
        assert_eq!(vault.reveal(id).unwrap().password, "s3cret");
        let _ = std::fs::remove_dir_all(dir);
    }

    /// 画面ロックがない Android: Block Store は Google から中身が見えるので、1 個しか預けない。
    /// 復旧の備えは「まだ」のまま。画面ロックを設定して確かめ直すと、そろう。
    #[test]
    fn without_a_screen_lock_recovery_stays_incomplete_until_one_is_set() {
        let dir = temp("nolock");
        let cloud = cloud_store::fake::FakeCloud::new(false);
        let vault = with_cloud(&dir, &cloud);
        let info = vault.create().unwrap();
        assert_eq!(info.tier, "incomplete");
        assert_eq!(cloud.len(), 1, "a store its provider can read gets one share only");
        assert!(vault.recovery_pending());
        assert!(vault.recover(Vec::new()).is_ok(), "the device share and the single cloud share still recover while both exist");
        assert!(vault.recovery_pending());

        cloud.screen_lock.store(true, std::sync::atomic::Ordering::SeqCst);
        let info = vault.refresh_recovery().unwrap();
        assert_eq!(info.tier, "single_cloud");
        assert!(!vault.recovery_pending());
        assert_eq!(cloud.len(), 2);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn generated_passwords_have_the_requested_length() {
        assert_eq!(generate_password(20).chars().count(), 20);
        assert_eq!(generate_password(1).chars().count(), 8);
        assert_eq!(generate_password(999).chars().count(), 128);
    }
}
