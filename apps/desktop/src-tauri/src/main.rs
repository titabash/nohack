//! デスクトップ常駐アプリ（メニューバー）。
//!
//! Vault と鍵はこのプロセス（Rust 側）だけが持つ。画面（WebView）には一覧に出す情報と、
//! 利用者が明示的に表示を求めたパスワードだけを渡す。コピーは Rust 側でクリップボードへ
//! 書き込むので、パスワードは WebView を通らない。
//!
//! 未監査。実際の認証情報に使わないこと。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod agent;
mod approval;
mod passkey_bridge;
mod bridge;
mod import;
mod link;
mod platform;
mod shared;
mod site_icons;
mod updates;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use hardware_security::{KeyProtection, PlatformKeys};
use rand_core::{OsRng, RngCore};
use recovery_engine::kit;
use recovery_engine::placement::{self, ShareStore, Tier};
use recovery_engine::RecoveryError;
use cloud_google::{AppData, GoogleShareStore};
use cloud_microsoft::{AppFolder, MicrosoftShareStore};
use cloud_oauth::{OAuthClient, SignIn};
use vault_core::backup;
use vault_core::device_store::DeviceShareStore;
#[cfg(target_os = "macos")]
use vault_core::keychain_store::KeychainShareStore;
use serde::{Deserialize, Serialize};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Runtime, State, WindowEvent};
use vault_core::{ItemInput, Vault, VaultError};
use i18n::tr;
use zeroize::Zeroizing;

/// 操作がないまま施錠するまでの時間。
const AUTO_LOCK: Duration = Duration::from_secs(5 * 60);
/// 定期的な処理（2 秒ごと）の間隔がこれ以上あいたら、端末が眠っていたとみなして施錠する。
const SLEEP_GAP: Duration = Duration::from_secs(30);
/// コピーしたパスワードをクリップボードから消すまでの時間。
const CLIPBOARD_CLEAR: Duration = Duration::from_secs(30);
/// ブラウザ拡張への入力の確認を待つ時間。過ぎたら拒否として扱う。
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(30);

type DeviceVault = Vault<PlatformKeys>;

struct Inner {
    vault: Option<DeviceVault>,
    last_activity: Instant,
}

struct AppState {
    vault_path: PathBuf,
    inner: Mutex<Inner>,
    /// クリップボードへの書き込みの通し番号。後から別のものをコピーしたら古い消去を取りやめる。
    clipboard_generation: AtomicU64,
    /// ブラウザ拡張への入力の確認待ち。
    approvals: approval::Approvals,
    /// 解錠の条件。通常は本人確認を求める。自動テストだけが確認画面なしにする。
    protection: KeyProtection,
    /// 分散モード（複数の端末で共有する Vault）。使っていなければ None。
    shared: Mutex<Option<Arc<shared::SharedMode>>>,
    connectivity: p2p_transport::Connectivity,
    /// バックアップの置き場所（利用者自身のクラウドのフォルダ）。無ければバックアップしない。
    backup_dir: Option<PathBuf>,
    /// 直近のバックアップの結果: "off" | "ok" | "failed"
    backup_state: Mutex<&'static str>,
    /// 端末（iPhone）による承認。使い始めるまで通信は始めない。
    link: Mutex<Option<Arc<link::Link>>>,
    /// 施錠中に AI エージェントがログインを頼んできて、利用者の解錠を待っている。エージェントが名乗った名前。
    unlock_wanted: Mutex<Option<String>>,
}

impl AppState {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        // 別スレッドがパニックしても、施錠できなくなるよりは続行する。
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.last_activity = Instant::now();
        inner
    }

    fn shared(&self) -> Option<Arc<shared::SharedMode>> {
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 鍵の作成まで済んだ分散 Vault。
    fn shared_ready(&self) -> Option<Arc<shared::SharedMode>> {
        self.shared().filter(|s| s.is_ready())
    }

    fn shared_or_err(&self) -> Result<Arc<shared::SharedMode>, String> {
        self.shared().ok_or_else(|| tr!("分散モードが開始されていません。", "Multi-device mode hasn't been started.").to_string())
    }

    fn link(&self) -> Option<Arc<link::Link>> {
        self.link.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// 端末による承認の通信を（まだなら）始める。
    fn ensure_link(&self) -> Result<Arc<link::Link>, String> {
        let mut slot = self.link.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(link) = slot.as_ref() {
            return Ok(Arc::clone(link));
        }
        let dir = self.vault_path.parent().ok_or(tr!("データ置き場が見つかりません。", "Couldn't find the data folder."))?;
        let connectivity = match self.connectivity {
            p2p_transport::Connectivity::DirectOnly => approval_link::Connectivity::DirectOnly,
            p2p_transport::Connectivity::PublicRelays => approval_link::Connectivity::PublicRelays,
        };
        let link = link::Link::start(dir, connectivity)?;
        *slot = Some(Arc::clone(&link));
        Ok(link)
    }

    /// 端末の署名を求める状態なら、その仕組み。画面の確認では許可できない。
    fn device_guard(&self) -> Option<Arc<link::Link>> {
        self.link().filter(|l| l.guards_fill())
    }

    /// 利用者が今この Mac の前にいて、Vault を開いている（本人確認を通した）か。
    fn user_present(&self) -> bool {
        if let Some(shared) = self.shared_ready() {
            return shared.is_unlocked();
        }
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).vault.as_ref().is_some_and(DeviceVault::is_unlocked)
    }

    fn shared_path(&self) -> PathBuf {
        self.vault_path.with_file_name("shared.db")
    }
}

fn provider() -> Result<PlatformKeys, String> {
    PlatformKeys::new().map_err(|_| platform::key_store_unavailable())
}

/// 画面に出す文言。内部の詳細は出さない。
fn message(e: VaultError) -> String {
    match e {
        VaultError::Locked => "locked".into(),
        VaultError::AlreadyExists => tr!("Vault は既に作成されています。", "A vault already exists.").into(),
        VaultError::NoVault => tr!("Vault がまだありません。", "There's no vault yet.").into(),
        VaultError::UserVerification => tr!("本人確認が完了しませんでした。もう一度お試しください。", "Verification wasn't completed. Please try again.").into(),
        VaultError::Unlock => tr!("この端末の鍵ではこの Vault を開けません。復旧断片で復旧してください。", "This device's key can't open this vault. Restore it with your recovery shares.").into(),
        VaultError::NotFound => tr!("項目が見つかりません。", "Item not found.").into(),
        VaultError::InvalidIcon => tr!("サイトのアイコンを読み込めませんでした。", "Couldn't load the site icon.").into(),
        VaultError::Recovery(RecoveryError::MalformedShare) => {
            tr!("復旧断片の形式が正しくありません。書き写しの誤りがないか確かめてください。", "This recovery share isn't in the right format. Check it for typos.").into()
        }
        VaultError::Recovery(RecoveryError::NotEnoughShares { .. }) => {
            tr!("復旧断片が足りません。異なる断片が 2 個必要です。", "Not enough recovery shares. You need 2 different shares.").into()
        }
        VaultError::Recovery(_) => tr!("この断片ではこの Vault を復旧できません。", "These shares can't restore this vault.").into(),
        VaultError::Corrupt(what) => tr!("Vault のデータを検証できません（{what}）。", "Couldn't verify the vault data ({what}).", what = what),
        VaultError::Storage(_) => tr!("データベースの読み書きに失敗しました。", "Couldn't read or write the database.").into(),
        VaultError::Hardware(e) => platform::key_store_failed(e == hardware_security::HardwareError::Unavailable),
        VaultError::Passkey(_) => tr!("パスキーの処理に失敗しました。", "Something went wrong with the passkey.").into(),
    }
}

#[derive(Serialize)]
struct Status {
    exists: bool,
    unlocked: bool,
    /// "none" | "standard" | "pairing" | "shared"
    mode: &'static str,
    /// バックアップの状態: "off" | "ok" | "failed"
    backup: &'static str,
    /// まだ Vault がなく、復元できるバックアップが見つかっているか。
    backup_found: bool,
    pairing: Option<PairingStatus>,
    /// ブラウザ拡張への入力の確認待ち。あれば画面は確認を最優先で出す。
    approval: Option<approval::ApprovalView>,
    /// 端末（iPhone）による承認の状態。
    link: LinkBrief,
    /// 施錠中に、AI エージェントがログインを頼んで解錠を待っている。エージェントが名乗った名前。
    #[serde(skip_serializing_if = "Option::is_none")]
    unlock_wanted: Option<String>,
    /// 項目が変わった回数。増えたら、画面は一覧を読み直す（他の端末からの取り込みを含む）。
    items_rev: u64,
}

#[derive(Serialize)]
struct LinkBrief {
    /// 端末が 1 台でも登録されている（署名なしでは許可しない）。
    strict: bool,
    devices: usize,
}

#[derive(Deserialize)]
struct ItemForm {
    title: String,
    username: String,
    url: String,
    /// 空なら既存のパスワードを保つ（編集時）。
    password: String,
    notes: String,
    /// 確認コード（TOTP）の設定。空なら既存のものを保つ（編集時）。
    #[serde(default)]
    totp: String,
}

fn with_vault<T>(state: &AppState, f: impl FnOnce(&mut DeviceVault) -> Result<T, VaultError>) -> Result<T, String> {
    let mut inner = state.lock();
    let vault = inner.vault.as_mut().ok_or_else(|| message(VaultError::Locked))?;
    f(vault).map_err(message)
}

#[derive(Serialize)]
struct PairingStatus {
    /// 他の端末に渡す、この端末のコード。
    code: String,
    /// この端末が承認済みの構成（鍵の作成待ち）。
    approved: Option<shared::ProposalView>,
    /// 他の端末から届いて、確認を待っている構成。
    proposal: Option<shared::ProposalView>,
}

fn link_brief(state: &AppState) -> LinkBrief {
    match state.link() {
        Some(link) => {
            let devices = link.host().devices().iter().filter(|d| d.rec.revoked_at.is_none()).count();
            LinkBrief { strict: devices > 0, devices }
        }
        None => LinkBrief { strict: false, devices: 0 },
    }
}

#[tauri::command(async)]
fn status(state: State<'_, AppState>) -> Status {
    // 状態の問い合わせは「操作」に数えない（画面が定期的に呼ぶため）。
    if let Some(shared) = state.shared() {
        shared.persist_if_changed();
        let ready = shared.is_ready();
        return Status {
            exists: ready,
            unlocked: ready && shared.is_unlocked(),
            approval: state.approvals.view(),
            link: link_brief(&state),
            unlock_wanted: state.unlock_wanted.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            mode: if ready { "shared" } else { "pairing" },
            items_rev: shared.changes(),
            // 分散モードでは、他の端末がバックアップの役割を持つ。
            backup: "off",
            backup_found: false,
            pairing: (!ready).then(|| PairingStatus {
                code: shared.pairing_code(),
                approved: shared.approved_view(),
                proposal: shared.proposal_view(),
            }),
        };
    }
    let inner = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    let exists = inner.vault.is_some() || DeviceVault::exists(&state.vault_path);
    Status {
        exists,
        unlocked: inner.vault.as_ref().is_some_and(DeviceVault::is_unlocked),
        approval: state.approvals.view(),
        link: link_brief(&state),
        unlock_wanted: state.unlock_wanted.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        mode: if exists { "standard" } else { "none" },
        // 1 台だけの Vault は、この画面からしか変わらない（画面が自分で読み直す）。
        items_rev: 0,
        pairing: None,
        backup: *state.backup_state.lock().unwrap_or_else(|e| e.into_inner()),
        backup_found: !exists && state.backup_dir.as_deref().is_some_and(|dir| backup::newest_in_dir(dir).is_some()),
    }
}

/// 分散モードを始める（端末の鍵を作り、通信を開始する）。
///
/// `unattended` なら、この端末を「前に人がいない状態で動かす端末」にする。端末の鍵を本人確認なしで
/// 使えるように作るので、一覧はいつでも開ける。秘密を開くには他の端末の協力が要るまま。
#[tauri::command(async, rename_all = "snake_case")]
fn shared_start(state: State<'_, AppState>, unattended: Option<bool>) -> Result<(), String> {
    drop(state.lock());
    if DeviceVault::exists(&state.vault_path) {
        return Err(tr!(
            "この {device} には既に単独の Vault があります。分散モードへの移行はまだできません。",
            "This {device} already has a single-device vault. Moving it to multi-device mode isn't supported yet.",
            device = platform::DEVICE
        ));
    }
    let mut slot = state.shared.lock().unwrap_or_else(|e| e.into_inner());
    if slot.is_none() {
        let unattended = unattended.unwrap_or(false);
        let protection = if unattended { KeyProtection::DeviceOnly } else { state.protection };
        let mode = shared::SharedMode::start(&state.shared_path(), protection, state.connectivity)?;
        if unattended {
            mode.mark_unattended()?;
        }
        *slot = Some(Arc::new(mode));
    }
    Ok(())
}

/// 鍵を作る前なら、分散モードの準備を取りやめる。
#[tauri::command(async)]
fn shared_cancel(state: State<'_, AppState>) -> Result<(), String> {
    let mut slot = state.shared.lock().unwrap_or_else(|e| e.into_inner());
    if slot.as_ref().is_some_and(|s| s.is_ready()) {
        return Err(tr!("鍵の作成後は取りやめられません。", "You can't cancel after the keys have been created.").into());
    }
    *slot = None;
    let path = state.shared_path();
    for suffix in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{suffix}", path.display()));
    }
    Ok(())
}

/// 取りまとめ役として構成を提案する。全員で読み合わせる確認コードを返す。
#[tauri::command(async, rename_all = "snake_case")]
fn shared_propose(state: State<'_, AppState>, codes: Vec<String>) -> Result<String, String> {
    drop(state.lock());
    state.shared_or_err()?.propose(&codes)
}

#[tauri::command(async)]
fn shared_accept(state: State<'_, AppState>) -> Result<(), String> {
    drop(state.lock());
    state.shared_or_err()?.accept_proposal()
}

#[tauri::command(async)]
fn shared_reject(state: State<'_, AppState>) -> Result<(), String> {
    state.shared_or_err()?.reject_proposal();
    Ok(())
}

/// 取りまとめ役として鍵を作る。復旧断片を返す。
#[tauri::command(async)]
fn shared_create(state: State<'_, AppState>) -> Result<RecoveryInfo, String> {
    drop(state.lock());
    let shared = state.shared_or_err()?;
    let shares = shared.create_keys()?.into_iter().map(Zeroizing::new).collect();
    let vault_id = shared.vault_id().ok_or(tr!("鍵の作成が完了していません。", "Key creation hasn't finished."))?;
    place_shares(&state, &vault_id, shares)
}

/// 他の端末から新しい項目を取り込む。取り込んだ件数を返す。
#[tauri::command(async)]
fn sync_now(state: State<'_, AppState>) -> usize {
    state.shared_ready().map_or(0, |s| s.sync_once())
}

/// 画面での操作（キー入力やクリック）を、自動ロックの「操作」に数える。開いているときだけ。
/// コマンドを呼ばない操作（長いメモを書いている間など）で施錠して、入力を失わせないため。
#[tauri::command(async)]
fn touch(state: State<'_, AppState>) {
    if state.user_present() {
        drop(state.lock());
    }
}

/// 確認画面での利用者の答え。
#[tauri::command(async, rename_all = "snake_case")]
fn answer_approval(state: State<'_, AppState>, id: u64, allow: bool) {
    drop(state.lock()); // 利用者の操作として数える
    state.approvals.answer(id, allow);
}

#[derive(Serialize)]
struct DeviceView {
    id: String,
    name: String,
    enrolled_at: u64,
}

#[derive(Serialize)]
struct PairingProgress {
    /// 端末が参加したら、端末が名乗った名前（信用しない。確認コードで本人確認する）。
    phone_name: Option<String>,
    /// 端末が参加したら、6 桁の確認コード。端末の画面のものと一致するか確かめる。
    sas: Option<String>,
}

#[derive(Serialize)]
struct LinkStatus {
    devices: Vec<DeviceView>,
    strict: bool,
    /// ブラウザ拡張への入力に、端末の署名を求めるか。
    fill_needs_device: bool,
    pairing: Option<PairingProgress>,
}

#[tauri::command(async)]
fn link_status(state: State<'_, AppState>) -> LinkStatus {
    // 画面が定期的に呼ぶので、「操作」には数えない。
    let Some(link) = state.link() else {
        return LinkStatus { devices: vec![], strict: false, fill_needs_device: true, pairing: None };
    };
    let devices = link
        .host()
        .devices()
        .into_iter()
        .filter(|d| d.rec.revoked_at.is_none())
        .map(|d| DeviceView { id: d.rec.id, name: d.rec.name, enrolled_at: d.rec.enrolled_at })
        .collect();
    LinkStatus {
        devices,
        strict: link.host().strict(),
        fill_needs_device: link.fill_needs_device(),
        pairing: link.host().pairing_view().map(|v| PairingProgress { phone_name: v.phone_name, sas: v.sas }),
    }
}

#[derive(Serialize)]
struct PairingOffer {
    /// QR に入れる文字列（手入力用にも使える）。
    code: String,
    /// QR の SVG。
    qr_svg: Option<String>,
}

/// 端末のペアリングを始める。Vault を開いている（本人確認を通した）ときだけ。
#[tauri::command(async)]
fn link_start_pairing(state: State<'_, AppState>) -> Result<PairingOffer, String> {
    drop(state.lock());
    if !state.user_present() {
        return Err("locked".into());
    }
    let link = state.ensure_link()?;
    let code = link.host().start_pairing();
    Ok(PairingOffer { qr_svg: link::qr_svg(&code), code })
}

/// 確認コードの一致を確かめた利用者が「登録する」を押したとき。
/// すでに端末がある（厳格モード）なら、その端末の署名も要る。
#[tauri::command(async)]
fn link_confirm(state: State<'_, AppState>) -> Result<(), String> {
    drop(state.lock());
    if !state.user_present() {
        return Err("locked".into());
    }
    let not_started = || tr!("ペアリングが始まっていません。", "Pairing hasn't started.");
    let link = state.link().ok_or_else(not_started)?;
    let view = link.host().pairing_view().ok_or_else(not_started)?;
    let (Some(name), Some(sas)) = (view.phone_name, view.sas) else {
        return Err(tr!("端末がまだ参加していません。", "The device hasn't joined yet.").into());
    };
    if link.host().strict() {
        let op = link::admin_operation(
            "device.enroll",
            &tr!("新しい端末「{name}」を登録する（確認コード {sas}）", "Add new device \"{name}\" (code {sas})", name = name, sas = sas),
            serde_json::json!({ "name": name, "sas": sas }),
        );
        if !link.approve(op) {
            return Err(tr!("登録済みの端末の承認が得られませんでした。", "Your registered device didn't approve.").into());
        }
    }
    link.host().confirm_pairing().map(|_| ()).map_err(|e| e.to_string())
}

#[tauri::command(async)]
fn link_reject(state: State<'_, AppState>) {
    drop(state.lock());
    if let Some(link) = state.link() {
        link.host().reject_pairing();
    }
}

/// 端末を失効する。端末を失くしたときのために、端末の署名は要らない（Vault を開いている本人であれば足りる）。
#[tauri::command(async, rename_all = "snake_case")]
fn link_revoke(state: State<'_, AppState>, id: String) -> Result<(), String> {
    drop(state.lock());
    if !state.user_present() {
        return Err("locked".into());
    }
    let link = state.link().ok_or(tr!("端末が登録されていません。", "No devices are registered."))?;
    link.host().revoke(&id).then_some(()).ok_or_else(|| tr!("その端末は登録されていません。", "That device isn't registered.").into())
}

/// 拡張への入力に端末の署名を求めるか。求めない側へ変えるのは承認を弱めるので、端末の署名を要する。
#[tauri::command(async, rename_all = "snake_case")]
fn link_set_fill_mode(state: State<'_, AppState>, needs_device: bool) -> Result<(), String> {
    drop(state.lock());
    if !state.user_present() {
        return Err("locked".into());
    }
    let link = state.link().ok_or(tr!("端末が登録されていません。", "No devices are registered."))?;
    if !needs_device && link.host().strict() {
        let op = link::admin_operation(
            "setting.fill_screen",
            tr!(
                "ブラウザ拡張への入力を、端末の署名なし（画面の確認だけ）で許可するように変える",
                "Allow browser extension autofill without device approval (on-screen confirmation only)"
            ),
            serde_json::json!({ "fill_needs_device": false }),
        );
        if !link.approve(op) {
            return Err(tr!("登録済みの端末の承認が得られませんでした。", "Your registered device didn't approve.").into());
        }
    }
    link.set_fill_needs_device(needs_device);
    Ok(())
}

/// 復旧断片をどこに預けたかと、利用者が控える必要がある断片。
#[derive(Serialize)]
struct RecoveryInfo {
    /// 利用者が控える断片。空なら何も控えなくてよい。
    manual: Vec<String>,
    /// 自動で預けた先の名前。
    stored_in: Vec<String>,
    /// "manual" | "single_cloud" | "two_clouds"
    tier: &'static str,
}

fn device_store(state: &AppState) -> Result<DeviceShareStore<PlatformKeys>, String> {
    let dir = state.vault_path.parent().ok_or(tr!("データ置き場が見つかりません。", "Couldn't find the data folder."))?;
    Ok(DeviceShareStore::new(provider()?, dir))
}

/// 復旧断片を預けられる、利用者のクラウドのアカウント。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Account {
    Google,
    Microsoft,
}

impl Account {
    const ALL: [Account; 2] = [Account::Google, Account::Microsoft];

    fn name(self) -> &'static str {
        match self {
            Account::Google => tr!("Google アカウント", "Google account"),
            Account::Microsoft => tr!("Microsoft アカウント", "Microsoft account"),
        }
    }

    /// 接続（更新用のトークン）の保存先の名前。端末の Secure Enclave で封印して置く。
    fn token_name(self) -> &'static str {
        match self {
            Account::Google => "googleconnection",
            Account::Microsoft => "microsoftconnection",
        }
    }

    fn configured(self) -> bool {
        match self {
            Account::Google => google_client().is_some(),
            Account::Microsoft => microsoft_client_id().is_some(),
        }
    }
}

/// 実行時の環境変数か、ビルド時の同名の環境変数の値。
fn setting(name: &str, built_in: Option<&'static str>) -> Option<String> {
    std::env::var(name).ok().or(built_in.map(str::to_owned)).filter(|v| !v.trim().is_empty())
}

/// Google の OAuth クライアント（デスクトップ向け）。発行元ごとの値なのでリポジトリには入れず、
/// NOHACK_GOOGLE_CLIENT_ID / NOHACK_GOOGLE_CLIENT_SECRET で渡す。この「秘密」は端末のアプリ
/// からは取り出せる値で、Google もそう扱っている（秘密としての役目はない）。
fn google_client() -> Option<OAuthClient> {
    Some(OAuthClient {
        client_id: setting("NOHACK_GOOGLE_CLIENT_ID", option_env!("NOHACK_GOOGLE_CLIENT_ID"))?,
        client_secret: Some(setting("NOHACK_GOOGLE_CLIENT_SECRET", option_env!("NOHACK_GOOGLE_CLIENT_SECRET"))?),
    })
}

/// Microsoft の公開クライアントの ID（秘密はない）。NOHACK_MICROSOFT_CLIENT_ID で渡す。
fn microsoft_client_id() -> Option<String> {
    setting("NOHACK_MICROSOFT_CLIENT_ID", option_env!("NOHACK_MICROSOFT_CLIENT_ID"))
}

fn saved_token(state: &AppState, account: Account) -> Option<Zeroizing<String>> {
    device_store(state).ok()?.get(account.token_name(), 0).ok().flatten()
}

/// アカウントの置き場所。クライアントの設定がない、または未接続なら「使えない」置き場所になる。
fn account_store(state: &AppState, account: Account) -> Box<dyn ShareStore + Send + Sync> {
    let token = saved_token(state, account);
    match account {
        Account::Google => Box::new(match (google_client(), token) {
            (Some(client), Some(token)) => {
                let endpoints = Default::default();
                GoogleShareStore::connected(AppData::new(cloud_google::tokens(client, &endpoints, token), &endpoints))
            }
            _ => GoogleShareStore::not_connected(),
        }),
        Account::Microsoft => Box::new(match (microsoft_client_id(), token, state.vault_path.parent()) {
            (Some(id), Some(token), Some(dir)) => {
                let endpoints = Default::default();
                // Microsoft は取り替えのたびに新しい更新用のトークンを出すので、保存し直す。
                let dir = dir.to_path_buf();
                let tokens = cloud_microsoft::tokens(&id, &endpoints, token).on_rotate(move |rotated| {
                    if let Ok(provider) = provider() {
                        let _ = DeviceShareStore::new(provider, &dir).put(Account::Microsoft.token_name(), 0, rotated);
                    }
                });
                MicrosoftShareStore::connected(AppFolder::new(tokens, &endpoints))
            }
            _ => MicrosoftShareStore::not_connected(),
        }),
    }
}

/// クラウドの置き場所。この順に優先して使い、提供元が重ならない 2 つまでを選ぶ。
///
/// iCloud キーチェーンは署名したアプリでだけ使え、Google と Microsoft は利用者が接続したとき
/// だけ使える。提供元の違う 2 つがそろうと、どちらか片方を破られても開けない段階になる。
fn cloud_stores(state: &AppState) -> Vec<Box<dyn ShareStore + Send + Sync>> {
    // iCloud キーチェーンがあるのは macOS だけ。
    #[cfg(target_os = "macos")]
    let mut stores: Vec<Box<dyn ShareStore + Send + Sync>> = vec![Box::new(KeychainShareStore::icloud())];
    #[cfg(not(target_os = "macos"))]
    let mut stores: Vec<Box<dyn ShareStore + Send + Sync>> = Vec::new();
    stores.extend(Account::ALL.into_iter().map(|account| account_store(state, account)));
    stores
}

fn as_refs(stores: &[Box<dyn ShareStore + Send + Sync>]) -> Vec<&dyn ShareStore> {
    stores.iter().map(|s| s.as_ref() as &dyn ShareStore).collect()
}

/// 通信を伴う処理を、非同期ランタイムの外のスレッドで実行する。
fn off_runtime<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| scope.spawn(f).join().expect("worker thread panicked"))
}

/// 復旧断片を預ける。預けられなかった分だけを利用者に見せる。
fn place_shares(state: &AppState, vault_id: &str, shares: Vec<Zeroizing<String>>) -> Result<RecoveryInfo, String> {
    let device = device_store(state)?;
    let clouds = cloud_stores(state);
    let placed = off_runtime(|| {
        let clouds = as_refs(&clouds);
        let mut everywhere = vec![&device as &dyn ShareStore];
        everywhere.extend(clouds.iter().copied());
        // 先に新しい断片を書き、うまく書けたあとで古いものを片付ける
        // （途中で止まっても、預け先が空にならないように）。
        placement::replace(vault_id, shares, &device, &clouds, &everywhere)
    });
    // 控える断片が残ったら、控えたと聞くまで覚えておく（画面を閉じても、あとで作り直して出せる）。
    if let Some(dir) = state.vault_path.parent() {
        if placed.manual.is_empty() {
            kit::clear_pending(dir);
        } else {
            kit::mark_pending(dir);
        }
    }
    Ok(RecoveryInfo {
        manual: placed.manual.iter().map(|s| s.to_string()).collect(),
        stored_in: placed.stored_in.iter().map(|label| store_label(label)).collect(),
        tier: match placed.tier {
            Tier::Manual => "manual",
            Tier::SingleCloud => "single_cloud",
            Tier::TwoClouds => "two_clouds",
        },
    })
}

/// 置き場所の名前（共通の部品が日本語で返す）を、画面の言語にする。
fn store_label(label: &str) -> String {
    let english = match label {
        "この端末" => "This device",
        "iCloud キーチェーン" => "iCloud Keychain",
        "この端末のキーチェーン" => "This device's keychain",
        "Google アカウント" | "google" => "Google account",
        "Microsoft アカウント" | "microsoft" => "Microsoft account",
        _ => label,
    };
    if i18n::is_ja() { label.to_owned() } else { english.to_owned() }
}

/// 預けてある復旧断片を集める。
fn collect_shares(state: &AppState, vault_id: &str) -> Result<Vec<Zeroizing<String>>, String> {
    let device = device_store(state)?;
    let clouds = cloud_stores(state);
    Ok(off_runtime(|| {
        let mut everywhere = vec![&device as &dyn ShareStore];
        everywhere.extend(as_refs(&clouds));
        placement::collect(vault_id, &everywhere)
    }))
}

/// 復旧鍵を作り直して、いま使える置き場所に預け直す。置き場所が増減したときに呼ぶ。
fn replace_recovery(state: &AppState) -> Result<RecoveryInfo, String> {
    let (vault_id, shares) = with_vault(state, |v| Ok((v.vault_id().to_owned(), v.rotate_recovery(&mut OsRng)?)))?;
    let info = place_shares(state, &vault_id, shares)?;
    OVEREXPOSED.store(false, Ordering::SeqCst);
    backup_now(state);
    Ok(info)
}

#[derive(Serialize)]
struct AccountStatus {
    id: Account,
    name: &'static str,
    /// このビルドに、そのアカウントへの接続が設定されているか。
    configured: bool,
    connected: bool,
}

#[derive(Serialize)]
struct CloudStatus {
    /// iCloud キーチェーンを使えるか（署名したアプリだけ）。
    apple: bool,
    accounts: Vec<AccountStatus>,
    /// 以前の預け方のまま、提供元から中身が見えるアカウント 1 つに、復旧断片が 2 個ある。作り直しを勧める。
    overexposed: bool,
    /// 読めない項目の数（壊れた行）。
    damaged: usize,
    /// 利用者が控える復旧断片があるのに、まだ控えていない。いま端末を失うと復旧できない。
    unsaved: bool,
}

/// 解錠のあとの点検の結果。施錠で消す。
static OVEREXPOSED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);
static DAMAGED: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

/// 解錠のあとに、裏で Vault を点検する。
/// - 復旧用の鍵包だけが壊れている項目は、その場で直す（復旧のときまで気付けない、ということがないように）。
/// - 読めない項目は、数を覚えておいて画面で知らせる。
/// - 1 社のアカウントに復旧断片が 2 個ある（以前の預け方）なら、作り直しを勧める。
fn check_health<R: Runtime>(app: &AppHandle<R>) {
    let app = app.clone();
    std::thread::spawn(move || {
        let state = app.state::<AppState>();
        let found = with_vault(&state, |v| {
            let mut damaged = v.damaged()?;
            if damaged.iter().any(|d| d.damage == vault_core::Damage::RecoveryOnly) {
                damaged = v.repair_recovery(&mut OsRng)?;
            }
            Ok((v.vault_id().to_owned(), damaged.iter().filter(|d| d.damage != vault_core::Damage::RecoveryOnly).count()))
        });
        let Ok((vault_id, damaged)) = found else { return };
        DAMAGED.store(damaged, Ordering::SeqCst);
        let Ok(device) = device_store(&state) else { return };
        let clouds = cloud_stores(&state);
        let mut everywhere = vec![&device as &dyn ShareStore];
        everywhere.extend(as_refs(&clouds));
        OVEREXPOSED.store(!placement::overexposed(&vault_id, &everywhere).is_empty(), Ordering::SeqCst);
    });
}

/// 読めない項目を削除する。利用者が、一覧の知らせから選んだときだけ。
#[tauri::command(async)]
fn delete_damaged(state: State<'_, AppState>) -> Result<(), String> {
    with_vault(&state, |v| {
        for item in v.damaged()?.into_iter().filter(|d| d.damage != vault_core::Damage::RecoveryOnly) {
            v.delete(&item.id)?;
        }
        Ok(())
    })?;
    DAMAGED.store(0, Ordering::SeqCst);
    backup_now(&state);
    Ok(())
}

/// 復旧鍵を作り直して、いまの預け方で預け直す。
#[tauri::command(async)]
fn refresh_recovery(state: State<'_, AppState>) -> Result<RecoveryInfo, String> {
    replace_recovery(&state)
}

#[cfg(target_os = "macos")]
fn icloud_keychain_available() -> bool {
    KeychainShareStore::icloud().is_available()
}
#[cfg(not(target_os = "macos"))]
fn icloud_keychain_available() -> bool {
    false
}

/// 指定がないときのバックアップの置き場所。macOS では、署名したアプリに限って利用者の
/// iCloud Drive を使う（署名していない開発ビルドでは使わない）。ほかの OS には、まだない。
#[cfg(target_os = "macos")]
fn default_backup_dir() -> Option<PathBuf> {
    let drive = PathBuf::from(std::env::var_os("HOME")?).join("Library/Mobile Documents/com~apple~CloudDocs");
    (hardware_security::keychain::is_entitled() && drive.is_dir()).then(|| drive.join("NoHack"))
}
#[cfg(not(target_os = "macos"))]
fn default_backup_dir() -> Option<PathBuf> {
    None
}

#[tauri::command(async)]
fn cloud_status(state: State<'_, AppState>) -> CloudStatus {
    CloudStatus {
        apple: icloud_keychain_available(),
        accounts: Account::ALL
            .into_iter()
            .map(|id| AccountStatus {
                id,
                name: id.name(),
                configured: id.configured(),
                connected: id.configured() && saved_token(&state, id).is_some(),
            })
            .collect(),
        overexposed: OVEREXPOSED.load(Ordering::SeqCst),
        damaged: DAMAGED.load(Ordering::SeqCst),
        unsaved: state.shared().is_none() && state.vault_path.parent().is_some_and(kit::is_pending),
    }
}

/// 利用者が、復旧断片を控えたと答えた。
#[tauri::command(async)]
fn confirm_recovery(state: State<'_, AppState>) {
    if let Some(dir) = state.vault_path.parent() {
        kit::clear_pending(dir);
    }
}

/// 復旧キット（控える断片をまとめた文章）を、利用者が選んだ場所にファイルとして保存する。
/// 保存できたら「控えた」ものとして扱う。保存先を選ばずに閉じたら、偽を返す。
#[tauri::command(async, rename_all = "snake_case")]
fn save_recovery_kit<R: Runtime>(
    app: AppHandle<R>,
    state: State<'_, AppState>,
    manual: Vec<String>,
    stored_in: Vec<String>,
) -> Result<bool, String> {
    use tauri_plugin_dialog::DialogExt;
    let manual: Vec<String> = manual.into_iter().filter(|s| !kit::find_shares(s).is_empty()).collect();
    if manual.is_empty() {
        return Err(tr!("保存する復旧断片がありません。", "There are no recovery shares to save.").into());
    }
    let text = kit::text(&manual, &stored_in, i18n::is_ja());
    let name = tr!("NoHack-復旧キット.txt", "NoHack-recovery-kit.txt");
    let Some(chosen) = app.dialog().file().set_file_name(name).add_filter("Text", &["txt"]).blocking_save_file() else {
        return Ok(false);
    };
    let path = chosen.into_path().map_err(|_| tr!("その場所には保存できません。", "Can't save to that location.").to_string())?;
    write_private(&path, text.as_bytes())
        .map_err(|_| tr!("復旧キットを保存できませんでした。", "Couldn't save the recovery kit.").to_string())?;
    confirm_recovery(state);
    Ok(true)
}

/// 本人だけが読めるファイルとして書く（Unix）。
fn write_private(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create(true).truncate(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options.open(path)?;
    file.write_all(bytes)?;
    file.sync_all()
}

/// 復旧断片をコピーする。パスワードと同じ扱い（履歴に残さず、一定時間後に消す）。
#[tauri::command(async, rename_all = "snake_case")]
fn copy_recovery<R: Runtime>(app: AppHandle<R>, state: State<'_, AppState>, text: String) -> Result<(), String> {
    copy_secret(app, &state, Zeroizing::new(text))
}

/// 利用者が入力した文字から、復旧断片を拾う。復旧キットの文章をそのまま貼り付けてもよい。
/// 断片として読めない入力は、そのまま残す（「書き間違い」の失敗として知らせるため）。
fn typed_shares(inputs: Vec<String>) -> Vec<Zeroizing<String>> {
    let mut shares: Vec<Zeroizing<String>> = Vec::new();
    for input in inputs.into_iter().map(Zeroizing::new) {
        let found = kit::find_shares(&input);
        if found.is_empty() {
            if !input.trim().is_empty() {
                shares.push(Zeroizing::new(input.trim().to_owned()));
            }
        } else {
            shares.extend(found.into_iter().filter(|f| !shares.iter().any(|s| s.as_str() == f.as_str())).collect::<Vec<_>>());
        }
    }
    shares
}

/// アカウントに接続し、復旧断片を預け直す。ブラウザが開くので、利用者がそこでサインインと
/// 同意を行う。
#[tauri::command(async)]
fn cloud_connect(state: State<'_, AppState>, account: Account) -> Result<RecoveryInfo, String> {
    let unconfigured = || {
        tr!(
            "このビルドでは {name} への接続が設定されていません。",
            "This build isn't set up to connect to a {name}.",
            name = account.name()
        )
    };
    if state.shared().is_some() {
        return Err(tr!(
            "複数の端末で使うモードでは、クラウドのアカウントへの接続は使いません。",
            "Cloud accounts aren't used in multi-device mode."
        )
        .into());
    }
    // 先に解錠を確かめる（サインインの後で失敗させない）。
    with_vault(&state, |_| Ok(()))?;
    let sign_in = match account {
        Account::Google => cloud_google::sign_in(&google_client().ok_or_else(unconfigured)?, &Default::default()),
        Account::Microsoft => cloud_microsoft::sign_in(&microsoft_client_id().ok_or_else(unconfigured)?, &Default::default()),
    }
    .map_err(|_| tr!("サインインを始められませんでした。", "Couldn't start signing in.").to_string())?;
    let token = off_runtime(|| finish_in_browser(sign_in)).map_err(|_| {
        tr!(
            "{name} への接続が完了しませんでした。ブラウザでサインインと同意を行ってください。",
            "Couldn't connect your {name}. Sign in and give permission in your browser.",
            name = account.name()
        )
    })?;
    device_store(&state)?
        .put(account.token_name(), 0, &token)
        .map_err(|_| tr!("接続の情報を保存できませんでした。", "Couldn't save the connection.").to_string())?;
    drop(state.lock());
    replace_recovery(&state)
}

fn finish_in_browser(sign_in: SignIn) -> Result<Zeroizing<String>, cloud_oauth::OAuthError> {
    // 利用者の既定のブラウザで開く。
    #[cfg(target_os = "macos")]
    let mut opener = std::process::Command::new("open");
    #[cfg(windows)]
    let mut opener = {
        // `cmd /C start` は URL の中の & を区切りとして読むので使わない。
        let mut command = std::process::Command::new("rundll32");
        command.arg("url.dll,FileProtocolHandler");
        command
    };
    #[cfg(all(unix, not(target_os = "macos")))]
    let mut opener = std::process::Command::new("xdg-open");
    let _ = opener.arg(&sign_in.url).status();
    sign_in.finish(Duration::from_secs(180))
}

/// アカウントとの接続をやめ、復旧断片を残りの置き場所に預け直す。
#[tauri::command(async)]
fn cloud_disconnect(state: State<'_, AppState>, account: Account) -> Result<RecoveryInfo, String> {
    let vault_id = with_vault(&state, |v| Ok(v.vault_id().to_owned()))?;
    // 預けてある断片を消してから、接続の情報を捨てる。
    let store = account_store(&state, account);
    off_runtime(|| placement::clear(&vault_id, &[store.as_ref() as &dyn ShareStore]));
    let _ = device_store(&state)?.remove(account.token_name(), 0);
    replace_recovery(&state)
}

/// バックアップを作り直す。Vault が変わるたびに呼ぶ。失敗しても操作は止めず、状態に記録する。
fn backup_now(state: &AppState) {
    let Some(dir) = &state.backup_dir else { return };
    let exported = {
        let inner = state.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.vault.as_ref().and_then(|v| Some((v.vault_id().to_owned(), v.export_backup().ok()?)))
    };
    let ok = exported.is_some_and(|(vault_id, bytes)| backup::write_to_dir(dir, &vault_id, &bytes).is_ok());
    *state.backup_state.lock().unwrap_or_else(|e| e.into_inner()) = if ok { "ok" } else { "failed" };
}

/// バックアップから、この端末に Vault を復元する。
///
/// 復旧断片は、預け先（iCloud キーチェーンなど）にあるものを自動で使い、足りない分だけを
/// 利用者が入力する。復元後は新しい復旧断片を預け直す。
#[tauri::command(async, rename_all = "snake_case")]
fn restore_backup(state: State<'_, AppState>, shares: Vec<String>) -> Result<RecoveryInfo, String> {
    if state.shared().is_some() || DeviceVault::exists(&state.vault_path) {
        return Err(tr!("この {device} には既に Vault があります。", "This {device} already has a vault.", device = platform::DEVICE));
    }
    let candidates = state.backup_dir.as_deref().map(backup::candidates_in_dir).unwrap_or_default();
    if candidates.is_empty() {
        return Err(tr!("バックアップが見つかりません。", "No backup found.").to_string());
    }
    let typed = typed_shares(shares);
    // 新しい順に試し、開けた最初のものを使う。壊れたファイルや別の Vault のファイルが混じっていても、止まらない。
    let mut restored = None;
    let mut first_error = None;
    for (path, vault_id) in candidates {
        let attempt = (|| {
            let bytes =
                std::fs::read(&path).map_err(|_| tr!("バックアップを読めませんでした。", "Couldn't read the backup.").to_string())?;
            let mut shares = typed.clone();
            shares.extend(collect_shares(&state, &vault_id)?);
            let refs: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
            Vault::restore_from_backup(&state.vault_path, provider()?, &bytes, &refs, state.protection, &mut OsRng)
                .map_err(message)
        })();
        match attempt {
            Ok(found) => {
                restored = Some((found, vault_id));
                break;
            }
            Err(e) => {
                first_error.get_or_insert(e);
            }
        }
    }
    let Some(((vault, new_shares), vault_id)) = restored else { return Err(first_error.unwrap_or_default()) };
    state.lock().vault = Some(vault);
    let info = place_shares(&state, &vault_id, new_shares)?;
    // 復元後は鍵が変わっているので、バックアップも作り直す。
    backup_now(&state);
    Ok(info)
}

/// 本人確認の画面に出す説明（macOS は「NoHack が〜しようとしています」の形で表示する）。
fn unlock_reason() -> &'static str {
    tr!("Vault のロックを解除", "unlock your vault")
}

#[tauri::command(async)]
fn create_vault(state: State<'_, AppState>) -> Result<RecoveryInfo, String> {
    if state.shared().is_some() {
        return Err(tr!("分散モードの準備中です。先に取りやめてください。", "Multi-device setup is in progress. Cancel it first.").into());
    }
    let mut inner = state.lock();
    let (vault, shares) =
        Vault::create(&state.vault_path, provider()?, state.protection, &mut OsRng).map_err(message)?;
    let vault_id = vault.vault_id().to_owned();
    inner.vault = Some(vault);
    drop(inner);
    let info = place_shares(&state, &vault_id, shares)?;
    backup_now(&state);
    Ok(info)
}

#[tauri::command(async)]
fn unlock<R: Runtime>(app: AppHandle<R>, state: State<'_, AppState>) -> Result<(), String> {
    if let Some(shared) = state.shared_ready() {
        drop(state.lock());
        return shared.unlock();
    }
    // 本人確認の画面が出ている間は状態の鍵を握らない（画面の更新や拡張への応答を止めないため）。
    let mut vault = Vault::open(&state.vault_path, provider()?).map_err(message)?;
    vault.unlock(unlock_reason()).map_err(message)?;
    state.lock().vault = Some(vault);
    fetch_missing_icons(&app);
    check_health(&app);
    Ok(())
}

fn lock_now(state: &AppState) {
    // コピーした秘密がクリップボードに残っていれば消す。
    clear_copied_secret();
    OVEREXPOSED.store(false, Ordering::SeqCst);
    DAMAGED.store(0, Ordering::SeqCst);
    // 施錠したら、確認待ちの入力も取り消す。
    state.approvals.cancel();
    if let Some(link) = state.link() {
        link.host().gate().deny_all();
    }
    if let Some(shared) = state.shared() {
        shared.lock();
    }
    let mut inner = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(vault) = inner.vault.as_mut() {
        vault.lock();
    }
}

#[tauri::command(async)]
fn lock(state: State<'_, AppState>) {
    lock_now(&state);
}

#[tauri::command(async, rename_all = "snake_case")]
fn recover(state: State<'_, AppState>, shares: Vec<String>) -> Result<RecoveryInfo, String> {
    if state.shared().is_some() {
        return Err(tr!("分散モードの復旧にはまだ対応していません。", "Restoring a multi-device vault isn't supported yet.").into());
    }
    let mut shares = typed_shares(shares);
    // この端末に預けてある断片があれば、それも使う（利用者が入力するのは残りだけでよい）。
    let vault_id = DeviceVault::stored_vault_id(&state.vault_path).ok_or_else(|| message(VaultError::NoVault))?;
    shares.extend(collect_shares(&state, &vault_id)?);
    let mut inner = state.lock();
    // 復旧はファイルを開き直すので、開いている Vault を先に閉じる。
    inner.vault = None;
    let refs: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
    let (vault, new_shares) =
        Vault::recover(&state.vault_path, provider()?, &refs, state.protection, &mut OsRng).map_err(message)?;
    inner.vault = Some(vault);
    drop(inner);
    let info = place_shares(&state, &vault_id, new_shares)?;
    backup_now(&state);
    Ok(info)
}

#[tauri::command(async)]
fn list_items(state: State<'_, AppState>) -> Result<Vec<site_icons::ItemView>, String> {
    if let Some(shared) = state.shared_ready() {
        drop(state.lock());
        return Ok(shared.list()?.into_iter().map(site_icons::view).collect());
    }
    Ok(with_vault(&state, |v| v.list())?.into_iter().map(site_icons::view).collect())
}

/// ロゴもアイコンもない項目について、そのサイトからアイコンを取りに行く（裏で、1 サイト 1 回）。
fn fetch_missing_icons<R: Runtime>(app: &AppHandle<R>) {
    let app = app.clone();
    std::thread::spawn(move || {
        let state = app.state::<AppState>();
        let Ok(items) = with_vault(&state, |v| v.list()) else { return };
        for item in items.into_iter().filter(site_icons::wants_icon) {
            let Some(home) = site_icon::home_page(&item.url) else { continue };
            if !site_icons::first_try(&home) {
                continue;
            }
            if let Some(png) = site_icons::fetch(&item.url) {
                // 取っている間に施錠・削除されていたら、何もしない。
                let _ = with_vault(&state, |v| v.set_icon(&item.id, &png, &mut OsRng));
            }
        }
    });
}

#[tauri::command(async, rename_all = "snake_case")]
fn save_item<R: Runtime>(app: AppHandle<R>, state: State<'_, AppState>, id: Option<String>, form: ItemForm) -> Result<(), String> {
    if form.title.trim().is_empty() {
        return Err(tr!("題名を入力してください。", "Enter a title.").into());
    }
    // 打ち間違えたセットアップキーを、黙って保存しない（ログインのときに初めて気づくことになる）。
    if !form.totp.trim().is_empty() && totp::Totp::parse(form.totp.trim()).is_err() {
        return Err(tr!(
            "2 段階認証のセットアップキーの形式が正しくありません。サイトに表示された英数字（または otpauth:// で始まる文字列）を入力してください。",
            "That two-factor setup key isn't valid. Enter the letters and numbers the site showed you (or the text starting with otpauth://)."
        )
        .into());
    }
    if let Some(shared) = state.shared_ready() {
        drop(state.lock());
        let mut input = ItemInput {
            title: form.title.trim().to_owned(),
            username: form.username.clone(),
            url: form.url.trim().to_owned(),
            password: form.password.clone(),
            notes: form.notes.clone(),
            totp: form.totp.trim().to_owned(),
        };
        // 空の欄は既存の値を保つ。既存の値を読むには、他の端末の協力が要る。
        if let (Some(id), true) = (&id, input.password.is_empty() || input.totp.is_empty()) {
            let opened = shared.open(id, None, false)?;
            if input.password.is_empty() {
                input.password = opened.password.to_string();
            }
            if input.totp.is_empty() {
                input.totp = opened.totp.to_string();
            }
        }
        return shared.save_item(id.as_deref(), &input);
    }
    let saved = with_vault(&state, |v| {
        let mut input = ItemInput {
            title: form.title.trim().to_owned(),
            username: form.username.clone(),
            url: form.url.trim().to_owned(),
            password: form.password.clone(),
            notes: form.notes.clone(),
            totp: form.totp.trim().to_owned(),
        };
        match &id {
            Some(id) => {
                // 空の欄は既存の値を保つ（画面にはまだ 2FA の欄が無い。スマホで入れた秘密鍵を消さない）。
                if input.totp.is_empty() {
                    input.totp = v.reveal(id)?.totp.clone();
                }
                if input.password.is_empty() {
                    input.password = v.reveal(id)?.password.clone();
                }
                v.update(id, &input, &mut OsRng)
            }
            None => v.add(&input, &mut OsRng).map(|_| ()),
        }
    });
    if saved.is_ok() {
        backup_now(&state);
        fetch_missing_icons(&app);
    }
    saved
}

/// 他のパスワードマネージャーの書き出しファイルを読み、取り込む前の確認に見せる。
#[tauri::command(async, rename_all = "snake_case")]
fn import_preview(state: State<'_, AppState>, data: Vec<u8>) -> Result<import::Preview, String> {
    let existing = match state.shared_ready() {
        Some(shared) => {
            drop(state.lock());
            shared.list()?
        }
        None => with_vault(&state, |v| v.list())?,
    };
    import::preview(data, &existing)
}

/// 確かめた項目を保存する。保存した数を返す。
#[tauri::command(async, rename_all = "snake_case")]
fn import_commit<R: Runtime>(app: AppHandle<R>, state: State<'_, AppState>, include_duplicates: bool) -> Result<usize, String> {
    let items = import::take(include_duplicates)?;
    if let Some(shared) = state.shared_ready() {
        drop(state.lock());
        return shared.import_items(&items);
    }
    let saved = with_vault(&state, |v| {
        for item in &items {
            v.add(item, &mut OsRng)?;
        }
        Ok(items.len())
    });
    if saved.is_ok() {
        backup_now(&state);
        fetch_missing_icons(&app);
    }
    saved
}

#[tauri::command(rename_all = "snake_case")]
fn import_cancel() {
    import::cancel();
}

#[tauri::command(async, rename_all = "snake_case")]
fn delete_item(state: State<'_, AppState>, id: String) -> Result<(), String> {
    if let Some(shared) = state.shared_ready() {
        drop(state.lock());
        return shared.delete_item(&id);
    }
    let deleted = with_vault(&state, |v| v.delete(&id));
    if deleted.is_ok() {
        backup_now(&state);
    }
    deleted
}

/// 利用者が表示を求めた 1 項目のパスワードとメモを画面へ渡す。
#[tauri::command(async, rename_all = "snake_case")]
fn reveal_item(state: State<'_, AppState>, id: String) -> Result<(String, String), String> {
    if let Some(shared) = state.shared_ready() {
        drop(state.lock());
        return shared.reveal(&id);
    }
    with_vault(&state, |v| v.reveal(&id).map(|s| (s.password.clone(), s.notes.clone())))
}

fn set_clipboard(text: &str) -> Result<(), String> {
    arboard::Clipboard::new()
        .and_then(|mut c| c.set_text(text))
        .map_err(|_| tr!("クリップボードに書き込めませんでした。", "Couldn't copy to the clipboard.").to_string())
}

/// 秘密（パスワード・確認コード）をクリップボードへ書き込む。クリップボードの履歴を残すアプリや、
/// ほかの端末への共有に載らないよう、OS ごとの「秘密」の印を付ける。
fn set_clipboard_secret(text: &str) -> Result<(), String> {
    let written = arboard::Clipboard::new().and_then(|mut c| {
        let set = c.set();
        #[cfg(target_os = "macos")]
        let set = arboard::SetExtApple::exclude_from_history(set);
        #[cfg(windows)]
        let set = {
            use arboard::SetExtWindows;
            set.exclude_from_history().exclude_from_cloud()
        };
        #[cfg(all(unix, not(target_os = "macos")))]
        let set = arboard::SetExtLinux::exclude_from_history(set);
        set.text(text)
    });
    written.map_err(|_| tr!("クリップボードに書き込めませんでした。", "Couldn't copy to the clipboard.").to_string())
}

/// 最後にコピーした秘密。施錠や終了のときに、クリップボードに残っていれば消すために覚えておく。
static LAST_COPIED: Mutex<Option<Zeroizing<String>>> = Mutex::new(None);

/// クリップボードの中身が、最後にコピーした秘密のままなら消す。
fn clear_copied_secret() {
    let Some(secret) = LAST_COPIED.lock().unwrap_or_else(|e| e.into_inner()).take() else { return };
    if let Ok(mut clipboard) = arboard::Clipboard::new() {
        if clipboard.get_text().is_ok_and(|current| current == *secret) {
            let _ = clipboard.set_text("");
        }
    }
}

/// 秘密をコピーし、一定時間後、まだ同じ内容なら消す。
fn copy_secret<R: Runtime>(app: AppHandle<R>, state: &AppState, secret: Zeroizing<String>) -> Result<(), String> {
    set_clipboard_secret(&secret)?;
    *LAST_COPIED.lock().unwrap_or_else(|e| e.into_inner()) = Some(secret.clone());
    let generation = state.clipboard_generation.fetch_add(1, Ordering::SeqCst) + 1;
    std::thread::spawn(move || {
        std::thread::sleep(CLIPBOARD_CLEAR);
        let state = app.state::<AppState>();
        if state.clipboard_generation.load(Ordering::SeqCst) == generation {
            clear_copied_secret();
        }
    });
    Ok(())
}

/// パスワードをクリップボードへ書き込む。画面には渡さない。一定時間後、まだ同じ内容なら消す。
#[tauri::command(async, rename_all = "snake_case")]
fn copy_password<R: Runtime>(app: AppHandle<R>, state: State<'_, AppState>, id: String) -> Result<(), String> {
    let password = Zeroizing::new(match state.shared_ready() {
        Some(shared) => {
            drop(state.lock());
            shared.reveal(&id)?.0
        }
        None => with_vault(&state, |v| v.reveal(&id).map(|s| s.password.clone()))?,
    });
    copy_secret(app, &state, password)
}

/// いまの確認コード（2FA）をクリップボードへ書き込む。設定（秘密鍵）は画面に渡さない。残りの秒数を返す。
#[tauri::command(async, rename_all = "snake_case")]
fn copy_totp<R: Runtime>(app: AppHandle<R>, state: State<'_, AppState>, id: String) -> Result<u64, String> {
    let setup = Zeroizing::new(match state.shared_ready() {
        Some(shared) => {
            drop(state.lock());
            shared.open(&id, None, false)?.totp.to_string()
        }
        None => with_vault(&state, |v| v.reveal(&id).map(|s| s.totp.clone()))?,
    });
    let totp = totp::Totp::parse(&setup)
        .map_err(|_| tr!("この項目には、確認コードの設定がありません。", "This item has no verification code set up.").to_string())?;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let code = totp.at(now);
    copy_secret(app, &state, Zeroizing::new(code.code))?;
    Ok(code.seconds_left)
}

#[tauri::command(async, rename_all = "snake_case")]
fn copy_text(state: State<'_, AppState>, text: String) -> Result<(), String> {
    state.clipboard_generation.fetch_add(1, Ordering::SeqCst);
    set_clipboard(&text)
}

/// 偏りのない乱数でパスワードを作る。
#[tauri::command(async, rename_all = "snake_case")]
fn generate_password(length: usize) -> String {
    const CHARSET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#$%&*+-=?@^_";
    let length = length.clamp(8, 128);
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

/// ブラウザ拡張からのパスキーの作成・ログイン。
fn handle_passkey<R: Runtime>(
    app: &tauri::AppHandle<R>,
    state: &AppState,
    allowed: &[String],
    envelope: &browser_protocol::Envelope,
) -> browser_protocol::Response {
    if !allowed.contains(&envelope.caller) {
        return browser_protocol::Response::error(browser_protocol::ErrorCode::NotAllowed);
    }
    passkey_request(app, state, &envelope.request, None)
}

/// パスキーの作成・ログイン 1 件。判断は `passkey_bridge`、確認は利用者。
/// `agent` は、AI エージェントの依頼のときの、エージェントが名乗った名前と、申告した作業の説明。
fn passkey_request<R: Runtime>(
    app: &tauri::AppHandle<R>,
    state: &AppState,
    request: &browser_protocol::Request,
    agent: Option<(&str, &str)>,
) -> browser_protocol::Response {
    use browser_protocol::{ErrorCode, Response};
    // 分散モードの Vault はパスキーを保てないので、ブラウザ標準の動作に任せる。
    if state.shared().is_some() {
        return Response::error(ErrorCode::Unavailable);
    }
    let parsed = match passkey_bridge::parse(request) {
        Ok(p) => p,
        Err(code) => return Response::error(code),
    };
    let described = {
        // ページからの依頼は、利用者の操作に数えない（ページが依頼を繰り返して、自動ロックを先送りできないように）。
        let inner = state.inner.lock().unwrap_or_else(|e| e.into_inner());
        let exists = inner.vault.is_some() || DeviceVault::exists(&state.vault_path);
        match inner.vault.as_ref().filter(|v| v.is_unlocked()) {
            None => return Response::error(if exists { ErrorCode::Locked } else { ErrorCode::NoVault }),
            Some(vault) => match passkey_bridge::describe(vault, &parsed) {
                Ok(d) => d,
                Err(code) => return Response::error(code),
            },
        }
    };
    let kind = match parsed.kind {
        passkey_bridge::Kind::Create { .. } => "passkey_create",
        passkey_bridge::Kind::Get { .. } => "passkey_get",
    };
    let notify_app = app.clone();
    let ok = match state.device_guard() {
        // 端末が登録されていれば、画面の確認では許可しない。端末の署名だけが許可になる。
        Some(link) => link.approve(match agent {
            Some((agent, purpose)) => link::agent_operation(kind, agent, purpose, &parsed.origin, None, &described.title, &described.username),
            None => link::use_operation(kind, &parsed.origin, None, &described.title, &described.username),
        }),
        None => match state.approvals.request_outcome(
            kind,
            agent.map_or("", |a| a.0),
            agent.map_or("", |a| a.1),
            &parsed.origin,
            &described.title,
            &described.username,
            APPROVAL_TIMEOUT,
            move || show_main(&notify_app),
        ) {
            approval::Outcome::Allowed => true,
            // 別の確認が出ていて、利用者はこの依頼を見ていない。「断られた」ではなく「使えない」と答える
            // （ページは、ブラウザ自身のパスキーの画面に進める）。
            approval::Outcome::Busy => return Response::error(ErrorCode::Unavailable),
            approval::Outcome::Denied | approval::Outcome::NoAnswer => false,
        },
    };
    if !ok {
        return Response::error(ErrorCode::Denied);
    }
    let response = {
        let mut inner = state.lock();
        match inner.vault.as_mut().filter(|v| v.is_unlocked()) {
            Some(vault) => passkey_bridge::finish(vault, &parsed, &described),
            None => Response::error(ErrorCode::Locked),
        }
    };
    // 作ったパスキーは、そのサイトに入る唯一の手段かもしれない。すぐバックアップに入れる。
    if matches!(response, Response::PasskeyCreated { .. }) {
        backup_now(state);
    }
    response
}

fn show_main<R: Runtime>(app: &AppHandle<R>) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn toggle_main(app: &AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        if window.is_visible().unwrap_or(false) && window.is_focused().unwrap_or(false) {
            let _ = window.hide();
        } else {
            show_main(app);
        }
    }
}

fn vault_path(app: &AppHandle) -> Result<PathBuf, Box<dyn std::error::Error>> {
    // 開発や検証で実データと分けたいときは NOHACK_DATA_DIR で置き場所を変える。
    let dir = match std::env::var_os("NOHACK_DATA_DIR") {
        Some(dir) => PathBuf::from(dir),
        None => app.path().app_data_dir()?,
    };
    std::fs::create_dir_all(&dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700))?;
    }
    Ok(dir.join("vault.db"))
}

/// 画面から呼べるコマンドを登録する。テストでも同じ登録を使う。
fn with_commands<R: Runtime>(builder: tauri::Builder<R>) -> tauri::Builder<R> {
    builder.invoke_handler(tauri::generate_handler![
        import_preview,
        import_commit,
        import_cancel,
        status,
        touch,
        answer_approval,
        cloud_status,
        delete_damaged,
        refresh_recovery,
        confirm_recovery,
        save_recovery_kit,
        copy_recovery,
        cloud_connect,
        cloud_disconnect,
        restore_backup,
        shared_start,
        shared_cancel,
        shared_propose,
        shared_accept,
        shared_reject,
        shared_create,
        sync_now,
        link_status,
        link_start_pairing,
        link_confirm,
        link_reject,
        link_revoke,
        link_set_fill_mode,
        create_vault,
        unlock,
        lock,
        recover,
        list_items,
        save_item,
        delete_item,
        reveal_item,
        copy_password,
        copy_totp,
        copy_text,
        generate_password,
        set_language,
        updates::update_status,
        updates::check_update,
        updates::install_update,
    ])
}

/// 配布版では、拡張の中継（nohack-native-host）がアプリと同じ場所にある。起動のたびに Chrome への
/// 登録を書き直す（アプリを動かした・更新したときに、登録が古い場所を指したままにならないように）。
fn register_native_host() {
    let Ok(exe) = std::env::current_exe() else { return };
    let Some(dir) = exe.parent() else { return };
    let host = dir.join(if cfg!(windows) { "nohack-native-host.exe" } else { "nohack-native-host" });
    if !host.is_file() {
        return;
    }
    std::thread::spawn(move || match std::process::Command::new(&host).arg("install").output() {
        Ok(out) if out.status.success() => {}
        Ok(out) => eprintln!("native host install failed: {}", String::from_utf8_lossy(&out.stderr)),
        Err(e) => eprintln!("native host install failed: {e}"),
    });
}

/// 画面が決めた表示言語（"ja" | "en" など）。以後の文言（エラー、メニュー、端末に出す説明）をそろえる。
#[tauri::command(rename_all = "snake_case")]
fn set_language<R: Runtime>(app: AppHandle<R>, tag: String) {
    i18n::set_language(&tag);
    if let (Some(tray), Ok(menu)) = (app.tray_by_id("main"), tray_menu(&app)) {
        let _ = tray.set_menu(Some(menu));
    }
}

/// メニューバーのアイコンのメニュー。
fn tray_menu<R: Runtime, M: Manager<R>>(app: &M) -> tauri::Result<Menu<R>> {
    let open = MenuItem::with_id(app, "open", tr!("NoHack を開く", "Open NoHack"), true, None::<&str>)?;
    let lock = MenuItem::with_id(app, "lock", tr!("今すぐロック", "Lock now"), true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", tr!("終了", "Quit NoHack"), true, None::<&str>)?;
    Menu::with_items(app, &[&open, &lock, &quit])
}

fn main() {
    let mut builder = tauri::Builder::default();
    // 2 つ目を起動したら、新しく立ち上げずに、動いているほうのウィンドウを出す
    // （別々に解錠された 2 つのアプリができて、拡張や AI が施錠されたほうにつながる、ということを起こさない）。
    // データ置き場を分けて動かす検証（NOHACK_DATA_DIR）は、別のアプリとして扱う。
    if std::env::var_os("NOHACK_DATA_DIR").is_none() {
        builder = builder.plugin(tauri_plugin_single_instance::init(|app, _, _| show_main(app)));
    }
    with_commands(builder)
        .plugin(tauri_plugin_updater::Builder::new().build())
        .plugin(tauri_plugin_dialog::init())
        .manage(updates::Updates::default())
        .setup(|app| {
            // Dock には出さず、メニューバーにだけ常駐する。
            // 検証で通常のアプリとして扱いたいときは NOHACK_SHOW_IN_DOCK で Dock にも出す。
            #[cfg(target_os = "macos")]
            if std::env::var_os("NOHACK_SHOW_IN_DOCK").is_none() {
                app.set_activation_policy(tauri::ActivationPolicy::Accessory);
            }

            let state = AppState {
                vault_path: vault_path(app.handle())?,
                inner: Mutex::new(Inner { vault: None, last_activity: Instant::now() }),
                clipboard_generation: AtomicU64::new(0),
                approvals: Default::default(),
                protection: KeyProtection::UserVerification,
                // バックアップの置き場所。NOHACK_BACKUP_DIR で指定できる。
                backup_dir: std::env::var_os("NOHACK_BACKUP_DIR").map(PathBuf::from).or_else(default_backup_dir),
                backup_state: Mutex::new("off"),
                link: Mutex::new(None),
                unlock_wanted: Mutex::new(None),
                shared: Mutex::new(None),
                // 既定では n0 の公開リレーを使う。同じ LAN や検証では NOHACK_P2P=direct で直接接続だけにする。
                connectivity: match std::env::var("NOHACK_P2P").as_deref() {
                    Ok("direct") => p2p_transport::Connectivity::DirectOnly,
                    _ => p2p_transport::Connectivity::PublicRelays,
                },
            };
            app.manage(state);

            let menu = tray_menu(app)?;
            TrayIconBuilder::with_id("main")
                // macOS は単色の型（メニューバーの色に合わせて描かれる）。ほかの OS はアプリのアイコン。
                .icon_templated(tauri::image::Image::from_bytes(if cfg!(target_os = "macos") {
                    include_bytes!("../icons/tray.png").as_slice()
                } else {
                    include_bytes!("../icons/icon.png").as_slice()
                })?)
                .tooltip("NoHack")
                .menu(&menu)
                .show_menu_on_left_click(false)
                .on_menu_event(|app, event| match event.id().as_ref() {
                    "open" => show_main(app),
                    "lock" => lock_now(&app.state::<AppState>()),
                    "quit" => {
                        lock_now(&app.state::<AppState>());
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click { button: MouseButton::Left, button_state: MouseButtonState::Up, .. } = event {
                        toggle_main(tray.app_handle());
                    }
                })
                .build(app)?;

            // 新しい版を確かめる（開発中のビルドでは確かめない）。
            updates::start(app.handle());
            // 同梱した拡張の中継を、Chrome に登録する（配布版だけ。開発中は手で登録する）。
            register_native_host();

            // 保存済みの分散モードがあれば再開する。
            {
                let state = app.state::<AppState>();
                if shared::SharedMode::exists(&state.shared_path()) {
                    match shared::SharedMode::start(&state.shared_path(), state.protection, state.connectivity) {
                        Ok(mode) => *state.shared.lock().unwrap_or_else(|e| e.into_inner()) = Some(Arc::new(mode)),
                        Err(e) => eprintln!("{e}"),
                    }
                }
            }

            // 端末が登録済みなら、承認の通信を再開する（登録がなければ外部へは接続しない）。
            {
                let state = app.state::<AppState>();
                if state.vault_path.parent().is_some_and(link::has_saved_devices) {
                    if let Err(e) = state.ensure_link() {
                        eprintln!("device approval is unavailable: {e}");
                    }
                }
            }

            // 定期的な処理: 操作がなければ施錠、端末の状態の保存、他の端末からの取り込み。
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                // 操作がない状態が続いている間は、施錠を繰り返さない（切り替わったときに 1 回だけ）。
                let mut was_idle = false;
                for tick in 0u64.. {
                    // スリープの間は、経過時間の時計（Instant）が止まる OS がある。壁時計が飛んでいたら、
                    // 眠っていたとみなして施錠する（ふたを閉じて持ち歩いた端末が、開いたまま戻らないように）。
                    // 測るのは、この待ちの間だけ（下の同期などにかかった時間を、眠っていた時間に数えない）。
                    let before = std::time::SystemTime::now();
                    std::thread::sleep(Duration::from_secs(2));
                    let slept = before.elapsed().is_ok_and(|gap| gap >= SLEEP_GAP);
                    let state = handle.state::<AppState>();
                    let idle = state.inner.lock().unwrap_or_else(|e| e.into_inner()).last_activity.elapsed() >= AUTO_LOCK;
                    // 確認の画面に答えている最中には、時間切れの施錠で取り消さない（確認には、それ自身の時間切れがある）。
                    let answering = state.approvals.view().is_some();
                    if slept || (idle && !was_idle && !answering) {
                        lock_now(&state);
                    }
                    // 確認に答えている間に来た時間切れは、確認が終わってから施錠する。
                    was_idle = idle && (slept || !answering);
                    if let Some(shared) = state.shared() {
                        shared.ensure_open();
                        shared.persist_if_changed();
                        if tick % 5 == 0 {
                            shared.sync_once();
                        }
                    }
                }
            });

            // 他の端末から「項目が変わった」が届いたら、すぐ取り込む（定期の取り込みは上の見回りが続ける）。
            let handle = app.handle().clone();
            std::thread::spawn(move || loop {
                match handle.state::<AppState>().shared_ready() {
                    Some(shared) => {
                        shared.wait_and_pull(Duration::from_secs(2));
                    }
                    None => std::thread::sleep(Duration::from_secs(2)),
                }
            });

            // ブラウザ拡張からの要求の受け口。作れなくてもアプリ本体は動かす。
            let handle = app.handle().clone();
            let allowed = vec![browser_protocol::extension_origin(browser_protocol::DEV_EXTENSION_ID)];
            let socket = app.state::<AppState>().vault_path.with_file_name("bridge.sock");
            let gateway = agent_gateway::Gateway::new(allowed.clone());
            let agent_host: Arc<dyn agent_gateway::Host> = Arc::new(agent::AppHost::new(handle.clone()));
            let listening = bridge::listen(&socket, move |envelope| {
                let state = handle.state::<AppState>();
                // AI エージェントの依頼と、拡張がその作業を受け取るやり取り。
                if let Some(response) = gateway.handle(&agent_host, &envelope) {
                    return response;
                }
                if matches!(envelope.request, browser_protocol::Request::PasskeyCreate { .. } | browser_protocol::Request::PasskeyGet { .. }) {
                    return handle_passkey(&handle, &state, &allowed, &envelope);
                }
                // 項目の出どころ（単独の Vault か分散 Vault）を選んで処理する。
                // 分散 Vault は他の端末との通信を待つので、その間は状態の鍵を握らない。
                let with_source = |touch: bool, f: &dyn Fn(Option<&dyn bridge::ItemSource>, bool) -> bridge::Plan| {
                    if let Some(shared) = state.shared_ready() {
                        if touch {
                            drop(state.lock());
                        }
                        return f(Some(shared.as_ref()), true);
                    }
                    let inner = if touch { state.lock() } else { state.inner.lock().unwrap_or_else(|e| e.into_inner()) };
                    let exists = inner.vault.is_some() || DeviceVault::exists(&state.vault_path);
                    f(inner.vault.as_ref().map(|v| v as &dyn bridge::ItemSource), exists)
                };
                // 判定。認証情報はまだ取り出さない。
                let (item, origin) = match with_source(false, &|source, exists| bridge::plan(source, exists, &allowed, &envelope)) {
                    bridge::Plan::Respond(response) => return response,
                    bridge::Plan::Confirm { item, origin } => (item, origin),
                };
                // 利用者に確認する。
                let app = handle.clone();
                let allowed_by_user = match state.device_guard() {
                    Some(link) => link.approve(link::use_operation("fill", &origin, Some(&item.id), &item.title, &item.username)),
                    None => state.approvals.request(&origin, &item.title, &item.username, APPROVAL_TIMEOUT, move || show_main(&app)),
                };
                if !allowed_by_user {
                    return browser_protocol::Response::error(browser_protocol::ErrorCode::Denied);
                }
                // 許可された。状態が変わっていないか確かめ直してから渡す。
                let plan = with_source(true, &|source, exists| {
                    bridge::Plan::Respond(bridge::reveal_confirmed(source, exists, &allowed, &envelope, &item))
                });
                match plan {
                    bridge::Plan::Respond(response) => response,
                    bridge::Plan::Confirm { .. } => browser_protocol::Response::error(browser_protocol::ErrorCode::Unavailable),
                }
            });
            if let Err(e) = listening {
                eprintln!("browser bridge is disabled: {e}");
            }

            // macOS ではメニューバーのアイコンから開く。Windows の通知領域は、新しいアイコンを
            // 折りたたんで隠すので、起動したらウィンドウを出す。
            if cfg!(not(target_os = "macos")) || std::env::var_os("NOHACK_SHOW_ON_START").is_some() {
                show_main(app.handle());
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            // ウィンドウを閉じても終了せず、メニューバーに残る。
            if let WindowEvent::CloseRequested { api, .. } = event {
                let _ = window.hide();
                api.prevent_close();
            }
        })
        .build(tauri::generate_context!())
        .expect("failed to start the application")
        .run(|_app, _event| {
            // macOS: Dock のアイコンやアプリの再起動で呼ばれたら、ウィンドウを出す。
            #[cfg(target_os = "macos")]
            if let tauri::RunEvent::Reopen { .. } = _event {
                show_main(_app);
            }
        });
}

/// 画面（apps/desktop/ui）が送るのと同じ形の JSON でコマンドを呼び、配線を確かめる。
/// 引数の名前や形を変えたら、画面側の構造体とここを一緒に直すこと。
/// クリップボードに書き込むコマンドは、利用者のクリップボードを壊さないよう呼ばない。
#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use serde::de::DeserializeOwned;
    use serde_json::{json, Value};
    use tauri::ipc::{CallbackFn, InvokeBody};
    use tauri::test::{get_ipc_response, mock_builder, mock_context, noop_assets, MockRuntime, INVOKE_KEY};
    use tauri::webview::InvokeRequest;
    use tauri::WebviewWindow;

    fn call<T: DeserializeOwned>(window: &WebviewWindow<MockRuntime>, cmd: &str, args: Value) -> Result<T, String> {
        // 文言を確かめる検査は日本語で書いている。
        i18n::set(i18n::Lang::Ja);
        let request = InvokeRequest {
            cmd: cmd.into(),
            callback: CallbackFn(0),
            error: CallbackFn(1),
            url: "tauri://localhost".parse().unwrap(),
            body: InvokeBody::Json(args),
            headers: Default::default(),
            invoke_key: INVOKE_KEY.to_string(),
        };
        match get_ipc_response(window, request) {
            Ok(body) => Ok(body.deserialize::<T>().expect("response shape")),
            Err(e) => Err(e.as_str().unwrap_or("non-string error").to_owned()),
        }
    }

    #[test]
    fn the_ui_flow_works_end_to_end() {
        if PlatformKeys::new().is_err() {
            eprintln!("the hardware key store is not available here; skipping");
            return;
        }
        let dir = std::env::temp_dir().join(format!("nohack-desktop-test-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let app = with_commands(mock_builder()).build(mock_context(noop_assets())).unwrap();
        app.manage(AppState {
            vault_path: dir.join("vault.db"),
            inner: Mutex::new(Inner { vault: None, last_activity: Instant::now() }),
            clipboard_generation: AtomicU64::new(0),
            approvals: Default::default(),
            protection: KeyProtection::DeviceOnly,
            shared: Mutex::new(None),
            connectivity: p2p_transport::Connectivity::DirectOnly,
            backup_dir: None,
            backup_state: Mutex::new("off"),
            link: Mutex::new(None),
            unlock_wanted: Mutex::new(None),
        });
        let w = tauri::WebviewWindowBuilder::new(&app, "main", Default::default()).build().unwrap();

        // 初回: Vault がない
        let status: Value = call(&w, "status", json!({})).unwrap();
        assert_eq!(status, json!({ "exists": false, "unlocked": false, "approval": null, "link": { "strict": false, "devices": 0 }, "mode": "none", "pairing": null, "backup": "off", "backup_found": false, "items_rev": 0 }));

        // 作成すると復旧断片が 3 個返り、解錠済みになる
        // 作成すると、復旧断片 3 個のうち 1 個は端末に預けられ、控えるのは 2 個になる
        let info: Value = call(&w, "create_vault", json!({})).unwrap();
        assert_eq!((info["tier"].as_str(), info["stored_in"].clone()), (Some("manual"), json!(["この端末"])));
        let shares: Vec<String> = serde_json::from_value(info["manual"].clone()).unwrap();
        assert_eq!(shares.len(), 2);
        // 控える断片があるうちは「まだ控えていない」と覚えている。控えたと答えると消える。
        assert_eq!(call::<Value>(&w, "cloud_status", json!({})).unwrap()["unsaved"], true);
        call::<()>(&w, "confirm_recovery", json!({})).unwrap();
        assert_eq!(call::<Value>(&w, "cloud_status", json!({})).unwrap()["unsaved"], false);
        let status: Value = call(&w, "status", json!({})).unwrap();
        assert_eq!(status, json!({ "exists": true, "unlocked": true, "approval": null, "link": { "strict": false, "devices": 0 }, "mode": "standard", "pairing": null, "backup": "off", "backup_found": false, "items_rev": 0 }));

        // 追加 → 一覧（一覧にパスワードは含まれない）
        let form = json!({ "title": " GitHub ", "username": "tester", "url": "https://github.com", "password": "first-password", "notes": "memo" });
        call::<()>(&w, "save_item", json!({ "id": null, "form": form })).unwrap();
        let empty_title = json!({ "title": "  ", "username": "", "url": "", "password": "x", "notes": "" });
        assert!(call::<()>(&w, "save_item", json!({ "id": null, "form": empty_title })).is_err());
        let items: Vec<Value> = call(&w, "list_items", json!({})).unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(items[0]["title"], "GitHub");
        assert!(!items[0].to_string().contains("first-password"));
        let id = items[0]["id"].as_str().unwrap().to_owned();

        // 移行: 既にある項目（GitHub・tester）は既定で取り込まず、新しい項目だけを保存する。
        // 確かめの結果にパスワードは含まれない。
        let export = b"name,url,username,password,note\nGitHub,https://www.github.com/,tester,other,\nShop,https://shop.example,alice,secret-shop,\n";
        let preview: Value = call(&w, "import_preview", json!({ "data": export.to_vec() })).unwrap();
        assert_eq!((preview["source"].as_str(), preview["total"].as_u64(), preview["duplicates"].as_u64()), (Some("chrome"), Some(2), Some(1)));
        assert!(!preview.to_string().contains("secret-shop"));
        assert_eq!(call::<usize>(&w, "import_commit", json!({ "include_duplicates": false })).unwrap(), 1);
        let after: Vec<Value> = call(&w, "list_items", json!({})).unwrap();
        assert_eq!(after.len(), 2);
        // 確かめ待ちは 1 回で使い切る。
        assert!(call::<usize>(&w, "import_commit", json!({ "include_duplicates": true })).is_err());
        assert!(call::<Value>(&w, "import_preview", json!({ "data": b"hello".to_vec() })).is_err());
        let shop = after.iter().find(|i| i["title"] == "Shop").unwrap()["id"].as_str().unwrap().to_owned();
        call::<()>(&w, "delete_item", json!({ "id": shop })).unwrap();

        // 表示 → 編集（パスワード欄が空なら既存のものを保つ）
        let (password, notes): (String, String) = call(&w, "reveal_item", json!({ "id": id })).unwrap();
        assert_eq!((password.as_str(), notes.as_str()), ("first-password", "memo"));
        let edit = json!({ "title": "GitHub", "username": "tester2", "url": "https://github.com", "password": "", "notes": "memo2" });
        call::<()>(&w, "save_item", json!({ "id": id, "form": edit })).unwrap();
        let (password, notes): (String, String) = call(&w, "reveal_item", json!({ "id": id })).unwrap();
        assert_eq!((password.as_str(), notes.as_str()), ("first-password", "memo2"));

        // 施錠すると何も読めず、画面には "locked" が返る
        call::<()>(&w, "lock", json!({})).unwrap();
        assert_eq!(call::<Vec<Value>>(&w, "list_items", json!({})).unwrap_err(), "locked");
        assert_eq!(call::<(String, String)>(&w, "reveal_item", json!({ "id": id })).unwrap_err(), "locked");
        call::<()>(&w, "unlock", json!({})).unwrap();
        assert_eq!(call::<Vec<Value>>(&w, "list_items", json!({})).unwrap().len(), 1);

        // 復旧（この端末に預けた断片が残っている場合）: 控えた断片 1 個を入れるだけでよい
        call::<()>(&w, "lock", json!({})).unwrap();
        let typo = call::<Value>(&w, "recover", json!({ "shares": ["nhr1-1-zz"] }));
        assert!(typo.unwrap_err().contains("形式"));
        let info: Value = call(&w, "recover", json!({ "shares": [shares[0]] })).unwrap();
        let new_shares: Vec<String> = serde_json::from_value(info["manual"].clone()).unwrap();
        assert_eq!(new_shares.len(), 2);
        assert!(new_shares.iter().all(|s| !shares.contains(s)), "古い断片は作り直される");
        let (password, _): (String, String) = call(&w, "reveal_item", json!({ "id": id })).unwrap();
        assert_eq!(password, "first-password");

        // 復旧（端末を失って預けた断片がない場合）: 控えた断片が 2 個要る。古い断片は使えない。
        for entry in std::fs::read_dir(&dir).unwrap().flatten() {
            if entry.file_name().to_string_lossy().starts_with("recovery-") {
                std::fs::remove_file(entry.path()).unwrap();
            }
        }
        call::<()>(&w, "lock", json!({})).unwrap();
        let one = call::<Value>(&w, "recover", json!({ "shares": [new_shares[0]] }));
        assert!(one.unwrap_err().contains("足りません"));
        assert!(call::<Value>(&w, "recover", json!({ "shares": [shares[0], shares[1]] })).is_err());
        // 復旧キットの文章を、1 つの欄にそのまま貼り付けてよい（1 行の欄では改行が消える）。
        let kit_text = kit::text(&new_shares, &["この端末".to_owned()], true).replace('\n', "");
        let info: Value = call(&w, "recover", json!({ "shares": [kit_text, ""] })).unwrap();
        assert_eq!(info["manual"].as_array().unwrap().len(), 2);
        // 復旧で断片が作り直されたので、また「まだ控えていない」になる。
        assert_eq!(call::<Value>(&w, "cloud_status", json!({})).unwrap()["unsaved"], true);
        let (password, _): (String, String) = call(&w, "reveal_item", json!({ "id": id })).unwrap();
        assert_eq!(password, "first-password");
        call::<()>(&w, "lock", json!({})).unwrap();
        call::<()>(&w, "unlock", json!({})).unwrap();

        // 削除
        call::<()>(&w, "delete_item", json!({ "id": id })).unwrap();
        assert!(call::<Vec<Value>>(&w, "list_items", json!({})).unwrap().is_empty());

        // ブラウザ拡張への入力の確認: 画面には確認待ちが見え、答えるまで要求側は待つ
        for allow in [true, false] {
            let handle = app.handle().clone();
            let asking = std::thread::spawn(move || {
                let state = handle.state::<AppState>();
                state.approvals.request("https://github.com", "GitHub", "tester", Duration::from_secs(10), || {})
            });
            let pending = loop {
                let status: Value = call(&w, "status", json!({})).unwrap();
                if !status["approval"].is_null() {
                    break status["approval"].clone();
                }
                std::thread::sleep(Duration::from_millis(10));
            };
            assert_eq!(pending["origin"], "https://github.com");
            assert_eq!(pending["title"], "GitHub");
            call::<()>(&w, "answer_approval", json!({ "id": pending["id"], "allow": allow })).unwrap();
            assert_eq!(asking.join().unwrap(), allow);
            let status: Value = call(&w, "status", json!({})).unwrap();
            assert!(status["approval"].is_null());
        }

        // 生成
        let generated: String = call(&w, "generate_password", json!({ "length": 20 })).unwrap();
        assert_eq!(generated.chars().count(), 20);
        let other: String = call(&w, "generate_password", json!({ "length": 20 })).unwrap();
        assert_ne!(generated, other);

        let _ = std::fs::remove_dir_all(&dir);
    }

    /// テスト用のアプリを 1 台起動する。`dir` がその端末のデータ置き場。
    fn device(dir: &std::path::Path) -> (tauri::App<MockRuntime>, WebviewWindow<MockRuntime>) {
        std::fs::create_dir_all(dir).unwrap();
        let app = with_commands(mock_builder()).build(mock_context(noop_assets())).unwrap();
        let state = AppState {
            vault_path: dir.join("vault.db"),
            inner: Mutex::new(Inner { vault: None, last_activity: Instant::now() }),
            clipboard_generation: AtomicU64::new(0),
            approvals: Default::default(),
            protection: KeyProtection::DeviceOnly,
            shared: Mutex::new(None),
            connectivity: p2p_transport::Connectivity::DirectOnly,
            // データ置き場の隣の共有フォルダを、利用者のクラウドに見立てる。
            backup_dir: dir.parent().map(|p| p.join("cloud")),
            link: Mutex::new(None),
            unlock_wanted: Mutex::new(None),
            backup_state: Mutex::new("off"),
        };
        // 実際の起動時と同じく、保存済みの分散モードがあれば再開する。
        if shared::SharedMode::exists(&state.shared_path()) {
            let mode = shared::SharedMode::start(&state.shared_path(), state.protection, state.connectivity).unwrap();
            *state.shared.lock().unwrap() = Some(Arc::new(mode));
        }
        app.manage(state);
        let window = tauri::WebviewWindowBuilder::new(&app, "main", Default::default()).build().unwrap();
        (app, window)
    }

    #[test]
    fn three_devices_pair_sync_and_read_through_the_ui_commands() {
        if PlatformKeys::new().is_err() {
            eprintln!("the hardware key store is not available here; skipping");
            return;
        }
        let root = std::path::PathBuf::from(format!("/tmp/nh-app-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (_app_a, a) = device(&root.join("a"));
        let (app_b, b) = device(&root.join("b"));
        let (_app_c, c) = device(&root.join("c"));
        let status = |w: &WebviewWindow<MockRuntime>| call::<Value>(w, "status", json!({})).unwrap();
        let code = |w: &WebviewWindow<MockRuntime>| {
            call::<()>(w, "shared_start", json!({})).unwrap();
            status(w)["pairing"]["code"].as_str().unwrap().to_owned()
        };

        // 各端末で分散モードを始め、端末コードを得る
        let (_code_a, code_b, code_c) = (code(&a), code(&b), code(&c));
        assert_eq!(status(&a)["mode"], "pairing");
        // 準備中は、単独の Vault を作れない
        assert!(call::<Value>(&a, "create_vault", json!({})).is_err());
        assert!(call::<String>(&a, "shared_propose", json!({ "codes": ["nhp1-zz"] })).unwrap_err().contains("形式"));

        // a が構成を提案する。b と c には確認待ちとして届く。
        let fingerprint: String = call(&a, "shared_propose", json!({ "codes": [code_b, code_c] })).unwrap();
        assert_eq!(status(&a)["pairing"]["approved"]["fingerprint"], fingerprint);
        for w in [&b, &c] {
            let proposal = status(w)["pairing"]["proposal"].clone();
            assert_eq!(proposal["fingerprint"], fingerprint, "全員の端末で確認コードが一致する");
            assert_eq!(proposal["devices"], 3);
        }

        // 全員が承認するまで、鍵は作れない
        call::<()>(&b, "shared_accept", json!({})).unwrap();
        assert!(call::<Value>(&a, "shared_create", json!({})).unwrap_err().contains("承認していません"));
        call::<()>(&c, "shared_accept", json!({})).unwrap();
        // 鍵の作成を始められるのは、構成を作った端末だけ
        assert_eq!(status(&a)["pairing"]["approved"]["can_create"], true);
        assert_eq!(status(&b)["pairing"]["approved"]["can_create"], false);
        let info: Value = call(&a, "shared_create", json!({})).unwrap();
        let shares: Vec<String> = serde_json::from_value(info["manual"].clone()).unwrap();
        assert_eq!(shares.len(), 2);
        for w in [&a, &b, &c] {
            assert_eq!(status(w)["mode"], "shared");
        }
        assert_eq!(status(&a)["unlocked"], true);
        assert_eq!(status(&b)["unlocked"], false);

        // a で項目を追加し、b が取り込んで一覧に出す
        let form = json!({ "title": "GitHub", "username": "tester", "url": "https://github.com", "password": "hunter2", "notes": "memo" });
        call::<()>(&a, "save_item", json!({ "id": null, "form": form })).unwrap();
        assert_eq!(call::<Vec<Value>>(&b, "list_items", json!({})).unwrap_err(), "locked");
        call::<()>(&b, "unlock", json!({})).unwrap();
        assert_eq!(call::<usize>(&b, "sync_now", json!({})).unwrap(), 1);
        let items: Vec<Value> = call(&b, "list_items", json!({})).unwrap();
        assert_eq!(items[0]["title"], "GitHub");
        let id = items[0]["id"].as_str().unwrap().to_owned();

        // b でパスワードを開く（他の端末の協力で復号される）
        let (password, notes): (String, String) = call(&b, "reveal_item", json!({ "id": id })).unwrap();
        assert_eq!((password.as_str(), notes.as_str()), ("hunter2", "memo"));

        // b で編集（パスワード欄は空 = 既存のものを保つ）→ a に伝わる
        let edit = json!({ "title": "GitHub", "username": "tester2", "url": "https://github.com", "password": "", "notes": "memo2" });
        call::<()>(&b, "save_item", json!({ "id": id, "form": edit })).unwrap();
        assert_eq!(call::<usize>(&a, "sync_now", json!({})).unwrap(), 1);
        let items: Vec<Value> = call(&a, "list_items", json!({})).unwrap();
        assert_eq!(items[0]["username"], "tester2");
        let (password, notes): (String, String) = call(&a, "reveal_item", json!({ "id": id })).unwrap();
        assert_eq!((password.as_str(), notes.as_str()), ("hunter2", "memo2"));

        // 施錠すると読めない
        call::<()>(&b, "lock", json!({})).unwrap();
        assert_eq!(call::<(String, String)>(&b, "reveal_item", json!({ "id": id })).unwrap_err(), "locked");

        // b を終了して起動し直しても、同じ端末として続きから使える
        drop(b);
        drop(app_b);
        let (_app_b, b) = device(&root.join("b"));
        assert_eq!(status(&b), json!({ "exists": true, "unlocked": false, "approval": null, "link": { "strict": false, "devices": 0 }, "mode": "shared", "pairing": null, "backup": "off", "backup_found": false, "items_rev": 0 }));
        call::<()>(&b, "unlock", json!({})).unwrap();
        let (password, _): (String, String) = call(&b, "reveal_item", json!({ "id": id })).unwrap();
        assert_eq!(password, "hunter2");

        // 鍵の作成後は取りやめられない。単独の Vault への復旧操作も受け付けない。
        assert!(call::<()>(&b, "shared_cancel", json!({})).is_err());
        assert!(call::<Value>(&b, "recover", json!({ "shares": [shares[0], shares[1]] })).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// スマートフォン役の確認画面。`allow` のときだけ、鍵断片を開いてシェアを返す。
    struct PhoneScreen {
        allow: std::sync::atomic::AtomicBool,
        seen: Mutex<Vec<Option<sync_engine::Purpose>>>,
    }

    impl p2p_transport::DecryptGuard for PhoneScreen {
        fn decide(&self, pending: sync_engine::GuardedDecrypt) -> Result<Vec<u8>, sync_engine::Refusal> {
            self.seen.lock().unwrap().push(pending.purpose.clone());
            if !self.allow.load(Ordering::SeqCst) {
                return Err(sync_engine::Refusal::Denied);
            }
            pending.share(&PlatformKeys::new().unwrap(), "test", &mut OsRng).map_err(|_| sync_engine::Refusal::Internal)
        }
    }

    #[test]
    fn an_unattended_computer_logs_an_agent_in_only_when_the_phone_confirms() {
        use agent_gateway::{Host, VaultState};
        if PlatformKeys::new().is_err() {
            eprintln!("the hardware key store is not available here; skipping");
            return;
        }
        let root = std::path::PathBuf::from(format!("/tmp/nh-unattended-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (app, w) = device(&root.join("computer"));
        let status = |w: &WebviewWindow<MockRuntime>| call::<Value>(w, "status", json!({})).unwrap();

        // スマートフォン役: 確認を求める端末。
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let mut node = sync_engine::Node::new(PlatformKeys::new().unwrap(), KeyProtection::DeviceOnly, &mut OsRng).unwrap();
        node.guard(&mut OsRng).unwrap();
        let seed = *node.identity_seed();
        let screen = Arc::new(PhoneScreen { allow: true.into(), seen: Mutex::new(Vec::new()) });
        let phone = rt
            .block_on(p2p_transport::P2pNode::spawn_guarded(node, &seed, p2p_transport::Connectivity::DirectOnly, Some(screen.clone())))
            .unwrap();

        // パソコンを「前に人がいない端末」として始め、スマートフォンと 2 台で鍵を作る
        call::<()>(&w, "shared_start", json!({ "unattended": true })).unwrap();
        let _: String = call(&w, "shared_propose", json!({ "codes": [phone.pairing_code()] })).unwrap();
        let computer = phone.node().lock().unwrap().proposal().unwrap().from;
        phone.node().lock().unwrap().accept_proposal().unwrap();
        let _: Value = call(&w, "shared_create", json!({})).unwrap();
        assert_eq!(status(&w)["mode"], "shared");
        let wide = policy_engine::Grant {
            records: [policy_engine::ALL_RECORDS.to_string()].into(),
            max_per_window: 20,
            window_secs: 60,
            max_distinct_records: 50,
            expires_at: u64::MAX,
        };
        phone.node().lock().unwrap().set_grant(&computer, wide);

        let form = json!({ "title": "GitHub", "username": "octo", "url": "https://github.com", "password": "hunter2", "notes": "", "totp": "JBSWY3DPEHPK3PXP" });
        call::<()>(&w, "save_item", json!({ "id": null, "form": form })).unwrap();

        // 施錠しても、無人の端末は一覧を開き直せる（本人確認は出ない）。秘密は開けないまま。
        call::<()>(&w, "lock", json!({})).unwrap();
        let host = agent::AppHost::new(app.handle().clone());
        assert!(matches!(host.state(), VaultState::Unlocked));
        let item = host.items().unwrap().remove(0);
        assert!(item.has_totp);

        // スマートフォンで断ると、何も渡らない
        screen.allow.store(false, Ordering::SeqCst);
        assert_eq!(host.approve("claude", "", "https://github.com", &item), agent_gateway::Answer::Denied);
        assert_eq!(host.password(&item), None);

        // 認めると、そのログインの分だけ渡る（パスワードと確認コードを 1 回ずつ）
        screen.allow.store(true, Ordering::SeqCst);
        assert_eq!(host.approve("claude", "", "https://github.com", &item), agent_gateway::Answer::Allowed);
        assert_eq!(host.password(&item).as_deref(), Some("hunter2"));
        assert_eq!(host.password(&item), None);
        let code = host.code(&item).unwrap();
        assert!(code.len() == 6 && code.chars().all(|c| c.is_ascii_digit()));
        assert_eq!(host.code(&item), None);

        // スマートフォンの確認画面には、どの AI がどのサイトで使うかが届いている
        let seen = screen.seen.lock().unwrap();
        assert_eq!(seen.len(), 2);
        let purpose = seen[1].as_ref().unwrap();
        assert_eq!((purpose.kind.as_str(), purpose.agent.as_str(), purpose.origin.as_str()), ("agent_fill", "claude", "https://github.com"));
        drop(seen);
        rt.block_on(phone.shutdown());
        let _ = std::fs::remove_dir_all(&root);
    }

    #[test]
    fn a_lost_device_is_replaced_from_the_backup() {
        if PlatformKeys::new().is_err() {
            eprintln!("the hardware key store is not available here; skipping");
            return;
        }
        let root = std::path::PathBuf::from(format!("/tmp/nh-backup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let status = |w: &WebviewWindow<MockRuntime>| call::<Value>(w, "status", json!({})).unwrap();

        // 古い端末: Vault を作って項目を追加すると、そのたびにバックアップが更新される
        let (_old_app, old) = device(&root.join("old"));
        assert_eq!(status(&old)["backup_found"], false);
        let info: Value = call(&old, "create_vault", json!({})).unwrap();
        let shares: Vec<String> = serde_json::from_value(info["manual"].clone()).unwrap();
        let form = json!({ "title": "GitHub", "username": "tester", "url": "https://github.com", "password": "hunter2", "notes": "memo" });
        call::<()>(&old, "save_item", json!({ "id": null, "form": form })).unwrap();
        assert_eq!(status(&old)["backup"], "ok");
        let id = call::<Vec<Value>>(&old, "list_items", json!({})).unwrap()[0]["id"].as_str().unwrap().to_owned();

        // 新しい端末: 古い端末のファイルは無い。あるのはバックアップ（クラウド）と、控えた断片だけ。
        let (_new_app, new) = device(&root.join("new"));
        assert_eq!(status(&new)["mode"], "none");
        assert_eq!(status(&new)["backup_found"], true);
        let one = call::<Value>(&new, "restore_backup", json!({ "shares": [shares[0]] }));
        assert!(one.unwrap_err().contains("足りません"));
        let info: Value = call(&new, "restore_backup", json!({ "shares": [shares[0], shares[1]] })).unwrap();
        assert_eq!(info["manual"].as_array().unwrap().len(), 2);
        assert_eq!(status(&new)["mode"], "standard");
        let (password, notes): (String, String) = call(&new, "reveal_item", json!({ "id": id })).unwrap();
        assert_eq!((password.as_str(), notes.as_str()), ("hunter2", "memo"));

        // 復元後に項目を消すと、バックアップにも反映される（次に復元する端末には出てこない）
        call::<()>(&new, "delete_item", json!({ "id": id })).unwrap();
        let (_third_app, third) = device(&root.join("third"));
        let new_shares: Vec<String> = serde_json::from_value(info["manual"].clone()).unwrap();
        // 古い断片では、作り直されたバックアップを開けない
        assert!(call::<Value>(&third, "restore_backup", json!({ "shares": [shares[0], shares[1]] })).is_err());
        call::<Value>(&third, "restore_backup", json!({ "shares": [new_shares[0], new_shares[1]] })).unwrap();
        assert!(call::<Vec<Value>>(&third, "list_items", json!({})).unwrap().is_empty());
        // 既に Vault がある端末には復元しない
        assert!(call::<Value>(&third, "restore_backup", json!({ "shares": [] })).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    // ---- 端末（iPhone）による承認 ----

    use approval_link::{Connectivity as LinkConnectivity, Offer, PairState, PhoneLink};
    use p256::ecdsa::{signature::Signer, Signature, SigningKey};

    struct SimPhone {
        link: PhoneLink,
        key: SigningKey,
    }

    impl SimPhone {
        async fn new(offer: &Offer) -> SimPhone {
            let mut seed = [0u8; 32];
            OsRng.fill_bytes(&mut seed);
            SimPhone { link: PhoneLink::from_offer(&seed, offer, LinkConnectivity::DirectOnly).await.unwrap(), key: SigningKey::random(&mut OsRng) }
        }
        fn public(&self) -> Vec<u8> {
            self.key.verifying_key().to_encoded_point(false).as_bytes().to_vec()
        }
        /// 次に来る要求を待ち、署名して返す（`approve` が偽なら拒否する）。要求の概要も返す。
        async fn answer_next(&self, approve: bool) -> signed_approval::Operation {
            for _ in 0..200 {
                if let Some(v) = self.link.list().await.unwrap().0.into_iter().next() {
                    if approve {
                        let sig: Signature = self.key.sign(&signed_approval::signed_message(&v.hash));
                        self.link.submit(&v.request_id, &sig.to_bytes()).await.unwrap();
                    } else {
                        self.link.deny(&v.request_id).await.unwrap();
                    }
                    return v.operation;
                }
                tokio::time::sleep(Duration::from_millis(25)).await;
            }
            panic!("no request arrived");
        }
    }

    /// ペアリングを通して、端末を 1 台登録する。
    fn enroll(rt: &tokio::runtime::Runtime, w: &WebviewWindow<MockRuntime>, name: &str) -> SimPhone {
        let offer: Value = call(w, "link_start_pairing", json!({})).unwrap();
        assert!(offer["qr_svg"].as_str().unwrap().starts_with("<?xml") || offer["qr_svg"].as_str().unwrap().contains("<svg"));
        let offer = Offer::parse(offer["code"].as_str().unwrap()).unwrap();
        let phone = rt.block_on(SimPhone::new(&offer));
        rt.block_on(phone.link.pair(&offer, name, &phone.public())).unwrap();
        let st: Value = call(w, "link_status", json!({})).unwrap();
        assert_eq!(st["pairing"]["sas"].as_str().unwrap(), phone.link.sas(&offer, &phone.public()), "the same code on both screens");
        phone
    }

    #[test]
    fn a_registered_phone_guards_extension_requests_and_admin_changes() {
        if PlatformKeys::new().is_err() {
            eprintln!("the hardware key store is not available here; skipping");
            return;
        }
        let dir = std::env::temp_dir().join(format!("nohack-desktop-link-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let (app, w) = device(&dir);
        let rt = tokio::runtime::Runtime::new().unwrap();
        let state = app.state::<AppState>();

        // 端末がなければ通信は始めず、署名も求めない。
        assert!(state.link().is_none() && state.device_guard().is_none());
        assert_eq!(call::<Value>(&w, "link_start_pairing", json!({})).unwrap_err(), "locked", "needs an unlocked vault");
        call::<Value>(&w, "create_vault", json!({})).unwrap();

        // 1 台目: 確認コードを照合して登録する。
        let first = enroll(&rt, &w, "iPhone A");
        call::<()>(&w, "link_confirm", json!({})).unwrap();
        assert_eq!(rt.block_on(first.link.pair_status()).unwrap(), PairState::Confirmed);
        let st: Value = call(&w, "status", json!({})).unwrap();
        assert_eq!(st["link"], json!({ "strict": true, "devices": 1 }));
        assert!(state.device_guard().is_some());

        // 拡張への入力: 端末の署名がなければ許可にならない。署名で許可になり、内容は端末に見える。
        let link = state.link().unwrap();
        let op = link::use_operation("fill", "https://github.com", Some("it1"), "GitHub", "tester");
        let (allowed, seen) = std::thread::scope(|scope| {
            let l = Arc::clone(&link);
            let o = op.clone();
            let waiter = scope.spawn(move || l.approve(o));
            let seen = rt.block_on(first.answer_next(true));
            (waiter.join().unwrap(), seen)
        });
        assert!(allowed);
        assert_eq!(seen, op);
        let allowed = std::thread::scope(|scope| {
            let l = Arc::clone(&link);
            let o = op.clone();
            let waiter = scope.spawn(move || l.approve(o));
            rt.block_on(first.answer_next(false));
            waiter.join().unwrap()
        });
        assert!(!allowed, "a denial from the phone is final");

        // 2 台目の登録には、1 台目の署名が要る。拒否されれば登録されない。
        let second = enroll(&rt, &w, "iPhone B");
        let denied = std::thread::scope(|scope| {
            let (w2, ) = (w.clone(),);
            let t = scope.spawn(move || call::<()>(&w2, "link_confirm", json!({})));
            let seen = rt.block_on(first.answer_next(false));
            assert_eq!(seen.op, "device.enroll");
            t.join().unwrap()
        });
        assert!(denied.is_err());
        assert_eq!(link.host().devices().len(), 1);
        // 承認されれば登録される（確認コードが同じ申し出のまま）。
        std::thread::scope(|scope| {
            let w2 = w.clone();
            let t = scope.spawn(move || call::<()>(&w2, "link_confirm", json!({})));
            rt.block_on(first.answer_next(true));
            t.join().unwrap().unwrap();
        });
        assert_eq!(link.host().devices().len(), 2);
        assert_eq!(rt.block_on(second.link.pair_status()).unwrap(), PairState::Confirmed);

        // 署名なしの承認に戻す設定は、端末の署名がなければ変えられない。
        std::thread::scope(|scope| {
            let w2 = w.clone();
            let t = scope.spawn(move || call::<()>(&w2, "link_set_fill_mode", json!({ "needs_device": false })));
            let seen = rt.block_on(second.answer_next(false));
            assert_eq!(seen.op, "setting.fill_screen");
            assert!(t.join().unwrap().is_err());
        });
        assert!(link.fill_needs_device() && state.device_guard().is_some());

        // 施錠すると、待っていた要求は拒否になる。
        let allowed = std::thread::scope(|scope| {
            let l = Arc::clone(&link);
            let o = op.clone();
            let waiter = scope.spawn(move || l.approve(o));
            for _ in 0..200 {
                if !link.host().gate().list().is_empty() {
                    break;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            call::<()>(&w, "lock", json!({})).unwrap();
            waiter.join().unwrap()
        });
        assert!(!allowed);

        // 失効には Vault の解錠だけが要る（端末を失くしたときのため）。全員失効すれば、画面の確認に戻る。
        assert_eq!(call::<()>(&w, "link_revoke", json!({ "id": "x" })).unwrap_err(), "locked");
        call::<()>(&w, "unlock", json!({})).unwrap();
        for d in link.host().devices() {
            call::<()>(&w, "link_revoke", json!({ "id": d.rec.id })).unwrap();
        }
        assert!(state.device_guard().is_none());
        assert!(rt.block_on(first.link.list()).is_err());

        // 再起動しても、名簿は（封印して）残っている。
        let again = link::has_saved_devices(&dir);
        assert!(!again, "all devices were revoked");
        drop(link);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
