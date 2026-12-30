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
mod approver;
mod passkey_bridge;
mod bridge;
mod exchange;
mod import;
mod link;
mod platform;
mod shared;
mod site_icons;
mod custody;
mod sync;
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
/// この画面での確認（入力・AI の依頼・パスキー）を待つ時間。過ぎたら何も渡さない。
/// 離れた場所から画面共有で操作する利用者にも足りる長さにする。拡張の中継の待ち時間（130 秒）より短くすること。
#[cfg(not(test))]
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(90);
#[cfg(test)]
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(3);

type DeviceVault = Vault<PlatformKeys>;

struct Inner {
    vault: Option<DeviceVault>,
    /// 端末間の同期の名簿。使っていなければ None。
    group: Option<device_sync::Group>,
    last_activity: Instant,
}

struct AppState {
    vault_path: PathBuf,
    inner: Arc<Mutex<Inner>>,
    /// 端末間の同期。使い始めるまで通信は始めない。
    sync: Mutex<Option<Arc<sync::DesktopEngine>>>,
    /// この端末を、別の端末の Vault に加えている途中。
    joining: Mutex<Option<device_sync::Join>>,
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
    /// このパソコンを、ほかのパソコンの操作を承認する側として使う仕組み。使い始めるまで作らない。
    approver: Mutex<Option<Arc<approver::Approver>>>,
    /// 施錠中に AI エージェントがログインを頼んできて、利用者の解錠を待っている。エージェントが名乗った名前。
    unlock_wanted: Mutex<Option<String>>,
    /// 1 台だけの Vault の項目が、画面の外（エージェントの依頼）から変わった回数。
    items_rev: AtomicU64,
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

    fn approver(&self) -> Option<Arc<approver::Approver>> {
        self.approver.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    fn approver_dir(&self) -> PathBuf {
        self.vault_path.with_file_name("approver")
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
        VaultError::KeysChanged => tr!("確認している間に鍵が変わりました。もう一度お試しください。", "The keys changed in the meantime. Please try again.").into(),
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
    /// AI エージェントのログインで、届いている確認コードを利用者に入力してもらう待ち。
    #[serde(skip_serializing_if = "Option::is_none")]
    code_request: Option<approval::CodeView>,
    /// 端末（iPhone）による承認の状態。
    link: LinkBrief,
    /// 施錠中に、AI エージェントがログインを頼んで解錠を待っている。エージェントが名乗った名前。
    #[serde(skip_serializing_if = "Option::is_none")]
    unlock_wanted: Option<String>,
    /// ほかのパソコンから届いて、このパソコンでの答えを待っている要求。
    #[serde(skip_serializing_if = "Vec::is_empty")]
    remote: Vec<approver::RemoteRequest>,
    /// 項目が変わった回数。増えたら、画面は一覧を読み直す（他の端末からの取り込みを含む）。
    items_rev: u64,
    /// ほかのパスワードマネージャーから直接受け取ったものが、確かめ待ち。画面は移行の画面を開く。
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    import_waiting: bool,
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
    let remote = state.approver().map(|a| a.requests()).unwrap_or_default();
    if let Some(shared) = state.shared() {
        shared.persist_if_changed();
        let ready = shared.is_ready();
        return Status {
            exists: ready,
            unlocked: ready && shared.is_unlocked(),
            approval: state.approvals.view(),
            code_request: state.approvals.code_view(),
            remote,
            link: link_brief(&state),
            unlock_wanted: state.unlock_wanted.lock().unwrap_or_else(|e| e.into_inner()).clone(),
            mode: if ready { "shared" } else { "pairing" },
            items_rev: shared.changes(),
            import_waiting: exchange::waiting(),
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
        code_request: state.approvals.code_view(),
        remote,
        link: link_brief(&state),
        unlock_wanted: state.unlock_wanted.lock().unwrap_or_else(|e| e.into_inner()).clone(),
        mode: if exists { "standard" } else { "none" },
        // 画面からの変更は、画面が自分で読み直す。ここで知らせるのは、エージェントの依頼で増えた項目。
        items_rev: state.items_rev.load(Ordering::SeqCst),
        import_waiting: exchange::waiting(),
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
    // 同じパソコンの承認役を相手にすると、鍵が 1 台にそろってしまう。
    if state.approver().is_some_and(|a| codes.iter().any(|code| a.is_own_code(code))) {
        return Err(tr!(
            "このパソコン自身の承認用のコードが含まれています。別の端末のコードを貼り付けてください。",
            "That code belongs to this same computer. Paste a code from a different device."
        )
        .into());
    }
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

/// 確認コードの入力。`code` が空（None）なら入力しない（ブラウザで直接入力する）。
/// コードは窓口に 1 回だけ渡り、ここでは保存しない。
#[tauri::command(async, rename_all = "snake_case")]
fn answer_code(state: State<'_, AppState>, id: u64, code: Option<String>) -> bool {
    drop(state.lock()); // 利用者の操作として数える
    state.approvals.answer_code(id, code)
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
    let rec = link.host().confirm_pairing().map_err(|e| e.to_string())?;
    // 新しく登録した端末が、復旧断片を預かる。復旧鍵を作り直して、端末の分を預かり箱に置く
    // （前に預かっていた端末があれば、その断片は使えなくなる）。
    link.designate(&rec.id);
    rotate_for_phone(&state);
    Ok(())
}

/// 復旧断片を預かる端末が替わった・いなくなったときに、復旧鍵を作り直して預け直す。
/// 複数の端末で使うモードでは作り直せないので、何もしない。失敗しても端末の登録・失効は取り消さない
/// （「復旧の備えがまだ」として画面に出て、やり直せる）。
fn rotate_for_phone(state: &AppState) {
    if state.shared().is_some() {
        return;
    }
    if let Err(e) = replace_recovery(state) {
        recovery_unfinished(state);
        eprintln!("could not re-place the recovery shares: {e}");
    }
}

/// 預け先が変わったのに、預け直せなかった（パスキーの画面を閉じた、など）。「復旧の備えがまだ」と画面に出す。
fn recovery_unfinished(state: &AppState) {
    if let Some(dir) = state.vault_path.parent() {
        kit::mark_pending(dir);
    }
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
    let held_recovery = link.recovery_phone().is_some_and(|rec| rec.id == id);
    if !link.host().revoke(&id) {
        return Err(tr!("その端末は登録されていません。", "That device isn't registered.").into());
    }
    // 失効した端末が復旧断片を預かっていたら、残りの端末（なければ端末なし）で預け直す。
    // 作り直すので、失効した端末に残っている断片は使えなくなる。
    if held_recovery {
        link.designate_latest();
        rotate_for_phone(&state);
    }
    Ok(())
}

// ---- このパソコンを、承認する側として使う ----

/// 承認する側の仕組みを（まだなら）始める。
fn ensure_approver<R: Runtime>(app: &AppHandle<R>, state: &AppState) -> Result<Arc<approver::Approver>, String> {
    let mut slot = state.approver.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(approver) = slot.as_ref() {
        return Ok(Arc::clone(approver));
    }
    let options = mobile_core::DeviceOptions {
        protection: state.protection,
        direct_only: state.connectivity == p2p_transport::Connectivity::DirectOnly,
        synced_storage: false,
    };
    let handle = app.clone();
    let approver = approver::Approver::start(&state.approver_dir(), options, move || {
        let shown = handle.clone();
        let _ = handle.run_on_main_thread(move || show_main(&shown));
    })?;
    *slot = Some(Arc::clone(&approver));
    Ok(approver)
}

fn approver_or_err(state: &AppState) -> Result<Arc<approver::Approver>, String> {
    state.approver().ok_or_else(|| tr!("まだ始まっていません。", "Not started yet.").to_string())
}

/// 状態。まだ使っていなければ、何も始めずに空の状態を返す。
#[tauri::command(async)]
fn approver_status(state: State<'_, AppState>) -> approver::ApproverStatus {
    state.approver().map_or_else(|| approver::ApproverStatus { link: "none", ..Default::default() }, |a| a.status())
}

/// ほかのパソコンのコードを貼り付けて、その端末として登録してもらう（または、復旧を手伝う）。
#[tauri::command(async, rename_all = "snake_case")]
fn approver_join<R: Runtime>(app: AppHandle<R>, state: State<'_, AppState>, code: String) -> Result<(), String> {
    drop(state.lock());
    if mobile_core::scan_kind(code.clone()) == mobile_core::ScanKind::Unknown {
        return Err(tr!(
            "NoHack の連携用のコードではありません。相手のパソコンの画面で「コードをコピー」を押して、貼り付け直してください。",
            "That isn't a NoHack pairing code. Click Copy code on the other computer and paste it again."
        )
        .into());
    }
    let own = state.link().map(|link| link.host().id());
    ensure_approver(&app, &state)?.join(&code, own)
}

#[tauri::command(async)]
fn approver_leave(state: State<'_, AppState>) -> Result<(), String> {
    drop(state.lock());
    approver_or_err(&state)?.leave();
    Ok(())
}

#[tauri::command(async)]
fn approver_restore_send(state: State<'_, AppState>) -> Result<(), String> {
    drop(state.lock());
    approver_or_err(&state)?.send_restore()
}

#[tauri::command(async)]
fn approver_restore_cancel(state: State<'_, AppState>) -> Result<(), String> {
    approver_or_err(&state)?.cancel_restore();
    Ok(())
}

/// 鍵を分けて持つ側として始める。相手に渡すコードは `approver_status` に出る。
#[tauri::command(async)]
fn approver_split_start<R: Runtime>(app: AppHandle<R>, state: State<'_, AppState>) -> Result<(), String> {
    drop(state.lock());
    ensure_approver(&app, &state)?.split_start()
}

#[tauri::command(async)]
fn approver_split_cancel(state: State<'_, AppState>) -> Result<(), String> {
    approver_or_err(&state)?.split_cancel()
}

#[tauri::command(async, rename_all = "snake_case")]
fn approver_split_answer(state: State<'_, AppState>, accept: bool) -> Result<(), String> {
    drop(state.lock());
    approver_or_err(&state)?.split_answer(accept)
}

#[tauri::command(async)]
fn approver_split_unlock(state: State<'_, AppState>) -> Result<(), String> {
    drop(state.lock());
    approver_or_err(&state)?.split_unlock()
}

/// ほかのパソコンの要求への答え。許可するときは、ここで本人確認が出る。
#[tauri::command(async, rename_all = "snake_case")]
fn approver_answer(state: State<'_, AppState>, way: String, id: String, hash: String, allow: bool) -> Result<(), String> {
    drop(state.lock());
    approver_or_err(&state)?.answer(&way, id, hash, allow)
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

/// 復旧断片をどこに預けたか。断片そのものは、どんな場合も画面へ渡さない。
#[derive(Serialize)]
struct RecoveryInfo {
    /// 自動で預けた先の名前。
    stored_in: Vec<String>,
    /// "manual" | "single_cloud" | "two_clouds"
    tier: &'static str,
    /// 復旧の備えの状態（[`RecoveryStatus::state`] と同じ）。
    state: &'static str,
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

    /// 置き場所の部品が返す名前（預け入れの記録と照らすのに使う）。
    fn store_label(self) -> &'static str {
        match self {
            Account::Google => "Google アカウント",
            Account::Microsoft => "Microsoft アカウント",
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
    #[cfg(all(test, target_os = "macos"))]
    if let Some(dir) = state.backup_dir.as_ref().map(|d| d.join("outside")).filter(|d| d.is_dir()) {
        stores.push(Box::new(tests::FolderStore(dir)));
    }
    stores
}

fn as_refs(stores: &[Box<dyn ShareStore + Send + Sync>]) -> Vec<&dyn ShareStore> {
    stores.iter().map(|s| s.as_ref() as &dyn ShareStore).collect()
}

/// 通信を伴う処理を、非同期ランタイムの外のスレッドで実行する。
fn off_runtime<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| scope.spawn(f).join().expect("worker thread panicked"))
}

/// 直近の預け入れの結果（どこに何個置いたか）。秘密は含まない。設定の画面で、置き場所ごとの様子を出すのに使う。
#[derive(Serialize, Deserialize, Default)]
struct PlacedSummary {
    vault_id: String,
    /// 置き場所の名前（断片 1 個につき 1 つ。共通の部品が返す日本語のまま）。
    stored_in: Vec<String>,
    /// 置き切れなかった断片の数。
    unplaced: usize,
}

const PLACED_FILE: &str = "recovery-places.json";
/// 預け入れの記録に書く、NoHack のクラウドの名前。
const CUSTODY_LABEL: &str = "NoHack のクラウド";

fn placed_summary(state: &AppState) -> Option<PlacedSummary> {
    let bytes = std::fs::read(state.vault_path.parent()?.join(PLACED_FILE)).ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// 自動テストだけが使う: 置き切れずに捨てた断片（Vault ごと）。製品では、どこにも残さない。
#[cfg(test)]
static DROPPED: Mutex<Vec<(String, Vec<String>)>> = Mutex::new(Vec::new());

/// 復旧断片を預ける。置き場所は、このパソコン・登録したスマートフォン・クラウド。
///
/// 置き切れなかった断片は、利用者に渡さずに捨てる（控えさせない）。その場合は「復旧の備えが
/// まだ」と覚えておき、スマートフォンの登録やクラウドの接続で置き場所が増えたときに、復旧鍵を
/// 作り直して預け直す。
fn place_shares(state: &AppState, vault_id: &str, shares: Vec<Zeroizing<String>>) -> Result<RecoveryInfo, String> {
    let device = device_store(state)?;
    let clouds = cloud_stores(state);
    // 複数の端末で使うモードでは、復旧鍵を作り直せないので、スマートフォンには預けない（これまでどおり）。
    let phone = state.link().filter(|_| state.shared().is_none()).map(|link| link.phone_store());
    // NoHack のクラウドに預ける場合は、1 個を先に取り分ける。途中で止まっても「備えがまだ」と分かるように、
    // 先に印を付ける（全部預けられたら消える）。
    let (shares, custody) = if custody::active(state) {
        if let Some(dir) = state.vault_path.parent() {
            kit::mark_pending(dir);
        }
        let (kept, sent) = custody::deposit(state, vault_id, shares);
        (kept, Some(sent))
    } else {
        (shares, None)
    };
    let mut placed = off_runtime(|| {
        // スマートフォンを先頭にする: スマートフォンとクラウドがあれば 1 個ずつ、スマートフォンだけなら 2 個。
        let mut outside: Vec<&dyn ShareStore> = phone.iter().map(|p| p as &dyn ShareStore).collect();
        outside.extend(as_refs(&clouds));
        let mut everywhere = vec![&device as &dyn ShareStore];
        everywhere.extend(outside.iter().copied());
        // 先に新しい断片を書き、うまく書けたあとで古いものを片付ける
        // （途中で止まっても、預け先が空にならないように）。
        placement::replace(vault_id, shares, &device, &outside, &everywhere)
    });
    let mut not_sent = 0;
    match custody {
        Some(Ok(())) => placed.stored_in.push(CUSTODY_LABEL.to_owned()),
        Some(Err(e)) => {
            eprintln!("custody: {e}");
            not_sent = 1;
        }
        None => {}
    }
    // スマートフォンの分を、ひとまとまりの預け入れとして見せる（次の問い合わせで渡る）。
    if let Some(phone) = &phone {
        phone.publish();
    }
    #[cfg(test)]
    DROPPED.lock().unwrap_or_else(|e| e.into_inner()).push((vault_id.to_owned(), placed.manual.iter().map(|s| s.to_string()).collect()));
    if let Some(dir) = state.vault_path.parent() {
        if placed.manual.is_empty() && not_sent == 0 {
            kit::clear_pending(dir);
        } else {
            kit::mark_pending(dir);
        }
        let summary = PlacedSummary { vault_id: vault_id.to_owned(), stored_in: placed.stored_in.clone(), unplaced: placed.manual.len() + not_sent };
        if let Ok(json) = serde_json::to_vec(&summary) {
            let _ = write_private(&dir.join(PLACED_FILE), &json);
        }
    }
    // 置き切れなかった断片は、ここで消える（Zeroizing）。
    drop(placed.manual);
    Ok(RecoveryInfo {
        stored_in: placed.stored_in.iter().map(|label| store_label(label)).collect(),
        tier: match placed.tier {
            Tier::Manual => "manual",
            Tier::SingleCloud => "single_cloud",
            Tier::TwoClouds => "two_clouds",
        },
        state: recovery_status(state, false).state,
    })
}

/// 置き場所の名前（共通の部品が日本語で返す）を、画面の言語にする。
fn store_label(label: &str) -> String {
    let english = match label {
        "この端末" => "This device",
        "iCloud キーチェーン" => "iCloud Keychain",
        "この端末のキーチェーン" => "This device's keychain",
        "登録したスマートフォン" => return tr!("登録した端末", "Your registered device").to_owned(),
        CUSTODY_LABEL => "NoHack cloud",
        "Google アカウント" | "google" => "Google account",
        "Microsoft アカウント" | "microsoft" => "Microsoft account",
        _ => label,
    };
    if i18n::is_ja() { label.to_owned() } else { english.to_owned() }
}

/// 預けてある復旧断片を集める（このパソコン、スマートフォンがまだ取りに来ていない分、クラウド）。
fn collect_shares(state: &AppState, vault_id: &str) -> Result<Vec<Zeroizing<String>>, String> {
    let device = device_store(state)?;
    let clouds = cloud_stores(state);
    let phone = state.link().map(|link| link.phone_store());
    Ok(off_runtime(|| {
        let mut everywhere = vec![&device as &dyn ShareStore];
        everywhere.extend(phone.iter().map(|p| p as &dyn ShareStore));
        everywhere.extend(as_refs(&clouds));
        placement::collect(vault_id, &everywhere)
    }))
}

/// 復旧鍵を作り直して、いま使える置き場所に預け直す。置き場所が増減したときに呼ぶ。
fn replace_recovery(state: &AppState) -> Result<RecoveryInfo, String> {
    // 端末間で同期しているときは、鍵を全て作り直して、ほかの端末にも配る（名簿の世代とそろえるため）。
    let (vault_id, shares) = match sync::rekey(state) {
        Some(shares) => (with_vault(state, |v| Ok(v.vault_id().to_owned()))?, shares?),
        None => with_vault(state, |v| Ok((v.vault_id().to_owned(), v.rotate_recovery(&mut OsRng)?)))?,
    };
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
    /// 復旧の備えの状態と、置き場所ごとの様子。
    recovery: RecoveryStatus,
}

/// 復旧断片の置き場所 1 つ。
#[derive(Serialize)]
struct Place {
    /// "device" | "phone" | "cloud"
    kind: &'static str,
    name: String,
    /// "ok"（置いてある）| "waiting"（スマートフォンがまだ取りに来ていない）| "missing"（まだない）|
    /// "unused"（つながっているが、いまは置いていない）
    state: &'static str,
    /// 置いてある断片の数。
    shares: usize,
}

/// 復旧の備えの状態。
#[derive(Serialize)]
struct RecoveryStatus {
    /// "ready"（備えができている）| "waiting_for_phone"（スマートフォンが断片をまだ受け取っていない。
    /// スマートフォンのアプリを開けば済む）| "incomplete"（置き場所が足りない。いま端末を失うと復旧できない）
    state: &'static str,
    /// "incomplete" のとき、足りないもの: "phone"（スマートフォンの登録）| "cloud"（`missing_name` への接続）|
    /// "retry"（預け直し）。ほかの状態では空。
    missing: &'static str,
    missing_name: String,
    places: Vec<Place>,
}

/// 復旧の備えの状態だけを返す（"ready" | "waiting_for_phone" | "incomplete"）。画面が、スマートフォンの
/// 受け取りを待っている間に、定期的に呼ぶ。
#[tauri::command(async)]
fn recovery_state(state: State<'_, AppState>) -> &'static str {
    recovery_status(&state, false).state
}

/// 復旧の備えの状態を調べる。通信はしない（直近の預け入れの記録と、預かり箱の様子から決める）。
/// `detail` が偽なら、状態だけを調べる（置き場所の一覧と、足りないクラウドの名前は空のまま）。
fn recovery_status(state: &AppState, detail: bool) -> RecoveryStatus {
    // 複数の端末で使うモードでは、鍵は端末に分かれている。ここでの知らせは出さない。
    if state.shared().is_some() {
        return RecoveryStatus { state: "ready", missing: "", missing_name: String::new(), places: Vec::new() };
    }
    // 同期している別の端末が、復旧の備えを受け持っている。
    if placed_summary(state).is_none() && state.has_peers() {
        return RecoveryStatus { state: "ready", missing: "", missing_name: String::new(), places: Vec::new() };
    }
    // まだ Vault がなければ、備えるものもない。
    if state.inner.lock().unwrap_or_else(|e| e.into_inner()).vault.is_none() && !DeviceVault::exists(&state.vault_path) {
        return RecoveryStatus { state: "ready", missing: "", missing_name: String::new(), places: Vec::new() };
    }
    let summary = placed_summary(state);
    let held = |label: &str| summary.as_ref().map_or(0, |s| s.stored_in.iter().filter(|l| l.as_str() == label).count());
    let unplaced = state.vault_path.parent().is_some_and(kit::is_pending);
    let link = state.link();
    let phone = link.as_ref().and_then(|l| l.recovery_phone());
    let outbox = link.as_ref().map(|l| l.outbox().status());
    let delivered = outbox.as_ref().is_some_and(|o| o.delivered());
    let waiting = outbox.as_ref().is_some_and(|o| o.pending > 0 && !o.unsettled);

    let mut places = vec![Place {
        kind: "device",
        name: tr!("この{device}", "This {device}", device = platform::DEVICE),
        state: if summary.is_none() || held("この端末") > 0 { "ok" } else { "missing" },
        shares: held("この端末"),
    }];
    places.push(match &phone {
        Some(rec) => Place {
            kind: "phone",
            name: rec.name.clone(),
            state: if delivered { "ok" } else { "waiting" },
            shares: held("登録したスマートフォン"),
        },
        None => Place { kind: "phone", name: tr!("スマートフォンや別のパソコン", "Phone or another computer").to_string(), state: "missing", shares: 0 },
    });
    let mut clouds: Vec<(String, &str)> = Vec::new();
    if detail {
        if icloud_keychain_available() {
            clouds.push((store_label("iCloud キーチェーン"), "iCloud キーチェーン"));
        }
        for account in Account::ALL {
            if account.configured() && saved_token(state, account).is_some() {
                clouds.push((account.name().to_owned(), account.store_label()));
            }
        }
    }
    let unused_cloud = clouds.iter().find(|(_, label)| held(label) == 0).map(|(name, _)| name.clone());
    if clouds.is_empty() {
        places.push(Place { kind: "cloud", name: tr!("クラウド", "Cloud").to_string(), state: "missing", shares: 0 });
    }
    for (name, label) in &clouds {
        places.push(Place { kind: "cloud", name: name.clone(), state: if held(label) > 0 { "ok" } else { "unused" }, shares: held(label) });
    }

    if held(CUSTODY_LABEL) > 0 {
        places.push(Place { kind: "cloud", name: store_label(CUSTODY_LABEL), state: "ok", shares: 1 });
    }

    let (state_name, missing, missing_name) = if unplaced && custody::active(state) && held(CUSTODY_LABEL) == 0 {
        // クラウドに届かなかった。
        ("incomplete", "retry", String::new())
    } else if unplaced {
        match (&phone, unused_cloud) {
            (None, _) => ("incomplete", "phone", String::new()),
            // スマートフォンがあるのに置き切れなかった: つないであるクラウドに書けなかった。
            (Some(_), Some(name)) => ("incomplete", "cloud", name),
            (Some(_), None) => ("incomplete", "retry", String::new()),
        }
    } else if phone.is_some() && !delivered {
        if waiting {
            ("waiting_for_phone", "", String::new())
        } else {
            // スマートフォン宛ての預け入れが、まだ出せていない（途中で止まった）。
            ("incomplete", "retry", String::new())
        }
    } else {
        ("ready", "", String::new())
    };
    RecoveryStatus { state: state_name, missing, missing_name, places }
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
        // 登録したスマートフォンがあるのに、そのスマートフォン宛ての預け入れが出ていない
        // （以前の版で登録した・預け直しの途中でアプリが終了した）なら、預け直す。
        // 復旧の備えを同期先の端末が受け持っているときは、何もしない（端末どうしで作り直し合わないように）。
        let elsewhere = state.has_peers() && placed_summary(&state).is_none();
        if let Some(link) = state.link().filter(|l| !elsewhere && l.recovery_phone().is_some()) {
            let outbox = link.outbox().status();
            if outbox.unsettled || (!outbox.delivered() && outbox.pending == 0) {
                rotate_for_phone(&state);
            }
        }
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
        recovery: recovery_status(&state, true),
    }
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

/// 渡された文字から、復旧断片を拾う。以前の版で保存した復旧キットの文章をそのまま渡してもよい。
/// いまの画面は断片の入力を求めないが、以前に保存したキットを使えるように、コマンドの引数は残してある。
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
    if state.shared().is_some() {
        return Err(tr!(
            "複数の端末で使うモードでは、クラウドのアカウントへの接続は使いません。",
            "Cloud accounts aren't used in multi-device mode."
        )
        .into());
    }
    // 先に解錠を確かめる（サインインの後で失敗させない）。
    with_vault(&state, |_| Ok(()))?;
    connect_account(&state, account)?;
    drop(state.lock());
    replace_recovery(&state)
}

/// 「スマートフォンから復旧」の途中で、復旧断片を預けてあるアカウントに接続する。まだ Vault がない
/// ので、接続の情報を保存するだけ（復旧のときに、そのアカウントにある断片を読む）。
#[tauri::command(async)]
fn cloud_connect_for_restore(state: State<'_, AppState>, account: Account) -> Result<(), String> {
    if state.shared().is_some() || DeviceVault::exists(&state.vault_path) {
        return Err(tr!("この {device} には既に Vault があります。", "This {device} already has a vault.", device = platform::DEVICE));
    }
    connect_account(&state, account)
}

/// アカウントにサインインして、接続の情報（更新用のトークン）を封印して保存する。
fn connect_account(state: &AppState, account: Account) -> Result<(), String> {
    let unconfigured = || {
        tr!(
            "このビルドでは {name} への接続が設定されていません。",
            "This build isn't set up to connect to a {name}.",
            name = account.name()
        )
    };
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
    device_store(state)?
        .put(account.token_name(), 0, &token)
        .map_err(|_| tr!("接続の情報を保存できませんでした。", "Couldn't save the connection.").to_string())
}

/// 自動テストだけが使う: ブラウザで開くはずだった住所。
#[cfg(all(test, target_os = "macos"))]
static OPENED: Mutex<Vec<String>> = Mutex::new(Vec::new());

/// 利用者の既定のブラウザで開く。
fn open_in_browser(url: &str) {
    #[cfg(all(test, target_os = "macos"))]
    OPENED.lock().unwrap().push(url.to_owned());
    if cfg!(test) {
        return;
    }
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
    let _ = opener.arg(url).status();
}

fn finish_in_browser(sign_in: SignIn) -> Result<Zeroizing<String>, cloud_oauth::OAuthError> {
    open_in_browser(&sign_in.url);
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
    replace_recovery(&state).inspect_err(|_| recovery_unfinished(&state))
}

/// バックアップを作り直す。Vault が変わるたびに呼ぶ。失敗しても操作は止めず、状態に記録する。
///
/// 同じものを、登録したスマートフォンにも写す（スマートフォンが次に問い合わせてきたときに渡る）。
/// このパソコンを失ったときに、Vault のデータをスマートフォンから戻せるようにするため。
fn backup_now(state: &AppState) {
    sync::announce(state);
    custody::touched();
    let link = state.link().filter(|_| state.shared().is_none());
    if state.backup_dir.is_none() && link.is_none() {
        return;
    }
    let exported = {
        let inner = state.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.vault.as_ref().and_then(|v| Some((v.vault_id().to_owned(), v.export_backup().ok()?)))
    };
    if let (Some(link), Some((vault_id, bytes))) = (&link, &exported) {
        link.set_phone_backup(vault_id, bytes);
    }
    let Some(dir) = &state.backup_dir else { return };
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

/// 「スマートフォンから復旧」を始める。まだ Vault のないパソコンで、QR を出す。
#[tauri::command(async)]
fn restore_phone_start(state: State<'_, AppState>) -> Result<PairingOffer, String> {
    if state.shared().is_some() || DeviceVault::exists(&state.vault_path) {
        return Err(tr!("この {device} には既に Vault があります。", "This {device} already has a vault.", device = platform::DEVICE));
    }
    let link = state.ensure_link()?;
    let code = link.host().start_restore();
    Ok(PairingOffer { qr_svg: link::qr_svg(&code), code })
}

#[derive(Serialize)]
struct RestoreProgress {
    /// スマートフォンが名乗った名前（信用しない。確認コードで確かめる）。
    phone_name: Option<String>,
    /// スマートフォンが参加したら、6 桁の確認コード。
    sas: Option<String>,
    /// スマートフォンから、復旧の材料を全部受け取った。
    received: bool,
}

/// 「スマートフォンから復旧」の進み具合。始まっていなければ（期限切れを含む）None。
#[tauri::command(async)]
fn restore_phone_status(state: State<'_, AppState>) -> Option<RestoreProgress> {
    let view = state.link()?.host().restore_view()?;
    Some(RestoreProgress { phone_name: view.phone_name, sas: view.sas, received: view.received })
}

#[tauri::command(async)]
fn restore_phone_cancel(state: State<'_, AppState>) {
    if let Some(link) = state.link() {
        link.host().cancel_restore();
    }
}

/// スマートフォンから受け取った復旧断片とバックアップで、このパソコンに Vault を復元する。
///
/// 利用者が、このパソコンの画面でも 6 桁の一致を確かめて押したときに呼ぶ（QR を盗み見た別の端末が
/// 先に参加して、偽の Vault を送り込むのを防ぐ）。スマートフォンの断片で足りなければ、つないである
/// クラウドの断片も使う。復元できたら、そのスマートフォンを登録済みにして、新しい復旧断片を預け直す。
#[tauri::command(async)]
fn restore_from_phone(state: State<'_, AppState>) -> Result<RecoveryInfo, String> {
    if state.shared().is_some() || DeviceVault::exists(&state.vault_path) {
        return Err(tr!("この {device} には既に Vault があります。", "This {device} already has a vault.", device = platform::DEVICE));
    }
    let not_started = || tr!("復旧が始まっていません。コードを出し直してください。", "The restore hasn't started. Show the code again.").to_string();
    let link = state.link().ok_or_else(not_started)?;
    if link.host().restore_view().is_none() {
        return Err(not_started());
    }
    let payload = link.host().restore_payload().ok_or(tr!(
        "登録した端末からまだ届いていません。その端末で 6 桁を確かめて、送信してください。",
        "Nothing has arrived from your device yet. Check the 6 digits on it and send."
    ))?;
    let mut shares = payload.shares.clone();
    shares.extend(collect_shares(&state, &payload.vault_id)?);
    let refs: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
    let mut restored = Vault::restore_from_backup(&state.vault_path, provider()?, &payload.backup, &refs, state.protection, &mut OsRng);
    if matches!(restored, Err(VaultError::Recovery(RecoveryError::NotEnoughShares { .. }))) {
        // もう 1 個を NoHack のクラウドに預けてあり、待機も終わっていれば、それと合わせて開く。
        if let Some(released) = custody::released(&state).filter(|r| r.vault_id == payload.vault_id) {
            restored = Ok(custody::restore(&state, &released, &shares)?);
        }
    }
    let (vault, new_shares) = restored.map_err(|e| match e {
        // スマートフォンには 1 個しかなく、残りはクラウドにある。
        VaultError::Recovery(RecoveryError::NotEnoughShares { .. }) => {
            if cfg!(target_os = "macos") {
                tr!(
                    "登録した端末にあった復旧断片だけでは足りません。残りはクラウドにあります。iCloud キーチェーンが有効か確かめるか、下のアカウントに接続してから、もう一度「復元する」を押してください。",
                    "The recovery share on your device isn't enough on its own; the rest is in your cloud. Check that iCloud Keychain is on, or connect an account below, then click Restore again."
                )
                .to_string()
            } else {
                tr!(
                    "登録した端末にあった復旧断片だけでは足りません。残りはクラウドにあります。先に下のアカウントに接続してから、もう一度「復元する」を押してください。",
                    "The recovery share on your device isn't enough on its own; the rest is in your cloud. Connect an account below first, then click Restore again."
                )
                .to_string()
            }
        }
        other => message(other),
    })?;
    state.lock().vault = Some(vault);
    // 送ってきたスマートフォンを、このパソコンの登録済みの端末にして、復旧断片を預かる端末にする。
    match link.host().finish_restore() {
        Ok(rec) => link.designate(&rec.id),
        Err(e) => eprintln!("the phone could not be registered after the restore: {e}"),
    }
    let info = place_shares(&state, &payload.vault_id, new_shares)?;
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
    create_vault_now(&state)
}

/// `nohack-mcp create-vault` からの依頼。Vault がなければ、画面の「作る」と同じことをする。
/// あるときは何もしない。
fn handle_create_vault(state: &AppState, envelope: &browser_protocol::Envelope) -> browser_protocol::Response {
    use browser_protocol::{ErrorCode, Response};
    if envelope.caller != browser_protocol::CLI_CALLER {
        return Response::error(ErrorCode::NotAllowed);
    }
    let kept = || Response::VaultCreated { created: false, stored_in: Vec::new(), recovery: String::new() };
    if state.shared().is_some() || DeviceVault::exists(&state.vault_path) {
        return kept();
    }
    match create_vault_now(state) {
        Ok(info) => Response::VaultCreated { created: true, stored_in: info.stored_in, recovery: info.state.to_owned() },
        // 画面の操作と重なって、先に作られた。
        Err(_) if DeviceVault::exists(&state.vault_path) => kept(),
        Err(e) => {
            eprintln!("create-vault: {e}");
            Response::error(ErrorCode::Unavailable)
        }
    }
}

fn create_vault_now(state: &AppState) -> Result<RecoveryInfo, String> {
    if state.shared().is_some() {
        return Err(tr!("分散モードの準備中です。先に取りやめてください。", "Multi-device setup is in progress. Cancel it first.").into());
    }
    let mut inner = state.lock();
    let (vault, shares) =
        Vault::create(&state.vault_path, provider()?, state.protection, &mut OsRng).map_err(message)?;
    let vault_id = vault.vault_id().to_owned();
    inner.vault = Some(vault);
    drop(inner);
    let info = place_shares(state, &vault_id, shares)?;
    backup_now(state);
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
    sync::resume(&state);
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
    if let Some(approver) = state.approver() {
        approver.lock();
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
    inner.group = None;
    let refs: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
    let (vault, new_shares) =
        Vault::recover(&state.vault_path, provider()?, &refs, state.protection, &mut OsRng).map_err(message)?;
    inner.vault = Some(vault);
    drop(inner);
    // 鍵が全て変わったので、ほかの端末とはつながらない。足し直してもらう。
    sync::forget(&state);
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
        return shared.save_item(id.as_deref(), &input).map(|_| ());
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
    preview_import(&state, data)
}

/// ほかのパスワードマネージャーから直接受け取ったものを、確かめ待ちにする（[`exchange`]）。
#[tauri::command(async, rename_all = "snake_case")]
fn import_received(state: State<'_, AppState>) -> Result<import::Preview, String> {
    match exchange::take() {
        None => Err(tr!("受け取ったデータがありません。前のアプリから、もう一度書き出してください。", "Nothing was received. Export again from your previous app.").into()),
        Some(Err(message)) => Err(message),
        Some(Ok(data)) => preview_import(&state, data.to_vec()),
    }
}

fn preview_import(state: &AppState, data: Vec<u8>) -> Result<import::Preview, String> {
    if let Some(shared) = state.shared_ready() {
        drop(state.lock());
        // 共有の Vault は、他の端末に頼まないと中身を読めないので、サイトとユーザー名だけで比べる。
        let current: Vec<_> = shared
            .list()?
            .into_iter()
            .map(|i| importer::merge::Current { id: i.id, url: i.url, username: i.username, title: i.title, secret: None })
            .collect();
        return import::preview(data, &current, false);
    }
    let current = with_vault(state, |v| {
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
            .collect::<Result<Vec<_>, _>>()
    })?;
    import::preview(data, &current, true)
}

/// 確かめた項目を保存する。`conflicts` は、パスワードが食い違う項目（と、中身を比べられない一致）の扱い。
/// 足した・書き換えた項目の数を返す。
#[tauri::command(async, rename_all = "snake_case")]
fn import_commit<R: Runtime>(app: AppHandle<R>, state: State<'_, AppState>, conflicts: importer::merge::Choice) -> Result<usize, String> {
    use importer::merge::Step;
    let planned = import::take()?;
    if let Some(shared) = state.shared_ready() {
        drop(state.lock());
        return shared.import_planned(&planned, conflicts);
    }
    let saved = with_vault(&state, |v| {
        let mut saved = 0;
        for p in &planned {
            match p.step(conflicts) {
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

/// 項目の、置き換えられた以前の値（新しい順）。
#[derive(Serialize)]
struct PastValue {
    field: &'static str,
    value: String,
    /// その値が入力された時刻（UNIX 秒）。
    at: u64,
}

#[tauri::command(async)]
fn item_history(state: State<'_, AppState>, id: String) -> Result<Vec<PastValue>, String> {
    // 分けて持つ Vault の項目には、履歴がない。
    if state.shared_ready().is_some() {
        return Ok(Vec::new());
    }
    with_vault(&state, |v| Ok(v.reveal(&id)?.history.iter().map(|p| PastValue { field: p.field.name(), value: p.value.clone(), at: p.at / 1000 }).collect()))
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
            // 時間切れは「断られた」と区別して返す。どちらでも、ページのパスキーの操作は中止になる。
            approval::Outcome::NoAnswer => return Response::error(ErrorCode::NoAnswer),
            approval::Outcome::Denied => false,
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
        import_received,
        import_commit,
        import_cancel,
        status,
        touch,
        answer_approval,
        answer_code,
        cloud_status,
        recovery_state,
        delete_damaged,
        refresh_recovery,
        cloud_connect,
        cloud_connect_for_restore,
        restore_phone_start,
        restore_phone_status,
        restore_phone_cancel,
        restore_from_phone,
        cloud_disconnect,
        restore_backup,
        shared_start,
        shared_cancel,
        shared_propose,
        shared_accept,
        shared_reject,
        shared_create,
        sync_now,
        custody::custody_status,
        custody::custody_begin,
        custody::custody_enable,
        custody::custody_disable,
        custody::custody_cancel,
        custody::custody_recover_begin,
        custody::custody_recover_status,
        custody::custody_recover_cancel,
        custody::custody_recover_finish,
        sync::sync_status,
        sync::sync_invite,
        sync::sync_invite_confirm,
        sync::sync_invite_cancel,
        sync::sync_remove,
        sync::sync_mailbox,
        sync::sync_passkey_add,
        sync::sync_passkey_remove,
        sync::sync_notices_seen,
        sync::sync_pull,
        sync::sync_join_start,
        sync::sync_join_finish,
        sync::sync_join_cancel,
        sync::sync_reset,
        sync::sync_start_over,
        link_status,
        link_start_pairing,
        link_confirm,
        link_reject,
        link_revoke,
        link_set_fill_mode,
        approver_status,
        approver_join,
        approver_leave,
        approver_restore_send,
        approver_restore_cancel,
        approver_split_start,
        approver_split_cancel,
        approver_split_answer,
        approver_split_unlock,
        approver_answer,
        create_vault,
        unlock,
        lock,
        recover,
        list_items,
        save_item,
        delete_item,
        reveal_item,
        item_history,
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
        .manage(updates::Updates::default())
        .setup(|app| {
            // Dock には出さず、メニューバーにだけ常駐する。
            // 検証で通常のアプリとして扱いたいときは NOHACK_SHOW_IN_DOCK で Dock にも出す。
            #[cfg(target_os = "macos")]
            if std::env::var_os("NOHACK_SHOW_IN_DOCK").is_none() {
                app.set_activation_policy(tauri::ActivationPolicy::Accessory);
            }

            // ほかのパスワードマネージャーからの直接の受け取り。受け取ったらウィンドウを出す
            // （画面は状態を見て移行の画面を開く）。
            {
                let handle = app.handle().clone();
                exchange::install(move || {
                    let handle2 = handle.clone();
                    let _ = handle.run_on_main_thread(move || show_main(&handle2));
                });
            }

            let state = AppState {
                vault_path: vault_path(app.handle())?,
                inner: Arc::new(Mutex::new(Inner { vault: None, group: None, last_activity: Instant::now() })),
                sync: Mutex::new(None),
                joining: Mutex::new(None),
                clipboard_generation: AtomicU64::new(0),
                approvals: Default::default(),
                protection: KeyProtection::UserVerification,
                // バックアップの置き場所。NOHACK_BACKUP_DIR で指定できる。
                backup_dir: std::env::var_os("NOHACK_BACKUP_DIR").map(PathBuf::from).or_else(default_backup_dir),
                backup_state: Mutex::new("off"),
                link: Mutex::new(None),
                approver: Mutex::new(None),
                unlock_wanted: Mutex::new(None),
                items_rev: AtomicU64::new(0),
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

            // このパソコンを承認する側として使っていたら、再開する。
            {
                let state = app.state::<AppState>();
                if approver::Approver::exists(&state.approver_dir()) {
                    if let Err(e) = ensure_approver(app.handle(), &state) {
                        eprintln!("approving for other computers is unavailable: {e}");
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

            // NoHack のクラウドに預けた断片の見回り。
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                let mut last = (None, None);
                loop {
                    custody::watch(&handle.state::<AppState>(), &mut last);
                }
            });

            // 端末間の同期の見回り。
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                let mut last = None;
                loop {
                    sync::watch(&handle.state::<AppState>(), &mut last);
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
                if matches!(envelope.request, browser_protocol::Request::CreateVault) {
                    let response = handle_create_vault(&state, &envelope);
                    // 画面が「作る」の案内のままにならないように、読み直す。
                    if matches!(response, browser_protocol::Response::VaultCreated { created: true, .. }) {
                        if let Some(window) = handle.get_webview_window("main") {
                            let _ = window.eval("location.reload()");
                        }
                    }
                    return response;
                }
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
    /// 検証用の受け取りデータ（CXF）。パスキーの鍵は固定の値から作る。
    fn cxf_sample_for_test() -> Vec<u8> {
        use base64::Engine;
        use p256::pkcs8::EncodePrivateKey;
        let key = p256::SecretKey::from_slice(&[5u8; 32]).unwrap();
        let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(key.to_pkcs8_der().unwrap().as_bytes());
        format!(
            r#"{{"version":{{"major":1,"minor":0}},"exporterRpId":"com.example.pm","exporterDisplayName":"Example PM","timestamp":1765000000,
            "accounts":[{{"id":"AQ","username":"u","email":"e","collections":[],"items":[{{"id":"Ag","title":"Passkey Site","scope":{{"urls":["https://passkey.example"],"androidApps":[]}},
            "credentials":[{{"type":"passkey","credentialId":"q83vEjRWeJA","rpId":"passkey.example","username":"demo","userDisplayName":"Demo","userHandle":"ZGVtbw","key":"{key}"}}]}}]}}]}}"#
        )
        .into_bytes()
    }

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

    /// 直近の預け入れで、置き切れずに捨てた復旧断片（自動テストだけが見られる。製品では、どこにも残らない）。
    /// 端末を失った利用者が、以前の版で保存した復旧キットを持っている場合の検査に使う。
    fn dropped(dir: &std::path::Path) -> Vec<String> {
        let vault_id = DeviceVault::stored_vault_id(&dir.join("vault.db")).expect("a vault");
        DROPPED.lock().unwrap().iter().rev().find(|(id, _)| *id == vault_id).map(|(_, shares)| shares.clone()).unwrap_or_default()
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
            inner: Arc::new(Mutex::new(Inner { vault: None, group: None, last_activity: Instant::now() })),
                sync: Mutex::new(None),
                joining: Mutex::new(None),
            clipboard_generation: AtomicU64::new(0),
            approvals: Default::default(),
            protection: KeyProtection::DeviceOnly,
            shared: Mutex::new(None),
            connectivity: p2p_transport::Connectivity::DirectOnly,
            backup_dir: None,
            backup_state: Mutex::new("off"),
            link: Mutex::new(None),
            approver: Mutex::new(None),
            unlock_wanted: Mutex::new(None),
            items_rev: AtomicU64::new(0),
        });
        let w = tauri::WebviewWindowBuilder::new(&app, "main", Default::default()).build().unwrap();

        // 初回: Vault がない
        let status: Value = call(&w, "status", json!({})).unwrap();
        assert_eq!(status, json!({ "exists": false, "unlocked": false, "approval": null, "link": { "strict": false, "devices": 0 }, "mode": "none", "pairing": null, "backup": "off", "backup_found": false, "items_rev": 0 }));

        // コマンドからの作成は、コマンドの呼び出し元だけ。拡張やエージェントからは作れない。
        let ask = |caller: &str| {
            let envelope = browser_protocol::Envelope { caller: caller.into(), request: browser_protocol::Request::CreateVault };
            handle_create_vault(&app.state::<AppState>(), &envelope)
        };
        let refused = browser_protocol::Response::error(browser_protocol::ErrorCode::NotAllowed);
        assert_eq!(ask("agent:test"), refused);
        assert_eq!(ask(&browser_protocol::extension_origin(browser_protocol::DEV_EXTENSION_ID)), refused);
        assert!(!DeviceVault::exists(&app.state::<AppState>().vault_path));

        // 作成すると、復旧断片 3 個のうち 1 個はこの端末に預けられる。残りの 2 個は置き場所がまだないが、
        // 利用者には渡さない（画面への応答に、断片は入っていない）。
        let info: Value = call(&w, "create_vault", json!({})).unwrap();
        assert_eq!(info, json!({ "stored_in": ["この端末"], "tier": "manual", "state": "incomplete" }));
        let shares = dropped(&dir);
        assert_eq!(shares.len(), 2);
        // すでにあるときは、何もしない（上書きしない）。
        assert_eq!(ask(browser_protocol::CLI_CALLER), browser_protocol::Response::VaultCreated { created: false, stored_in: Vec::new(), recovery: String::new() });
        assert_eq!(dropped(&dir).len(), 2);
        // 置き場所が足りない間は「復旧の備えがまだ」で、足りないのはスマートフォンの登録。
        let cloud: Value = call(&w, "cloud_status", json!({})).unwrap();
        assert_eq!((cloud["recovery"]["state"].as_str(), cloud["recovery"]["missing"].as_str()), (Some("incomplete"), Some("phone")));
        assert_eq!(call::<String>(&w, "recovery_state", json!({})).unwrap(), "incomplete");
        assert!(!cloud.to_string().contains("nhr1-"));
        let places = cloud["recovery"]["places"].as_array().unwrap();
        let states: Vec<(&str, &str)> = places.iter().map(|p| (p["kind"].as_str().unwrap(), p["state"].as_str().unwrap())).collect();
        assert_eq!(states, [("device", "ok"), ("phone", "missing"), ("cloud", "missing")]);
        // 断片を見せる・保存する・コピーするコマンドは、もうない。
        for gone in ["confirm_recovery", "save_recovery_kit", "copy_recovery"] {
            assert!(call::<Value>(&w, gone, json!({ "manual": [], "stored_in": [], "text": "" })).is_err(), "{gone}");
        }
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

        // 移行: 既にある項目（GitHub・tester）はパスワードが違うので食い違いになる。「今のまま」を選ぶと
        // 新しい項目だけが保存される。確かめの結果にパスワードは含まれない。
        let export = b"name,url,username,password,note\nGitHub,https://www.github.com/,tester,other,\nShop,https://shop.example,alice,secret-shop,\n";
        let preview: Value = call(&w, "import_preview", json!({ "data": export.to_vec() })).unwrap();
        assert_eq!(
            (preview["source"].as_str(), preview["total"].as_u64(), preview["new"].as_u64(), preview["conflict"].as_u64()),
            (Some("chrome"), Some(2), Some(1), Some(1))
        );
        assert_eq!(preview["samples"][0]["status"], "conflict");
        assert!(!preview.to_string().contains("secret-shop") && !preview.to_string().contains("other"));
        assert_eq!(call::<usize>(&w, "import_commit", json!({ "conflicts": "keep_current" })).unwrap(), 1);
        let after: Vec<Value> = call(&w, "list_items", json!({})).unwrap();
        assert_eq!(after.len(), 2);
        // 確かめ待ちは 1 回で使い切る。
        assert!(call::<usize>(&w, "import_commit", json!({ "conflicts": "keep_both" })).is_err());
        assert!(call::<Value>(&w, "import_preview", json!({ "data": b"hello".to_vec() })).is_err());
        // 同じファイルをもう一度: Shop は変わらない、GitHub は食い違いのまま。メモだけ違えば足す。
        let again = b"name,url,username,password,note\nShop,https://shop.example,alice,secret-shop,from old manager\n";
        let preview: Value = call(&w, "import_preview", json!({ "data": again.to_vec() })).unwrap();
        assert_eq!(preview["update"].as_u64(), Some(1));
        assert_eq!(call::<usize>(&w, "import_commit", json!({ "conflicts": "keep_both" })).unwrap(), 1);
        let shop = after.iter().find(|i| i["title"] == "Shop").unwrap()["id"].as_str().unwrap().to_owned();
        let (pw, memo): (String, String) = call(&w, "reveal_item", json!({ "id": shop })).unwrap();
        assert_eq!((pw.as_str(), memo.as_str()), ("secret-shop", "Chrome / Edge / Brave から: from old manager"));
        assert_eq!(call::<Vec<Value>>(&w, "list_items", json!({})).unwrap().len(), 2);
        call::<()>(&w, "delete_item", json!({ "id": shop })).unwrap();

        // 直接の受け取り（macOS の Credential Exchange）: 受け取ると状態が知らせ、確認と保存はファイルと同じ。
        // パスキーは秘密鍵ごと保存され、署名に使える。
        assert!(call::<Value>(&w, "status", json!({})).unwrap().get("import_waiting").is_none());
        exchange::receive_for_test(&cxf_sample_for_test());
        assert_eq!(call::<Value>(&w, "status", json!({})).unwrap()["import_waiting"], true);
        let preview: Value = call(&w, "import_received", json!({})).unwrap();
        assert_eq!((preview["source"].as_str(), preview["source_label"].as_str()), (Some("exchange"), Some("Example PM")));
        assert_eq!((preview["new"].as_u64(), preview["passkeys"].as_u64()), (Some(1), Some(1)));
        assert!(call::<Value>(&w, "status", json!({})).unwrap().get("import_waiting").is_none());
        assert_eq!(call::<usize>(&w, "import_commit", json!({ "conflicts": "keep_both" })).unwrap(), 1);
        let received = call::<Vec<Value>>(&w, "list_items", json!({})).unwrap().into_iter().find(|i| i["title"] == "Passkey Site").unwrap();
        assert_eq!(received["has_passkey"], true);
        call::<()>(&w, "delete_item", json!({ "id": received["id"].as_str().unwrap() })).unwrap();
        assert!(call::<Value>(&w, "import_received", json!({})).is_err());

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

        // 復旧（この端末に預けた断片が残っている場合）: 以前の版で保存した断片が 1 個あれば足りる
        // （いまの画面は断片を尋ねないが、コマンドは受け付ける）。
        call::<()>(&w, "lock", json!({})).unwrap();
        let typo = call::<Value>(&w, "recover", json!({ "shares": ["nhr1-1-zz"] }));
        assert!(typo.unwrap_err().contains("形式"));
        let info: Value = call(&w, "recover", json!({ "shares": [shares[0]] })).unwrap();
        assert!(info.get("manual").is_none() && !info.to_string().contains("nhr1-"));
        let new_shares = dropped(&dir);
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
        assert_eq!(info["state"], "incomplete");
        assert_eq!(dropped(&dir).len(), 2);
        // 復旧で断片が作り直され、置き場所はまだ足りないまま。
        assert_eq!(call::<Value>(&w, "cloud_status", json!({})).unwrap()["recovery"]["state"], "incomplete");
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
            inner: Arc::new(Mutex::new(Inner { vault: None, group: None, last_activity: Instant::now() })),
                sync: Mutex::new(None),
                joining: Mutex::new(None),
            clipboard_generation: AtomicU64::new(0),
            approvals: Default::default(),
            protection: KeyProtection::DeviceOnly,
            shared: Mutex::new(None),
            connectivity: p2p_transport::Connectivity::DirectOnly,
            // データ置き場の隣の共有フォルダを、利用者のクラウドに見立てる。
            backup_dir: dir.parent().map(|p| p.join("cloud")),
            link: Mutex::new(None),
            approver: Mutex::new(None),
            unlock_wanted: Mutex::new(None),
            items_rev: AtomicU64::new(0),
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
        assert!(info.get("manual").is_none() && !info.to_string().contains("nhr1-"), "no share reaches the screen");
        // 複数の端末で使うモードでは、復旧の知らせは出さない。
        assert_eq!(call::<Value>(&a, "cloud_status", json!({})).unwrap()["recovery"]["state"], "ready");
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
        assert!(call::<Value>(&b, "recover", json!({ "shares": ["nhr1-1-zz", "nhr1-2-zz"] })).is_err());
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
    fn a_new_login_from_an_agent_is_kept_in_the_vault() {
        use agent_gateway::Host;
        if PlatformKeys::new().is_err() {
            eprintln!("the hardware key store is not available here; skipping");
            return;
        }
        let root = std::path::PathBuf::from(format!("/tmp/nh-signup-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (app, w) = device(&root);
        call::<Value>(&w, "create_vault", json!({})).unwrap();
        let host = agent::AppHost::new(app.handle().clone());
        let login = |password: &str, replaced: Option<&str>| agent_gateway::NewLogin {
            title: "shop.example".into(),
            username: "me@example.com".into(),
            url: "https://shop.example".into(),
            password: password.to_owned().into(),
            replaced: replaced.map(|p| p.to_owned().into()),
        };
        // 確認の画面で答える。
        let ask = |allow: bool| {
            let handle = app.handle().clone();
            let asked = std::thread::spawn(move || {
                let login = agent_gateway::NewLogin {
                    title: "shop.example".into(),
                    username: "me@example.com".into(),
                    url: "https://shop.example".into(),
                    password: "p".to_owned().into(),
                    replaced: None,
                };
                agent::AppHost::new(handle).approve_sign_up("claude", "テスト", "https://shop.example", &login, None)
            });
            let view = loop {
                let view = call::<Value>(&w, "status", json!({})).unwrap()["approval"].clone();
                if !view.is_null() {
                    break view;
                }
                std::thread::sleep(Duration::from_millis(20));
            };
            assert_eq!((view["kind"].as_str(), view["username"].as_str()), (Some("agent_signup"), Some("me@example.com")));
            assert!(!view.to_string().contains("password"));
            call::<()>(&w, "answer_approval", json!({ "id": view["id"], "allow": allow })).unwrap();
            asked.join().unwrap()
        };
        assert_eq!(ask(false), agent_gateway::Answer::Denied);
        assert_eq!(ask(true), agent_gateway::Answer::Allowed);

        // パスキーの作成: 断られたときと、時間内に答えがなかったときを区別して返す。どちらでも、何も作らない。
        for (answer, code) in [(Some(false), browser_protocol::ErrorCode::Denied), (None, browser_protocol::ErrorCode::NoAnswer)] {
            let handle = app.handle().clone();
            let asked = std::thread::spawn(move || {
                let request = browser_protocol::Request::PasskeyCreate {
                    origin: "https://shop.example".into(),
                    rp_id: "shop.example".into(),
                    challenge: "AAAAAAAAAAAAAAAAAAAAAA".into(),
                    user_name: "me@example.com".into(),
                    user_display: "me".into(),
                    user_handle: "AQID".into(),
                    exclude: vec![],
                };
                passkey_request(&handle, &handle.state::<AppState>(), &request, Some(("claude", "テスト")))
            });
            let view = loop {
                let view = call::<Value>(&w, "status", json!({})).unwrap()["approval"].clone();
                if !view.is_null() {
                    break view;
                }
                assert!(!asked.is_finished(), "確認が出ないまま終わった");
                std::thread::sleep(Duration::from_millis(20));
            };
            assert_eq!(view["kind"], "passkey_create");
            if let Some(allow) = answer {
                call::<()>(&w, "answer_approval", json!({ "id": view["id"], "allow": allow })).unwrap();
            }
            assert_eq!(asked.join().unwrap(), browser_protocol::Response::error(code));
            assert!(call::<Value>(&w, "status", json!({})).unwrap()["approval"].is_null());
        }

        let id = host.save_login(&login("new-1", None), None).unwrap();
        let reveal = |id: &str| call::<(String, String)>(&w, "reveal_item", json!({ "id": id })).unwrap();
        assert_eq!(reveal(&id), ("new-1".into(), String::new()));
        // 画面は、一覧を読み直すきっかけを受け取る。
        assert_eq!(call::<Value>(&w, "status", json!({})).unwrap()["items_rev"], 1);
        host.save_login(&login("new-2", Some("new-1")), Some(&id)).unwrap();
        let (password, notes) = reveal(&id);
        assert!(password == "new-2" && notes.contains("new-1"));
        // 2 段階認証: 保存済みの設定を置き換えるときは、前のものをメモに残す。パスワードは変わらない。
        let item = host.items().unwrap().remove(0);
        assert!(!item.has_totp && host.save_two_factor(&item, "JBSWY3DPEHPK3PXP"));
        // 許可を待つ間に項目が変わっていたら、書き換えない。
        assert!(!host.save_two_factor(&item, "KRSXG5DSNFXGOIDB"));
        let item = host.items().unwrap().remove(0);
        assert!(item.has_totp && host.save_two_factor(&item, "KRSXG5DSNFXGOIDB"));
        let (password, notes) = reveal(&id);
        assert!(password == "new-2" && notes.contains("new-1") && notes.contains("JBSWY3DPEHPK3PXP") && !notes.contains("KRSXG5DSNFXGOIDB"));
        assert!(host.code(&item).is_some());
        host.discard_login(&id);
        assert!(host.items().unwrap().is_empty());
        // 施錠されていたら保存できない。
        call::<()>(&w, "lock", json!({})).unwrap();
        assert_eq!(host.save_login(&login("new-3", None), None), None);
        let _ = std::fs::remove_dir_all(&root);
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

        // 新しいアカウント: スマートフォンで断ると、項目は残らない。認めると残る。
        let login = |password: &str, replaced: Option<&str>| agent_gateway::NewLogin {
            title: "shop.example".into(),
            username: "me@example.com".into(),
            url: "https://shop.example".into(),
            password: password.to_owned().into(),
            replaced: replaced.map(|p| p.to_owned().into()),
        };
        screen.allow.store(false, Ordering::SeqCst);
        assert_eq!(host.approve_sign_up("claude", "", "https://shop.example", &login("new-1", None), None), agent_gateway::Answer::Denied);
        assert_eq!(host.items().unwrap().len(), 1);
        screen.allow.store(true, Ordering::SeqCst);
        assert_eq!(host.approve_sign_up("claude", "", "https://shop.example", &login("new-1", None), None), agent_gateway::Answer::Allowed);
        let id = host.save_login(&login("new-1", None), None).unwrap();
        assert_eq!(host.items().unwrap().len(), 2);
        let opened = |id: &str| app.state::<AppState>().shared_ready().unwrap().open(id, None, false).unwrap();
        assert_eq!(opened(&id).password.as_str(), "new-1");
        // 作り直すと、前のパスワードはメモに残る。
        assert_eq!(host.save_login(&login("new-2", Some("new-1")), Some(&id)), Some(id.clone()));
        assert_eq!(opened(&id).password.as_str(), "new-2");
        assert!(opened(&id).notes.contains("new-1"));
        // 2 段階認証: 断られたら保存できない。認められたら、1 回だけ書き換えられる。
        let fresh = host.items().unwrap().into_iter().find(|i| i.id == id).unwrap();
        screen.allow.store(false, Ordering::SeqCst);
        assert_eq!(host.approve_two_factor("claude", "", "https://shop.example", &fresh), agent_gateway::Answer::Denied);
        assert!(!host.save_two_factor(&fresh, "JBSWY3DPEHPK3PXP"));
        screen.allow.store(true, Ordering::SeqCst);
        assert_eq!(host.approve_two_factor("claude", "", "https://shop.example", &fresh), agent_gateway::Answer::Allowed);
        assert!(host.save_two_factor(&fresh, "JBSWY3DPEHPK3PXP"));
        assert_eq!((opened(&id).password.as_str(), opened(&id).totp.as_str()), ("new-2", "JBSWY3DPEHPK3PXP"));
        let set = host.items().unwrap().into_iter().find(|i| i.id == id).unwrap();
        assert!(!host.save_two_factor(&set, "KRSXG5DSNFXGOIDB"));
        host.discard_login(&id);
        assert_eq!(host.items().unwrap().len(), 1);

        // スマートフォンの確認画面には、どの AI がどのサイトで使うかが届いている
        let seen: Vec<_> = screen.seen.lock().unwrap().iter().filter(|p| p.is_some()).cloned().collect();
        assert_eq!(seen.len(), 6);
        assert_eq!(seen[3].as_ref().unwrap().kind, "agent_signup");
        assert_eq!(seen[5].as_ref().unwrap().kind, "agent_2fa");
        let purpose = seen[1].as_ref().unwrap();
        assert_eq!((purpose.kind.as_str(), purpose.agent.as_str(), purpose.origin.as_str()), ("agent_fill", "claude", "https://github.com"));
        rt.block_on(phone.shutdown());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// `f` が値を返すまで待つ（裏で動く問い合わせの結果を待つ）。
    fn eventually<T>(what: &str, mut f: impl FnMut() -> Option<T>) -> T {
        for _ in 0..600 {
            if let Some(found) = f() {
                return found;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("timed out waiting for {what}");
    }

    /// 承認する側のパソコンに届いた要求に、画面から答える。
    fn answer_remote(w: &WebviewWindow<MockRuntime>, allow: bool) -> Value {
        let request = eventually("a request", || call::<Value>(w, "status", json!({})).unwrap()["remote"][0].as_object().cloned());
        call::<()>(w, "approver_answer", json!({ "way": request["way"], "id": request["id"], "hash": request["hash"], "allow": allow })).unwrap();
        Value::Object(request)
    }

    /// スマートフォンも QR も使わずに、別のパソコンを承認する端末として登録し、復旧まで行う。
    #[test]
    fn another_computer_approves_and_restores_with_a_pasted_code() {
        if PlatformKeys::new().is_err() {
            eprintln!("the hardware key store is not available here; skipping");
            return;
        }
        let root = std::path::PathBuf::from(format!("/tmp/nh-approver-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let approver = |w: &WebviewWindow<MockRuntime>| call::<Value>(w, "approver_status", json!({})).unwrap();
        let (main_app, main) = device(&root.join("main"));
        let (_desk_app, desk) = device(&root.join("desk"));
        call::<Value>(&main, "create_vault", json!({})).unwrap();
        let form = json!({ "title": "GitHub", "username": "octo", "url": "https://github.com", "password": "hunter2", "notes": "" });
        call::<()>(&main, "save_item", json!({ "id": null, "form": form })).unwrap();

        // 使っていないうちは、何も始まっていない。関係のない文字は受けない。
        assert_eq!(approver(&desk)["link"], "none");
        assert!(call::<()>(&desk, "approver_join", json!({ "code": "hello" })).is_err());
        assert!(!root.join("desk/approver").exists());

        // 相手の画面のコードを貼り付けると参加できる。前後の空白や改行は気にしない。自分自身は登録できない。
        let offer: Value = call(&main, "link_start_pairing", json!({})).unwrap();
        let code = format!(" {}\n", offer["code"].as_str().unwrap());
        assert!(call::<()>(&main, "approver_join", json!({ "code": code })).unwrap_err().contains("自身"));
        call::<()>(&desk, "approver_join", json!({ "code": code })).unwrap();
        let sas = approver(&desk)["sas"].as_str().unwrap().to_owned();
        assert_eq!(call::<Value>(&main, "link_status", json!({})).unwrap()["pairing"]["sas"], sas.as_str());
        call::<()>(&main, "link_confirm", json!({})).unwrap();
        eventually("the registration", || (approver(&desk)["link"] == "paired").then_some(()));

        // ログインの許可は、もう一方のパソコンでの答えで決まる。
        let guard = main_app.state::<AppState>().device_guard().expect("approval now needs the other computer");
        for allow in [true, false] {
            let guard = Arc::clone(&guard);
            let asked = std::thread::spawn(move || guard.approve(link::agent_operation("agent_fill", "claude", "動作の確認", "https://github.com", None, "GitHub", "octo")));
            let seen = answer_remote(&desk, allow);
            assert_eq!((seen["way"].as_str(), seen["agent"].as_str(), seen["purpose"].as_str()), (Some("sign"), Some("claude"), Some("動作の確認")));
            assert_eq!(seen["origin"], "https://github.com");
            assert_eq!(asked.join().unwrap(), allow);
        }

        // 復旧の備えも預かり、新しいパソコンへ戻せる。
        eventually("the recovery data", || (call::<String>(&main, "recovery_state", json!({})).unwrap() == "ready").then_some(()));
        eventually("the backup", || root.join("desk/approver/recovery-guard-backup.meta").is_file().then_some(()));
        let (_new_app, new) = device(&root.join("new"));
        let offer: Value = call(&new, "restore_phone_start", json!({})).unwrap();
        call::<()>(&desk, "approver_join", json!({ "code": offer["code"] })).unwrap();
        let sas = approver(&desk)["restore"]["sas"].as_str().unwrap().to_owned();
        assert_eq!(call::<Value>(&new, "restore_phone_status", json!({})).unwrap()["sas"], sas.as_str());
        call::<()>(&desk, "approver_restore_send", json!({})).unwrap();
        eventually("the shares", || (call::<Value>(&new, "restore_phone_status", json!({})).unwrap()["received"] == true).then_some(()));
        call::<Value>(&new, "restore_from_phone", json!({})).unwrap();
        let id = call::<Vec<Value>>(&new, "list_items", json!({})).unwrap()[0]["id"].as_str().unwrap().to_owned();
        assert_eq!(call::<(String, String)>(&new, "reveal_item", json!({ "id": id })).unwrap().0, "hunter2");
        // 以後は、新しいパソコンの承認をする。
        eventually("the new computer", || (approver(&desk)["link"] == "paired" && approver(&desk)["restore"].is_null()).then_some(()));
        call::<()>(&desk, "approver_leave", json!({})).unwrap();
        assert_eq!(approver(&desk)["link"], "none");
        let _ = std::fs::remove_dir_all(&root);
    }

    /// 鍵を 2 台のパソコンに分け、無人のパソコンの AI のログインを、もう 1 台で許可する。
    #[test]
    fn another_computer_can_hold_half_of_the_key() {
        use agent_gateway::Host;
        if PlatformKeys::new().is_err() {
            eprintln!("the hardware key store is not available here; skipping");
            return;
        }
        let root = std::path::PathBuf::from(format!("/tmp/nh-split-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (app, main) = device(&root.join("main"));
        let (_desk_app, desk) = device(&root.join("desk"));
        let split = |w: &WebviewWindow<MockRuntime>| call::<Value>(w, "approver_status", json!({})).unwrap()["split"].clone();

        call::<()>(&main, "shared_start", json!({ "unattended": true })).unwrap();
        // 同じパソコンの承認役とは組めない（鍵が 1 台にそろってしまう）。
        call::<()>(&main, "approver_split_start", json!({})).unwrap();
        let own = split(&main)["code"].clone();
        assert!(call::<String>(&main, "shared_propose", json!({ "codes": [own] })).unwrap_err().contains("自身"));
        call::<()>(&main, "approver_split_cancel", json!({})).unwrap();
        assert!(split(&main).is_null());

        call::<()>(&desk, "approver_split_start", json!({})).unwrap();
        let fingerprint: String = call(&main, "shared_propose", json!({ "codes": [split(&desk)["code"]] })).unwrap();
        assert_eq!(split(&desk)["proposal"], fingerprint.as_str());
        call::<()>(&desk, "approver_split_answer", json!({ "accept": true })).unwrap();
        call::<Value>(&main, "shared_create", json!({})).unwrap();
        eventually("the keys", || (split(&desk)["ready"] == true).then_some(()));
        assert!(call::<()>(&desk, "approver_split_cancel", json!({})).is_err());

        let form = json!({ "title": "GitHub", "username": "octo", "url": "https://github.com", "password": "hunter2", "notes": "" });
        call::<()>(&main, "save_item", json!({ "id": null, "form": form })).unwrap();
        // 題名は、承認する側が自分で持つ一覧から出す。
        call::<()>(&desk, "approver_split_unlock", json!({})).unwrap();
        std::thread::sleep(Duration::from_secs(3));

        let host = agent::AppHost::new(app.handle().clone());
        assert!(matches!(host.state(), agent_gateway::VaultState::Unlocked));
        let item = host.items().unwrap().remove(0);
        for allow in [false, true] {
            let answer = std::thread::scope(|scope| {
                let asked = scope.spawn(|| host.approve("claude", "", "https://github.com", &item));
                let seen = answer_remote(&desk, allow);
                assert_eq!((seen["way"].as_str(), seen["kind"].as_str(), seen["origin"].as_str()), (Some("share"), Some("agent_fill"), Some("https://github.com")));
                asked.join().unwrap()
            });
            assert_eq!(answer, if allow { agent_gateway::Answer::Allowed } else { agent_gateway::Answer::Denied });
            assert_eq!(host.password(&item).as_deref(), allow.then_some("hunter2"));
        }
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
        call::<Value>(&old, "create_vault", json!({})).unwrap();
        // 以前の版で保存した復旧キットにあたる断片。
        let shares = dropped(&root.join("old"));
        let form = json!({ "title": "GitHub", "username": "tester", "url": "https://github.com", "password": "hunter2", "notes": "memo" });
        call::<()>(&old, "save_item", json!({ "id": null, "form": form })).unwrap();
        assert_eq!(status(&old)["backup"], "ok");
        let id = call::<Vec<Value>>(&old, "list_items", json!({})).unwrap()[0]["id"].as_str().unwrap().to_owned();

        // 新しい端末: 古い端末のファイルは無い。あるのはバックアップ（クラウド）と、以前に保存した断片だけ。
        let (_new_app, new) = device(&root.join("new"));
        assert_eq!(status(&new)["mode"], "none");
        assert_eq!(status(&new)["backup_found"], true);
        let one = call::<Value>(&new, "restore_backup", json!({ "shares": [shares[0]] }));
        assert!(one.unwrap_err().contains("足りません"));
        let info: Value = call(&new, "restore_backup", json!({ "shares": [shares[0], shares[1]] })).unwrap();
        assert_eq!(info["state"], "incomplete");
        let new_shares = dropped(&root.join("new"));
        assert_eq!(new_shares.len(), 2);
        assert_eq!(status(&new)["mode"], "standard");
        let (password, notes): (String, String) = call(&new, "reveal_item", json!({ "id": id })).unwrap();
        assert_eq!((password.as_str(), notes.as_str()), ("hunter2", "memo"));

        // 復元後に項目を消すと、バックアップにも反映される（次に復元する端末には出てこない）
        call::<()>(&new, "delete_item", json!({ "id": id })).unwrap();
        let (_third_app, third) = device(&root.join("third"));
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
        /// 接続鍵。別のパソコンにつなぎ直すときも、同じ端末として名乗る。
        seed: [u8; 32],
    }

    impl SimPhone {
        async fn new(offer: &Offer) -> SimPhone {
            let mut seed = [0u8; 32];
            OsRng.fill_bytes(&mut seed);
            SimPhone { link: PhoneLink::from_offer(&seed, offer, LinkConnectivity::DirectOnly).await.unwrap(), key: SigningKey::random(&mut OsRng), seed }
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
        // 登録したスマートフォンは、復旧断片も預かる。取りに来るまでは「スマートフォンを待っている」。
        assert_eq!(call::<String>(&w, "recovery_state", json!({})).unwrap(), "waiting_for_phone");
        let deposit = rt.block_on(first.link.deposit()).unwrap().pending.unwrap();
        assert_eq!(deposit.shares.len(), 2, "with no cloud, the phone holds two");
        assert!(rt.block_on(first.link.deposit_ack(deposit.generation)).unwrap());
        assert_eq!(call::<String>(&w, "recovery_state", json!({})).unwrap(), "ready");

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
        // 新しく登録した端末が、復旧断片を預かる端末になる。復旧鍵は作り直され、前の端末は「預からない」と知る。
        assert!(!rt.block_on(first.link.deposit()).unwrap().designated);
        let moved = rt.block_on(second.link.deposit()).unwrap().pending.unwrap();
        assert!(moved.generation > deposit.generation);
        assert!(moved.shares.iter().all(|s| !deposit.shares.contains(s)), "the first phone's shares no longer work");
        assert_eq!(call::<String>(&w, "recovery_state", json!({})).unwrap(), "waiting_for_phone");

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
        // 預かっていた端末を失効すると、復旧鍵は作り直される。置き場所が足りなくなり、スマートフォンの登録を促す。
        let cloud: Value = call(&w, "cloud_status", json!({})).unwrap();
        assert_eq!((cloud["recovery"]["state"].as_str(), cloud["recovery"]["missing"].as_str()), (Some("incomplete"), Some("phone")));
        assert!(link.outbox().status().device_id.is_none());

        // 再起動しても、名簿は（封印して）残っている。
        let again = link::has_saved_devices(&dir);
        assert!(!again, "all devices were revoked");
        drop(link);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// データ置き場のどのファイルにも、その文字列が平文で入っていない。
    fn nowhere_on_disk(dir: &std::path::Path, needle: &str) -> bool {
        std::fs::read_dir(dir).unwrap().flatten().all(|entry| {
            let bytes = std::fs::read(entry.path()).unwrap_or_default();
            !bytes.windows(needle.len()).any(|w| w == needle.as_bytes())
        })
    }

    #[test]
    fn the_phone_keeps_recovery_shares_and_restores_a_new_computer() {
        use approval_link::{BackupFetch, RestoreState};
        if PlatformKeys::new().is_err() {
            eprintln!("the hardware key store is not available here; skipping");
            return;
        }
        let root = std::path::PathBuf::from(format!("/tmp/nh-phone-restore-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let rt = tokio::runtime::Runtime::new().unwrap();
        let recovery = |w: &WebviewWindow<MockRuntime>| call::<Value>(w, "cloud_status", json!({})).unwrap()["recovery"].clone();

        // 古いパソコン: Vault を作り、項目を入れ、スマートフォンを登録する。
        let (_old_app, old) = device(&root.join("old"));
        call::<Value>(&old, "create_vault", json!({})).unwrap();
        let form = json!({ "title": "GitHub", "username": "tester", "url": "https://github.com", "password": "hunter2", "notes": "memo" });
        call::<()>(&old, "save_item", json!({ "id": null, "form": form })).unwrap();
        let id = call::<Vec<Value>>(&old, "list_items", json!({})).unwrap()[0]["id"].as_str().unwrap().to_owned();
        let phone = enroll(&rt, &old, "My iPhone");
        call::<()>(&old, "link_confirm", json!({})).unwrap();

        // スマートフォンが取りに来るまで、断片はパソコンの預かり箱にある（封印済みで、平文のファイルはない）。
        assert_eq!(recovery(&old)["state"], "waiting_for_phone");
        let deposit = rt.block_on(phone.link.deposit()).unwrap().pending.unwrap();
        let kept: Vec<String> = deposit.shares.iter().map(|s| s.as_str().to_owned()).collect();
        assert_eq!(kept.len(), 2);
        assert!(kept.iter().all(|share| nowhere_on_disk(&root.join("old"), share)));
        assert!(dropped(&root.join("old")).is_empty(), "nothing is left without a place");
        assert!(rt.block_on(phone.link.deposit_ack(deposit.generation)).unwrap());
        let ready = recovery(&old);
        assert_eq!(ready["state"], "ready");
        let places: Vec<(&str, &str, u64)> =
            ready["places"].as_array().unwrap().iter().map(|p| (p["kind"].as_str().unwrap(), p["state"].as_str().unwrap(), p["shares"].as_u64().unwrap())).collect();
        assert_eq!(places, [("device", "ok", 1), ("phone", "ok", 2), ("cloud", "missing", 0)]);
        assert_eq!(ready["places"][1]["name"], "My iPhone");

        // バックアップもスマートフォンに写る。Vault が変わると新しくなり、変わらなければ取りに行かない。
        let BackupFetch::New { hash, .. } = rt.block_on(phone.link.fetch_backup(None)).unwrap() else { panic!("expected a backup") };
        assert_eq!(rt.block_on(phone.link.fetch_backup(Some(&hash))).unwrap(), BackupFetch::Unchanged);
        let form = json!({ "title": "Shop", "username": "alice", "url": "https://shop.example", "password": "pw2", "notes": "" });
        call::<()>(&old, "save_item", json!({ "id": null, "form": form })).unwrap();
        let BackupFetch::New { vault_id, hash, bytes: backup } = rt.block_on(phone.link.fetch_backup(Some(&hash))).unwrap() else {
            panic!("expected the newer backup")
        };
        assert_eq!(rt.block_on(phone.link.fetch_backup(Some(&hash))).unwrap(), BackupFetch::Unchanged);

        // 新しいパソコン: Vault はない。QR を出し、スマートフォンが読み取る。
        let (_new_app, new) = device(&root.join("new"));
        assert!(call::<Option<Value>>(&new, "restore_phone_status", json!({})).unwrap().is_none());
        assert!(call::<Value>(&new, "restore_from_phone", json!({})).is_err());
        let offer: Value = call(&new, "restore_phone_start", json!({})).unwrap();
        assert!(offer["qr_svg"].as_str().unwrap().contains("<svg"));
        assert!(Offer::parse(offer["code"].as_str().unwrap()).is_none(), "not a pairing code");
        let offer = Offer::parse_restore(offer["code"].as_str().unwrap()).unwrap();
        let link = rt.block_on(PhoneLink::from_offer(&phone.seed, &offer, LinkConnectivity::DirectOnly)).unwrap();
        rt.block_on(link.restore_join(&offer, "My iPhone", &phone.public())).unwrap();
        let progress: Value = call(&new, "restore_phone_status", json!({})).unwrap();
        assert_eq!(progress["sas"].as_str().unwrap(), link.restore_sas(&offer, &phone.public()), "the same code on both screens");
        assert_eq!(progress["received"], false);
        // スマートフォンが送る前は、復元できない。
        assert!(call::<Value>(&new, "restore_from_phone", json!({})).unwrap_err().contains("届いていません"));

        // スマートフォンの断片が 1 個だけ（残りはクラウド）で、このパソコンがまだクラウドにつながっていない場合。
        assert_eq!(rt.block_on(link.restore_send(&vault_id, &[&kept[0]], &backup)).unwrap(), RestoreState::Received);
        let short = call::<Value>(&new, "restore_from_phone", json!({})).unwrap_err();
        assert!(short.contains("足りません") && short.contains("クラウド"), "{short}");
        assert_eq!(call::<Value>(&new, "status", json!({})).unwrap()["mode"], "none", "nothing was created");
        // やり取りは続いていて、送り直せる。
        let shares: Vec<&str> = kept.iter().map(String::as_str).collect();
        assert_eq!(rt.block_on(link.restore_send(&vault_id, &shares, &backup)).unwrap(), RestoreState::Received);
        assert_eq!(call::<Value>(&new, "restore_phone_status", json!({})).unwrap()["received"], true);
        let info: Value = call(&new, "restore_from_phone", json!({})).unwrap();
        assert_eq!(info["state"], "waiting_for_phone");
        assert!(!info.to_string().contains("nhr1-"));

        // 項目が戻り、そのスマートフォンが登録済みになっている（改めてペアリングしなくてよい）。
        let status: Value = call(&new, "status", json!({})).unwrap();
        assert_eq!((status["mode"].as_str(), status["unlocked"].as_bool(), status["link"]["devices"].as_u64()), (Some("standard"), Some(true), Some(1)));
        assert_eq!(call::<Vec<Value>>(&new, "list_items", json!({})).unwrap().len(), 2);
        let (password, notes): (String, String) = call(&new, "reveal_item", json!({ "id": id })).unwrap();
        assert_eq!((password.as_str(), notes.as_str()), ("hunter2", "memo"));
        assert_eq!(rt.block_on(link.restore_status()).unwrap(), RestoreState::Done);

        // 復旧鍵は作り直され、スマートフォンは新しいパソコンから新しい断片を受け取る。
        let renewed = rt.block_on(link.deposit()).unwrap().pending.unwrap();
        assert!(renewed.generation > deposit.generation);
        assert!(renewed.shares.iter().all(|s| !kept.contains(&s.as_str().to_owned())));
        assert!(rt.block_on(link.deposit_ack(renewed.generation)).unwrap());
        assert_eq!(recovery(&new)["state"], "ready");
        assert!(matches!(rt.block_on(link.fetch_backup(Some(&hash))).unwrap(), BackupFetch::New { .. }), "the backup was re-made under the new keys");
        // 既に Vault があるパソコンでは、もう始められない。
        assert!(call::<Value>(&new, "restore_phone_start", json!({})).is_err());
        let _ = std::fs::remove_dir_all(&root);
    }

    /// NoHack のクラウドを通した同期を、手元で動かしたサーバーと画面のコマンドで通す。
    fn sync_through_the_cloud(root: &std::path::Path) {
        let _ = std::fs::remove_dir_all(root);
        std::fs::create_dir_all(root).unwrap();
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let room = Arc::new(mailbox::Mailroom::open(Some(&root.join("mailbox.db"))).unwrap());
        let listener = rt.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        *sync::TEST_MAILBOX.lock().unwrap() = Some(format!("http://{}", listener.local_addr().unwrap()));
        rt.spawn(mailbox::serve(listener, room));
        let (mac, w) = device(&root.join("mac"));
        let (pc, p) = device(&root.join("pc"));
        let save = |w: &WebviewWindow<MockRuntime>, title: &str| call::<()>(w, "save_item", json!({ "id": null, "form": { "title": title, "username": "u", "url": "https://a.example", "password": "pw", "notes": "" } })).unwrap();
        let state = |w: &WebviewWindow<MockRuntime>| call::<Value>(w, "sync_status", json!({})).unwrap()["mailbox"].clone();
        call::<Value>(&w, "create_vault", json!({})).unwrap();
        save(&w, "one");
        let offer: Value = call(&w, "sync_invite", json!({})).unwrap();
        let seen: Value = call(&p, "sync_join_start", json!({ "code": offer["code"] })).unwrap();
        call::<()>(&w, "sync_invite_confirm", json!({ "code": seen["code"] })).unwrap();
        call::<()>(&p, "sync_join_finish", json!({})).unwrap();
        assert_eq!((state(&w), state(&p)), (json!("on"), json!("on")), "used by default when the build has a server");
        // 相手につながらなくても届く。
        save(&p, "two");
        call::<usize>(&p, "sync_pull", json!({})).unwrap();
        pc.state::<AppState>().engine().unwrap().stop();
        call::<usize>(&w, "sync_pull", json!({})).unwrap();
        assert_eq!(call::<Vec<Value>>(&w, "list_items", json!({})).unwrap().len(), 2);
        // やめると、クラウドを通して相手にも伝わる。
        call::<()>(&w, "sync_mailbox", json!({ "on": false })).unwrap();
        call::<usize>(&p, "sync_pull", json!({})).unwrap();
        assert_eq!((state(&w), state(&p)), (json!("off"), json!("off")));
        mac.state::<AppState>().engine().unwrap().stop();
        *sync::TEST_MAILBOX.lock().unwrap() = None;
        rt.shutdown_background();
        let _ = std::fs::remove_dir_all(root);
    }

    /// どの端末でも単独で開ける同期: 足す → 同期 → 外す、を画面のコマンドで通す。
    #[test]
    fn devices_sync_and_open_alone_through_the_ui_commands() {
        if PlatformKeys::new().is_err() {
            eprintln!("the hardware key store is not available here; skipping");
            return;
        }
        let root = std::env::temp_dir().join(format!("nohack-desktop-sync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let (mac, w) = device(&root.join("mac"));
        let (pc, p) = device(&root.join("pc"));
        let form = |title: &str, password: &str| json!({ "title": title, "username": "u", "url": format!("https://{title}.example"), "password": password, "notes": "" });
        let titles = |w: &WebviewWindow<MockRuntime>| -> Vec<String> {
            let mut t: Vec<String> = call::<Vec<Value>>(w, "list_items", json!({})).unwrap().iter().map(|i| i["title"].as_str().unwrap().to_owned()).collect();
            t.sort();
            t
        };
        call::<Value>(&w, "create_vault", json!({})).unwrap();
        call::<()>(&w, "save_item", json!({ "id": null, "form": form("one", "pw-one") })).unwrap();
        assert_eq!(call::<Value>(&w, "sync_status", json!({})).unwrap()["state"], "off");

        // 足す。6 桁が両方の画面で同じになり、違うコードでは進まない。
        let offer: Value = call(&w, "sync_invite", json!({})).unwrap();
        assert!(call::<Value>(&p, "sync_join_start", json!({ "code": "nhs1-00" })).is_err());
        let seen: Value = call(&p, "sync_join_start", json!({ "code": offer["code"] })).unwrap();
        let invite = call::<Value>(&w, "sync_status", json!({})).unwrap()["invite"].clone();
        assert_eq!((invite["state"].as_str(), &invite["code"]), (Some("check"), &seen["code"]));
        assert!(call::<()>(&w, "sync_invite_confirm", json!({ "code": "x" })).is_err());
        call::<()>(&w, "sync_invite_confirm", json!({ "code": seen["code"] })).unwrap();
        call::<()>(&p, "sync_join_finish", json!({})).unwrap();
        assert_eq!(titles(&p), ["one"]);

        // それぞれ単独で開けて、変更は両方へ届く。
        call::<()>(&p, "lock", json!({})).unwrap();
        call::<()>(&p, "unlock", json!({})).unwrap();
        let id = call::<Vec<Value>>(&p, "list_items", json!({})).unwrap()[0]["id"].clone();
        assert_eq!(call::<(String, String)>(&p, "reveal_item", json!({ "id": id })).unwrap().0, "pw-one");
        call::<()>(&p, "save_item", json!({ "id": null, "form": form("two", "pw-two") })).unwrap();
        assert_eq!(call::<usize>(&w, "sync_pull", json!({})).unwrap(), 1);
        assert_eq!(titles(&w), ["one", "two"]);

        // 復旧の備えは 1 台が受け持つ。加わった端末は、勝手に作り直さない。
        let on: Value = call(&w, "sync_status", json!({})).unwrap();
        assert_eq!((on["state"].as_str(), on["recovery_here"].as_bool()), (Some("on"), Some(true)));
        // 最後の 1 つのパスキーは外せない。
        assert_eq!((on["passkeys"].as_array().unwrap().len(), on["passkeys_safe"].as_bool()), (1, Some(false)));
        assert!(call::<()>(&w, "sync_passkey_remove", json!({ "id": on["passkeys"][0]["id"] })).is_err());
        assert_eq!(call::<Value>(&p, "sync_status", json!({})).unwrap()["recovery_here"], false);
        assert_eq!(call::<String>(&p, "recovery_state", json!({})).unwrap(), "ready");
        // 加わった端末で作り直すと、受け持ちが移り、相手の古い断片は片付く。
        call::<Value>(&p, "refresh_recovery", json!({})).unwrap();
        call::<usize>(&w, "sync_pull", json!({})).unwrap();
        assert_eq!(call::<Value>(&w, "sync_status", json!({})).unwrap()["recovery_here"], false);
        assert_eq!(titles(&w), ["one", "two"]);

        // 外す。外した端末には、以後の変更が届かない。
        let peer = call::<Value>(&w, "sync_status", json!({})).unwrap()["peers"][0]["id"].clone();
        call::<Value>(&w, "sync_remove", json!({ "ids": [peer] })).unwrap();
        call::<()>(&w, "save_item", json!({ "id": null, "form": form("three", "pw") })).unwrap();
        assert!(call::<usize>(&p, "sync_pull", json!({})).is_err());
        assert_eq!(call::<Value>(&p, "sync_status", json!({})).unwrap()["state"], "removed");
        assert_eq!(titles(&p), ["one", "two"]);
        assert_eq!(call::<Value>(&w, "sync_status", json!({})).unwrap()["state"], "off");

        // 外された端末は、前の Vault をファイルとして残したまま、もう一度参加できる。
        call::<()>(&p, "sync_start_over", json!({})).unwrap();
        let kept = std::fs::read_dir(root.join("pc")).unwrap().filter(|e| e.as_ref().unwrap().file_name().to_string_lossy().starts_with("vault-old-")).count();
        assert!(kept >= 1);
        let offer: Value = call(&w, "sync_invite", json!({})).unwrap();
        let seen: Value = call(&p, "sync_join_start", json!({ "code": offer["code"] })).unwrap();
        call::<()>(&w, "sync_invite_confirm", json!({ "code": seen["code"] })).unwrap();
        call::<()>(&p, "sync_join_finish", json!({})).unwrap();
        assert_eq!(titles(&p), ["one", "three", "two"]);

        // パスキーを全て失くしても、手元の端末を正として作り直せる（鍵も新しくなる）。
        call::<Value>(&p, "sync_reset", json!({ "new_passkey": true })).unwrap();
        assert_eq!(titles(&p), ["one", "three", "two"]);
        assert_eq!(call::<Value>(&p, "sync_status", json!({})).unwrap()["state"], "off");
        for app in [&mac, &pc] {
            if let Some(engine) = app.state::<AppState>().engine() {
                engine.stop();
            }
        }
        let _ = std::fs::remove_dir_all(&root);
        // サーバーの住所はアプリ全体で 1 つなので、同じテストの中で続けて確かめる。
        sync_through_the_cloud(&root.with_extension("cloud"));
    }

    /// 利用者のクラウドに見立てたフォルダ（提供元から中身が見える種類）。
    pub struct FolderStore(pub std::path::PathBuf);

    impl ShareStore for FolderStore {
        fn label(&self) -> &str {
            "Google アカウント"
        }
        fn provider(&self) -> placement::Provider {
            placement::Provider::Google
        }
        fn is_available(&self) -> bool {
            self.0.is_dir()
        }
        fn put(&self, vault_id: &str, slot: u8, share: &str) -> Result<(), placement::StoreError> {
            std::fs::write(self.0.join(format!("{vault_id}-{slot}")), share).map_err(|e| placement::StoreError::Failed(e.to_string()))
        }
        fn get(&self, vault_id: &str, slot: u8) -> Result<Option<Zeroizing<String>>, placement::StoreError> {
            Ok(std::fs::read_to_string(self.0.join(format!("{vault_id}-{slot}"))).ok().map(Zeroizing::new))
        }
        fn remove(&self, vault_id: &str, slot: u8) -> Result<(), placement::StoreError> {
            let _ = std::fs::remove_file(self.0.join(format!("{vault_id}-{slot}")));
            Ok(())
        }
    }

    /// クラウドに断片を預け、端末を失い、新しい端末で復旧するまでを、本物のサーバーと通す。
    #[test]
    fn a_share_kept_in_the_cloud_restores_a_new_device() {
        use base64::Engine as _;
        use sha2::{Digest, Sha256};
        if PlatformKeys::new().is_err() {
            eprintln!("the hardware key store is not available here; skipping");
            return;
        }
        let b64 = |bytes: &[u8]| base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        let un_b64 = |v: &Value| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(v.as_str().unwrap()).unwrap();
        let root = std::env::temp_dir().join(format!("nohack-desktop-custody-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(root.join("cloud/outside")).unwrap();

        // サーバーを立てる。
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let listener = runtime.block_on(tokio::net::TcpListener::bind("127.0.0.1:0")).unwrap();
        let origin = format!("http://localhost:{}", listener.local_addr().unwrap().port());
        let db = root.join("custody.db");
        let server = Arc::new(::custody::Custody::open(Some(&db), &origin, [9; 32]).unwrap());
        runtime.spawn(::custody::http::serve(listener, ::custody::http::router(Arc::clone(&server))));
        *crate::custody::TEST_ORIGIN.lock().unwrap() = Some(origin.clone());
        let now = || std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
        let client_data = |kind: &str, challenge: &Value| serde_json::to_vec(&json!({ "type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false })).unwrap();
        let opened = |what: &str| OPENED.lock().unwrap().iter().rev().find_map(|u| u.split_once(what).map(|(_, rest)| rest.to_owned())).unwrap();

        let (_mac, w) = device(&root.join("mac"));
        assert_eq!(call::<Value>(&w, "custody_status", json!({})).unwrap()["state"], "off");
        call::<Value>(&w, "create_vault", json!({})).unwrap();
        let form = json!({ "title": "GitHub", "username": "tester", "url": "https://github.com", "password": "SECRET-PASSWORD", "notes": "" });
        call::<()>(&w, "save_item", json!({ "id": null, "form": form })).unwrap();

        // 預け始める。パスキーを登録するまでは、断片を渡さない。
        call::<()>(&w, "custody_begin", json!({})).unwrap();
        assert!(call::<Value>(&w, "custody_enable", json!({})).is_err());
        let (ceremony, options) = server.register_start(&opened("/#register="), None, now()).unwrap();
        let options = serde_json::to_value(&options).unwrap()["publicKey"].clone();
        let data = client_data("webauthn.create", &options["challenge"]);
        let (key, made) = passkey::Passkey::create("localhost", "NoHack", "NoHack", &un_b64(&options["user"]["id"]), &Sha256::digest(&data), now(), &mut OsRng).unwrap();
        let id = b64(&made.credential_id);
        let answer = json!({ "id": id, "rawId": id, "type": "public-key", "response": { "attestationObject": b64(&made.attestation_object), "clientDataJSON": b64(&data) } });
        server.register_finish(&ceremony, &serde_json::from_value(answer).unwrap(), now()).unwrap();
        let info: Value = call(&w, "custody_enable", json!({})).unwrap();
        assert_eq!((info["state"].as_str(), &info["stored_in"]), (Some("ready"), &json!(["この端末", "Google アカウント", "NoHack のクラウド"])));
        assert_eq!(call::<Value>(&w, "custody_status", json!({})).unwrap()["state"], "on");

        // 預けたあとの変更も、控えに入る。
        let form = json!({ "title": "Later", "username": "u", "url": "https://later.example", "password": "SECRET-LATER", "notes": "" });
        call::<()>(&w, "save_item", json!({ "id": null, "form": form })).unwrap();
        crate::custody::watch(&w.state::<AppState>(), &mut (None, None));
        assert_eq!(call::<Value>(&w, "custody_status", json!({})).unwrap()["state"], "on");

        // 端末を失う。新しい端末で、パスキーで本人確認をして要求する。
        let (_new, n) = device(&root.join("new"));
        call::<()>(&n, "custody_recover_begin", json!({})).unwrap();
        let asking: Value = call(&n, "custody_recover_status", json!({})).unwrap();
        assert_eq!(asking["state"], "asking");
        let public: [u8; 32] = (0..32).map(|i| u8::from_str_radix(&opened("/#recover=")[2 * i..2 * i + 2], 16).unwrap()).collect::<Vec<_>>().try_into().unwrap();
        assert_eq!(asking["code"], custody_client::check_code(&public));
        let (ceremony, options) = server.sign_in_start(now()).unwrap();
        let data = client_data("webauthn.get", &serde_json::to_value(&options).unwrap()["publicKey"]["challenge"]);
        let made = key.assert(&Sha256::digest(&data)).unwrap();
        let id = b64(&made.credential_id);
        let answer = json!({ "id": id, "rawId": id, "type": "public-key", "response": {
            "authenticatorData": b64(&made.authenticator_data), "clientDataJSON": b64(&data), "signature": b64(&made.signature), "userHandle": b64(&made.user_handle) } });
        let session = server.sign_in_finish(&ceremony, &serde_json::from_value(answer).unwrap(), now()).unwrap();
        server.request_recovery(&session, public, now()).unwrap();
        assert_eq!(call::<Value>(&n, "custody_recover_status", json!({})).unwrap()["state"], "waiting");
        assert!(call::<Value>(&n, "custody_recover_finish", json!({})).is_err());

        // 前の端末からは、要求が見える。
        crate::custody::watch(&w.state::<AppState>(), &mut (None, None));
        assert_eq!(call::<Value>(&w, "custody_status", json!({})).unwrap()["pending"].as_array().unwrap().len(), 1);

        // 72 時間たったことにする。
        rusqlite::Connection::open(&db).unwrap().execute("UPDATE requests SET release_at = requested_at", []).unwrap();
        assert_eq!(call::<Value>(&n, "custody_recover_status", json!({})).unwrap()["state"], "ready");
        // 外側の鍵の付いた断片が手元になければ、クラウドの計算結果があっても開けない。
        std::fs::rename(root.join("cloud/outside"), root.join("cloud/away")).unwrap();
        assert!(call::<Value>(&n, "custody_recover_finish", json!({})).is_err());
        std::fs::rename(root.join("cloud/away"), root.join("cloud/outside")).unwrap();
        call::<Value>(&n, "custody_recover_finish", json!({})).unwrap();
        let mut found: Vec<(String, String)> = call::<Vec<Value>>(&n, "list_items", json!({}))
            .unwrap()
            .iter()
            .map(|i| (i["title"].as_str().unwrap().to_owned(), call::<(String, String)>(&n, "reveal_item", json!({ "id": i["id"] })).unwrap().0))
            .collect();
        found.sort();
        assert_eq!(found, [("GitHub".into(), "SECRET-PASSWORD".into()), ("Later".into(), "SECRET-LATER".into())]);

        // クラウドのファイルを全て調べても、断片・外側の鍵・題名・パスワードは平文では出てこない。
        let mut stolen = std::fs::read(&db).unwrap();
        stolen.extend(std::fs::read(root.join("custody.db-wal")).unwrap_or_default());
        for secret in ["SECRET-PASSWORD", "SECRET-LATER", "GitHub", "nhr1-", "nho1-"] {
            assert!(!stolen.windows(secret.len()).any(|w| w == secret.as_bytes()), "{secret}");
        }

        // やめると、クラウドの分は消える。
        let info: Value = call(&w, "custody_disable", json!({})).unwrap();
        assert!(!info["stored_in"].to_string().contains("NoHack"));
        assert_eq!(rusqlite::Connection::open(&db).unwrap().query_row("SELECT COUNT(*) FROM accounts", [], |r| r.get::<_, i64>(0)).unwrap(), 0);
        *crate::custody::TEST_ORIGIN.lock().unwrap() = None;
        drop(runtime);
        let _ = std::fs::remove_dir_all(&root);
    }
}
