//! 端末間の同期（どの端末でも単独で開ける方式）を、デスクトップの Vault につなぐ。
//!
//! 通信と名簿は `device-sync` が受け持つ。ここでは、Vault の貸し出し、本人確認、復旧断片の
//! 預け直し、画面に出す状態を扱う。鍵を分けて持つ方式（`shared`）とは同時に使わない。

use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use device_sync::{Engine, Group, InviteView, Join, MailboxState, Notice, PasskeyPrompt, PasskeyView, Peer, Shared, SyncError};
use hardware_security::PlatformKeys;
use i18n::tr;
use recovery_engine::placement::{self, ShareStore};
use serde::Serialize;
use tauri::State;
use vault_core::Vault;
use zeroize::Zeroizing;

use crate::{link, platform, provider, AppState, DeviceVault, Inner, PairingOffer, RecoveryInfo};

/// 端末の署名鍵の種の保存先の名前（端末のハードウェア鍵で封印して置く）。
const SEED: &str = "devicesyncseed";
/// 知らせがなくても取り込む間隔。
const EVERY: Duration = Duration::from_secs(30);

/// 同期の仕組みに Vault を貸し出す。施錠中も、暗号化済みの項目を相手に渡せる。
pub struct Lender(Arc<Mutex<Inner>>);

impl Shared<PlatformKeys> for Lender {
    fn with<R>(&self, f: impl FnOnce(&mut DeviceVault, &mut Group) -> R) -> Option<R> {
        // 同期は利用者の操作に数えない（自動ロックを延ばさない）。
        let mut inner = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let Inner { vault, group, .. } = &mut *inner;
        Some(f(vault.as_mut()?, group.as_mut()?))
    }
}

pub type DesktopEngine = Engine<PlatformKeys, Lender>;

fn failure(e: SyncError) -> String {
    match e {
        SyncError::Locked => "locked".into(),
        SyncError::NotFound => tr!("コードの形式が正しくありません。もう一度コピーして貼り付けてください。", "That code isn't valid. Copy and paste it again.").into(),
        SyncError::Unreachable(_) => tr!(
            "相手の端末に接続できませんでした。2 台を同じ Wi-Fi につなぎ、相手の端末で NoHack を開いたまま、もう一度お試しください。",
            "Couldn't reach the other device. Put both devices on the same Wi-Fi, keep NoHack open there, and try again."
        )
        .into(),
        SyncError::NotAMember => tr!(
            "このコードは使えません。相手の端末でコードを出し直してください。",
            "This code can't be used. Show a new code on the other device."
        )
        .into(),
        SyncError::NotReady => tr!("時間内に確認が終わりませんでした。最初からやり直してください。", "Verification wasn't finished in time. Please start over.").into(),
        SyncError::Forked => tr!(
            "端末の一覧が 2 通りに分かれています。同期を止めました。",
            "Your devices disagree about the device list, so syncing has stopped."
        )
        .into(),
        SyncError::Hardware => platform::key_store_unavailable(),
        SyncError::InvalidRoster => tr!("この端末は加えられません（既に加わっているか、上限の 16 台に達しています）。", "This device can't be added. It's already in the list, or you've reached the limit of 16.").into(),
        SyncError::PasskeyCanceled => tr!("パスキーの確認が終わらなかったので、何も変えていません。", "The passkey check wasn't finished, so nothing was changed.").into(),
        SyncError::PasskeyUnavailable if !device_sync::passkeys_ready() => tr!(
            "この版の NoHack では、まだパスキーを使えないので、端末の一覧を変えられません。",
            "This version of NoHack can't use passkeys yet, so the device list can't be changed."
        )
        .into(),
        SyncError::PasskeyUnavailable => tr!(
            "パスキーを使えませんでした。登録済みのパスキーか確かめて、もう一度お試しください。",
            "Couldn't use the passkey. Check that it's one you registered, then try again."
        )
        .into(),
        SyncError::Outdated => tr!(
            "確認している間に、端末の一覧が変わりました。一覧を見直して、もう一度お試しください。",
            "Your device list changed in the meantime. Check the list, then try again."
        )
        .into(),
        SyncError::MailboxUnreachable => tr!(
            "NoHack のクラウドにつながりませんでした。インターネットの接続を確かめて、もう一度お試しください。",
            "Couldn't reach the NoHack cloud. Check your internet connection, then try again."
        )
        .into(),
        SyncError::MailboxFull => tr!(
            "NoHack のクラウドの置き場所が一杯です。復旧の設定で鍵を作り直すと、空の置き場所に移ります。",
            "Your NoHack cloud space is full. Make new keys in the recovery settings to move to an empty one."
        )
        .into(),
        _ => tr!("処理に失敗しました。もう一度お試しください。", "Something went wrong. Please try again.").into(),
    }
}

/// OS のパスキーの画面。
#[cfg(not(test))]
fn prompt() -> impl PasskeyPrompt {
    use device_sync::{Authenticator, DevicePrompt, PasskeyProof, RP_ID};

    fn failure(e: os_passkey::Error) -> SyncError {
        match e {
            os_passkey::Error::Cancelled => SyncError::PasskeyCanceled,
            os_passkey::Error::Unavailable => SyncError::PasskeyUnavailable,
        }
    }

    struct Os;
    impl Authenticator for Os {
        fn make(&self, user_id: &[u8], challenge: &[u8], existing: &[&[u8]]) -> Result<Vec<u8>, SyncError> {
            os_passkey::create(&os_passkey::NewPasskey { rp_id: RP_ID, name: "NoHack", user_id, challenge, existing: existing.to_vec() }).map_err(failure)
        }

        fn ask(&self, challenge: &[u8], allowed: &[&[u8]]) -> Result<PasskeyProof, SyncError> {
            let s = os_passkey::sign(RP_ID, challenge, allowed).map_err(failure)?;
            Ok(PasskeyProof { credential_id: s.credential_id, authenticator_data: s.authenticator_data, client_data: s.client_data, signature: s.signature })
        }
    }
    DevicePrompt(Os)
}

/// テストでは、同じ利用者のパスキーを、どの端末でも使う。
#[cfg(test)]
fn prompt() -> impl PasskeyPrompt {
    use protocol::passkey::software::SoftwarePasskey;
    static OWNER: std::sync::OnceLock<SoftwarePasskey> = std::sync::OnceLock::new();
    OWNER.get_or_init(|| SoftwarePasskey::new(&mut rand_core::OsRng)).clone()
}

/// 郵便受けのサーバーの住所。設定のないビルドでは使わない。IP アドレスを隠す中継ができるまで、配布版には入れない。
fn mailbox_origin() -> Option<String> {
    #[cfg(test)]
    if let Some(origin) = TEST_MAILBOX.lock().unwrap().clone() {
        return Some(origin);
    }
    crate::setting("NOHACK_MAILBOX_URL", option_env!("NOHACK_MAILBOX_URL"))
}

#[cfg(test)]
pub static TEST_MAILBOX: Mutex<Option<String>> = Mutex::new(None);

fn receive_reason() -> &'static str {
    tr!("別の端末で作り直された鍵を受け取る", "receive the new keys made on your other device")
}

fn seed(state: &AppState) -> Result<Option<[u8; 32]>, String> {
    let stored = crate::device_store(state)?.get(SEED, 0).map_err(|_| platform::key_store_unavailable())?;
    Ok(stored.and_then(|text| device_sync::parse_seed(&text)))
}

fn new_seed(state: &AppState) -> Result<Zeroizing<[u8; 32]>, String> {
    let (seed, text) = device_sync::new_seed();
    crate::device_store(state)?.put(SEED, 0, &text).map_err(|_| platform::key_store_unavailable())?;
    Ok(seed)
}

fn guard_mode(state: &AppState) -> Result<(), String> {
    if state.shared().is_some() {
        return Err(tr!("鍵を分けて持つモードでは、この同期は使いません。", "This kind of syncing isn't used in split-key mode.").into());
    }
    Ok(())
}

/// 新しいパスキーで同期を始める・やり直す前の本人確認（登録済みのパスキーを使うときは、それが本人確認を兼ねる）。
fn verify_user(state: &AppState, reason: &str) -> Result<(), String> {
    let mut vault = Vault::open(&state.vault_path, provider()?).map_err(crate::message)?;
    vault.unlock(reason).map_err(crate::message)?;
    vault.lock();
    Ok(())
}

impl AppState {
    pub fn engine(&self) -> Option<Arc<DesktopEngine>> {
        self.sync.lock().unwrap_or_else(|e| e.into_inner()).clone()
    }

    /// ほかの端末と同期しているか（相手が 1 台以上いるか）。
    pub fn has_peers(&self) -> bool {
        self.inner.lock().unwrap_or_else(|e| e.into_inner()).group.as_ref().is_some_and(|g| !g.peers().is_empty())
    }
}

fn start_engine(state: &AppState, seed: &[u8; 32]) -> Result<Arc<DesktopEngine>, String> {
    let mut slot = state.sync.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(engine) = slot.as_ref() {
        return Ok(Arc::clone(engine));
    }
    let dir = state.vault_path.parent().ok_or(tr!("データ置き場が見つかりません。", "Couldn't find the data folder."))?;
    let engine = Arc::new(Engine::start(Arc::new(Lender(Arc::clone(&state.inner))), seed, state.connectivity, device_sync::mailbox(mailbox_origin().as_deref(), receive_reason()), dir).map_err(failure)?);
    *slot = Some(Arc::clone(&engine));
    Ok(engine)
}

fn stop_engine(state: &AppState) {
    let engine = state.sync.lock().unwrap_or_else(|e| e.into_inner()).take();
    if let Some(engine) = engine {
        engine.stop();
    }
}

/// 解錠のあと: 同期を使っていれば再開する。
pub fn resume(state: &AppState) {
    let started = (|| -> Result<(), String> {
        let Some(seed) = seed(state)? else { return Ok(()) };
        {
            let mut inner = state.inner.lock().unwrap_or_else(|e| e.into_inner());
            let Inner { vault, group, .. } = &mut *inner;
            let Some(vault) = vault.as_ref() else { return Ok(()) };
            match group {
                Some(group) => group.unlocked(vault).map_err(failure)?,
                None => *group = device_sync::load_group(vault, &seed).map_err(failure)?,
            }
            if group.is_none() {
                return Ok(());
            }
        }
        start_engine(state, &seed).map(|_| ())
    })();
    if let Err(e) = started {
        eprintln!("device sync is unavailable: {e}");
    }
}

/// 復旧・復元で鍵が全て変わったあと。前の名簿は使えないので、この端末だけの状態に戻す。
pub fn forget(state: &AppState) {
    stop_engine(state);
    let mut inner = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    inner.group = None;
    if let Some(vault) = inner.vault.as_ref() {
        let _ = Group::forget(vault.store());
    }
}

/// 鍵を全て作り直す。`None` なら同期を使っていない（呼び出し側が、復旧鍵だけを作り直す）。
pub fn rekey(state: &AppState) -> Option<Result<Vec<Zeroizing<String>>, String>> {
    state.inner.lock().unwrap_or_else(|e| e.into_inner()).group.as_ref()?;
    let engine = state.engine()?;
    Some(engine.renew(&[], &prompt()).map(|r| r.shares).map_err(failure))
}

/// 項目や名簿が変わったことを、ほかの端末に知らせる（裏で）。
pub fn announce(state: &AppState) {
    if let Some(engine) = state.engine().filter(|_| state.has_peers()) {
        std::thread::spawn(move || engine.announce());
    }
}

/// 別の端末が鍵を作り直した。この端末の預けた復旧断片はもう使えないので片付ける。
/// クラウドの分は、作り直した端末が同じ場所へ書いた新しいものかもしれないので触らない。
fn drop_stale_shares(state: &AppState) {
    let vault_id = state.inner.lock().unwrap_or_else(|e| e.into_inner()).vault.as_ref().map(|v| v.vault_id().to_owned());
    let Some(vault_id) = vault_id else { return };
    if let Ok(device) = crate::device_store(state) {
        let phone = state.link().map(|link| link.phone_store());
        let mut stores: Vec<&dyn ShareStore> = vec![&device];
        stores.extend(phone.iter().map(|p| p as &dyn ShareStore));
        placement::clear(&vault_id, &stores);
    }
    if let Some(dir) = state.vault_path.parent() {
        let _ = std::fs::remove_file(dir.join(crate::PLACED_FILE));
        recovery_engine::kit::clear_pending(dir);
    }
    crate::custody::superseded(state);
}

/// 郵便受けを使うかが変わったら、つなぎ方を変えるために始め直す。
fn restart_if_needed(state: &AppState, engine: &DesktopEngine) -> Result<(), String> {
    if engine.needs_restart() {
        if let Some(seed) = seed(state)? {
            stop_engine(state);
            start_engine(state, &seed)?;
        }
    }
    Ok(())
}

/// 全ての相手から取り込む。取り込んだ件数を返す。
pub fn pull(state: &AppState) -> Result<usize, String> {
    let Some(engine) = state.engine() else { return Ok(0) };
    let report = engine.sync_all(receive_reason()).map_err(failure)?;
    if let Some(e) = &report.mailbox {
        eprintln!("device sync: {e}");
    }
    restart_if_needed(state, &engine)?;
    if report.rekeyed {
        drop_stale_shares(state);
    }
    if report.imported > 0 || report.rekeyed {
        state.items_rev.fetch_add(1, Ordering::SeqCst);
        crate::backup_now(state);
    }
    Ok(report.imported)
}

/// 見回り。知らせが届いたらすぐ、届かなくても一定の間隔で取り込む。`last` は前に取り込んだ時刻。
pub fn watch(state: &AppState, last: &mut Option<Instant>) {
    let ready = {
        let inner = state.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.vault.as_ref().is_some_and(DeviceVault::is_unlocked)
            && inner.group.as_ref().is_some_and(|g| g.is_member() && !g.peers().is_empty())
    };
    let Some(engine) = state.engine().filter(|_| ready) else {
        std::thread::sleep(Duration::from_secs(1));
        return;
    };
    let told = engine.wait_for_changes(Duration::from_secs(1));
    if told || last.is_none_or(|at| at.elapsed() >= EVERY) {
        *last = Some(Instant::now());
        if let Err(e) = pull(state) {
            eprintln!("device sync: {e}");
        }
    }
}

#[derive(Serialize)]
pub struct InviteStatus {
    /// "waiting" | "check" | "confirmed" | "joined"
    state: &'static str,
    name: String,
    /// 見比べてもらう 6 桁。
    code: String,
}

#[derive(Serialize)]
pub struct SyncStatus {
    /// "off"（この端末だけ）| "on" | "removed"（外された）
    state: &'static str,
    peers: Vec<Peer>,
    invite: Option<InviteStatus>,
    notices: Vec<Notice>,
    /// 端末の一覧を変えられるパスキー。同期を始めていなければ空。
    passkeys: Vec<PasskeyView>,
    /// パスキーを 1 つ失っても困らないか。
    passkeys_safe: bool,
    /// この版でパスキーを使えるか。
    passkeys_ready: bool,
    /// 復旧の備えを、この端末が受け持っているか。
    recovery_here: bool,
    /// NoHack のクラウド（郵便受け）の様子。
    mailbox: MailboxState,
    /// クラウドか、ほかの端末が、正しくないデータを送ってきた。
    mailbox_doubt: bool,
    /// この版でクラウドを使えるか。
    mailbox_ready: bool,
}

/// 画面が定期的に呼ぶ。「操作」には数えない。
#[tauri::command(async)]
pub fn sync_status(state: State<'_, AppState>) -> SyncStatus {
    let (name, notices, passkeys, passkeys_safe, (mailbox, mailbox_doubt)) = {
        let inner = state.inner.lock().unwrap_or_else(|e| e.into_inner());
        let name = match inner.group.as_ref() {
            None => "off",
            Some(g) if !g.is_member() => "removed",
            Some(g) if g.peers().is_empty() => "off",
            Some(_) => "on",
        };
        let group = inner.group.as_ref();
        let passkeys = group.map(device_sync::passkeys).unwrap_or_default();
        let mailbox = inner.vault.as_ref().zip(group).map_or((MailboxState::Off, false), |(v, g)| device_sync::mailbox_state(v, g));
        (name, group.map(device_sync::notices).unwrap_or_default(), passkeys, group.is_none_or(Group::passkeys_are_safe), mailbox)
    };
    let engine = state.engine();
    let invite = engine.as_ref().and_then(|e| e.invite_view()).map(|view| {
        let made = |state, name: String, code: String| InviteStatus { state, name, code };
        match view {
            InviteView::Waiting => made("waiting", String::new(), String::new()),
            InviteView::Check { name, code } => made("check", name, code),
            InviteView::Confirmed { name } => made("confirmed", name, String::new()),
            InviteView::Joined { name, .. } => made("joined", name, String::new()),
        }
    });
    let peers = if name == "on" { engine.map(|e| e.peers()).unwrap_or_default() } else { Vec::new() };
    SyncStatus { state: name, peers, invite, notices, passkeys, passkeys_safe, passkeys_ready: cfg!(test) || device_sync::passkeys_ready(), recovery_here: crate::placed_summary(&state).is_some(), mailbox, mailbox_doubt, mailbox_ready: mailbox_origin().is_some() }
}

/// 端末を足すためのコードを出す。初めてなら、先にパスキーを作ってもらう。
#[tauri::command(async)]
pub fn sync_invite(state: State<'_, AppState>) -> Result<PairingOffer, String> {
    drop(state.lock());
    guard_mode(&state)?;
    if !state.user_present() {
        return Err("locked".into());
    }
    let seed = match seed(&state)? {
        Some(seed) => Zeroizing::new(seed),
        None => new_seed(&state)?,
    };
    if state.lock().group.is_none() {
        verify_user(&state, tr!("端末間の同期を始める", "start syncing across devices"))?;
        start_over_with(&state, &seed, None, false)?;
    }
    let code = start_engine(&state, &seed)?.start_invite();
    Ok(PairingOffer { qr_svg: link::qr_svg(&code), code })
}

/// この端末を 1 台目として、名簿を作る。`passkeys` がなければ、新しいパスキーを作ってもらう。
/// `renew` なら鍵も作り直し、新しい復旧断片を返す。利用者を待つ間は、Vault も前の名簿もそのまま。
fn start_over_with(state: &AppState, seed: &[u8; 32], passkeys: Option<Vec<device_sync::Passkey>>, renew: bool) -> Result<Vec<Zeroizing<String>>, String> {
    let prompt = prompt();
    let passkeys = match passkeys {
        Some(passkeys) => passkeys,
        None => vec![prompt.create(&[]).map_err(failure)?],
    };
    let draft = {
        let inner = state.lock();
        // 初めてなら、使えるビルドでは標準で使う。やり直すときは、前の選び方を引き継ぐ。
        let mailbox = mailbox_origin().is_some() && inner.group.as_ref().is_none_or(Group::uses_mailbox);
        device_sync::draft_first(inner.vault.as_ref().ok_or("locked")?, seed, passkeys, renew, mailbox).map_err(failure)?
    };
    let first = draft.authorize(&prompt).map_err(failure)?;
    stop_engine(state);
    let mut inner = state.lock();
    let Inner { vault, group, .. } = &mut *inner;
    let vault = vault.as_mut().ok_or("locked")?;
    let (fresh, renewed) = device_sync::create_group(vault, seed, &crate::approver::computer_name(), first).map_err(failure)?;
    *group = Some(fresh);
    Ok(renewed.map(|r| r.shares).unwrap_or_default())
}

/// 6 桁が相手の画面と同じだと、利用者が確かめた。パスキーで承認してもらってから、鍵を渡す。
#[tauri::command(async, rename_all = "snake_case")]
pub fn sync_invite_confirm(state: State<'_, AppState>, code: String) -> Result<(), String> {
    drop(state.lock());
    let engine = state.engine().ok_or("locked")?;
    if engine.confirm_invite(&code, &prompt()).map_err(failure)? {
        Ok(())
    } else {
        Err(failure(SyncError::NotAMember))
    }
}

#[tauri::command(async)]
pub fn sync_invite_cancel(state: State<'_, AppState>) {
    if let Some(engine) = state.engine() {
        engine.cancel_invite();
    }
}

/// 端末を外し、鍵を全て作り直して、復旧断片を預け直す。パスキーを求める。
#[tauri::command(async, rename_all = "snake_case")]
pub fn sync_remove(state: State<'_, AppState>, ids: Vec<String>) -> Result<RecoveryInfo, String> {
    drop(state.lock());
    let engine = state.engine().ok_or("locked")?;
    // 相手の新しい変更を、先に取り込んでおく。つながらなくても続ける（失くした端末のことが多い）。
    let _ = pull(&state);
    let renewed = engine.renew(&ids, &prompt()).map_err(failure)?;
    if !renewed.skipped.is_empty() {
        eprintln!("{} items could not be moved to the new keys", renewed.skipped.len());
    }
    let vault_id = crate::with_vault(&state, |v| Ok(v.vault_id().to_owned()))?;
    let info = crate::place_shares(&state, &vault_id, renewed.shares)?;
    crate::backup_now(&state);
    Ok(info)
}

/// パスキーを足す。
#[tauri::command(async)]
pub fn sync_passkey_add(state: State<'_, AppState>) -> Result<(), String> {
    drop(state.lock());
    state.engine().ok_or("locked")?.add_passkey(&prompt()).map_err(failure)?;
    announce(&state);
    Ok(())
}

/// パスキーを外す。最後の 1 つは外せない。
#[tauri::command(async, rename_all = "snake_case")]
pub fn sync_passkey_remove(state: State<'_, AppState>, id: String) -> Result<(), String> {
    drop(state.lock());
    state.engine().ok_or("locked")?.remove_passkey(&id, &prompt()).map_err(failure)?;
    announce(&state);
    Ok(())
}

/// NoHack のクラウドを使うか・やめるか。パスキーを求める。
#[tauri::command(async, rename_all = "snake_case")]
pub fn sync_mailbox(state: State<'_, AppState>, on: bool) -> Result<(), String> {
    drop(state.lock());
    let engine = state.engine().ok_or("locked")?;
    if on && mailbox_origin().is_none() {
        return Err(failure(SyncError::MailboxUnreachable));
    }
    engine.use_mailbox(on, &prompt()).map_err(failure)?;
    // つなぎ方を変える前に、ほかの端末に知らせる。
    engine.announce();
    restart_if_needed(&state, &engine)?;
    announce(&state);
    Ok(())
}

/// 「ほかの端末が端末を足した・外した」という知らせを、利用者が確かめた。
#[tauri::command(async)]
pub fn sync_notices_seen(state: State<'_, AppState>) -> Result<(), String> {
    let mut inner = state.lock();
    let Inner { vault, group, .. } = &mut *inner;
    match (vault.as_ref(), group.as_mut()) {
        (Some(vault), Some(group)) => group.clear_notices(vault.store()).and_then(|()| group.clear_mailbox_doubt(vault.store())).map_err(failure),
        _ => Ok(()),
    }
}

/// 今すぐ取り込む。
#[tauri::command(async)]
pub fn sync_pull(state: State<'_, AppState>) -> Result<usize, String> {
    drop(state.lock());
    pull(&state)
}

#[derive(Serialize)]
pub struct JoinView {
    name: String,
    code: String,
}

/// 新しい端末の側: 相手のコードで参加を始め、見比べる 6 桁を返す。
#[tauri::command(async, rename_all = "snake_case")]
pub fn sync_join_start(state: State<'_, AppState>, code: String) -> Result<JoinView, String> {
    drop(state.lock());
    guard_mode(&state)?;
    if DeviceVault::exists(&state.vault_path) {
        return Err(tr!("この {device} には既に Vault があります。", "This {device} already has a vault.", device = platform::DEVICE));
    }
    if !device_sync::is_invite_code(&code) {
        return Err(failure(SyncError::NotFound));
    }
    let seed = new_seed(&state)?;
    let join = Join::start(&provider()?, state.protection, &code, &seed, &crate::approver::computer_name(), state.connectivity).map_err(failure)?;
    let view = JoinView { name: join.inviter_name.clone(), code: join.check.clone() };
    *state.joining.lock().unwrap_or_else(|e| e.into_inner()) = Some(join);
    Ok(view)
}

/// 新しい端末の側: 6 桁を確かめた。相手の確認を待って Vault を作り、項目を取り込む。
#[tauri::command(async)]
pub fn sync_join_finish(state: State<'_, AppState>) -> Result<(), String> {
    let join = state.joining.lock().unwrap_or_else(|e| e.into_inner()).take().ok_or_else(|| failure(SyncError::NotReady))?;
    let seed = seed(&state)?.ok_or_else(|| failure(SyncError::NotReady))?;
    let reason = tr!("この端末で Vault を使えるようにする", "set up your vault on this device");
    let (vault, group) = join.finish(&state.vault_path, provider()?, reason).map_err(failure)?;
    {
        let mut inner = state.lock();
        inner.vault = Some(vault);
        inner.group = Some(group);
    }
    start_engine(&state, &seed)?;
    // 取り込めなくても、参加は済んでいる。見回りが続ける。
    if let Err(e) = pull(&state) {
        eprintln!("the first sync failed: {e}");
    }
    Ok(())
}

#[tauri::command(async)]
pub fn sync_join_cancel(state: State<'_, AppState>) {
    *state.joining.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// 名簿が分かれたとき、別の端末に勝手に外されたとき: この端末を正しいものとして、名簿と鍵を作り直す。ほかの端末は足し直す。
/// `new_passkey` は、登録済みのパスキーを全て失ったとき。新しいパスキーでやり直す。
#[tauri::command(async, rename_all = "snake_case")]
pub fn sync_reset(state: State<'_, AppState>, new_passkey: bool) -> Result<RecoveryInfo, String> {
    drop(state.lock());
    if !state.user_present() {
        return Err("locked".into());
    }
    verify_user(&state, tr!("端末の一覧と鍵を作り直す", "reset your device list and keys"))?;
    let seed = seed(&state)?.ok_or("locked")?;
    let passkeys = state.lock().group.as_ref().filter(|_| !new_passkey).map(|g| g.passkeys().to_vec());
    let shares = start_over_with(&state, &seed, passkeys, true);
    // 失敗しても、前の名簿で続ける。
    start_engine(&state, &seed)?;
    let shares = shares?;
    let vault_id = crate::with_vault(&state, |v| Ok(v.vault_id().to_owned()))?;
    let info = crate::place_shares(&state, &vault_id, shares)?;
    crate::backup_now(&state);
    Ok(info)
}

/// 外された端末・名簿が分かれた端末で、最初の画面からやり直す（もう一度参加できるようにする）。
/// 今の Vault は消さずに、別の名前のファイルにして残す。
#[tauri::command(async)]
pub fn sync_start_over(state: State<'_, AppState>) -> Result<(), String> {
    {
        let inner = state.lock();
        if !inner.group.as_ref().is_some_and(|g| g.is_forked() || !g.is_member()) {
            return Err(tr!("この端末は同期を続けられます。やり直す必要はありません。", "This device can keep syncing. There's no need to start over.").into());
        }
    }
    verify_user(&state, tr!("この端末の設定をやり直す", "start over on this device"))?;
    stop_engine(&state);
    crate::lock_now(&state);
    let mut inner = state.lock();
    (inner.vault, inner.group) = (None, None);
    let at = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let failed = |_| tr!("Vault のファイルを移せませんでした。", "Couldn't move the vault file.").to_string();
    let path = &state.vault_path;
    // 本体を先に移すと、残りが別の Vault のものと取り違えられる。付属のファイルから移す。
    for suffix in ["-wal", "-shm", ""] {
        let from = std::path::PathBuf::from(format!("{}{suffix}", path.display()));
        if from.exists() {
            std::fs::rename(&from, format!("{}{suffix}", path.with_file_name(format!("vault-old-{at}.db")).display())).map_err(failed)?;
        }
    }
    if let Some(dir) = path.parent() {
        let _ = std::fs::remove_file(dir.join(crate::PLACED_FILE));
        recovery_engine::kit::clear_pending(dir);
    }
    Ok(())
}
