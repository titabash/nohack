//! 復旧断片 1 個を、NoHack のクラウドに預ける（希望者だけ）。
//!
//! クラウドに渡るのは、断片 1 個・復旧の包み・外側の鍵で包んだ控えだけ。外側の鍵は、残りの断片に
//! 添えて、この端末と、クラウド以外の置き場所（登録した端末、iCloud キーチェーンなど）に置く。
//! クラウドの中身を全て盗まれても、クラウドごと乗っ取られても、中身は開けない
//! （`docs/sync-and-custody.md`）。

use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use custody_client::{Client, Error, Pending, Recovery, Refusal, Released};
use i18n::tr;
use rand_core::OsRng;
use recovery_engine::assisted::{split_outer, with_outer, OuterKey};
use recovery_engine::placement::ShareStore;
use serde::{Deserialize, Serialize};
use tauri::State;
use vault_core::Vault;
use zeroize::Zeroizing;

use crate::{platform, provider, AppState, DeviceVault, RecoveryInfo};

const CONFIG: &str = "custody.json";
/// 端末の署名鍵の種と、復旧する端末の鍵の種（どちらも端末のハードウェア鍵で封印して置く）。
const SEED: &str = "custodyseed";
const RECOVERY_SEED: &str = "custodyrecovery";
/// 控えの送り直しの間隔（続けて変えたときに、何度も送らない）と、様子を見る間隔。
const UPLOAD_AFTER: Duration = Duration::from_secs(20);
const LOOK_EVERY: Duration = Duration::from_secs(30 * 60);

/// 控えを送り直す必要がある。
static DIRTY: AtomicBool = AtomicBool::new(false);
/// 直近に見えた、進行中の復旧の要求。
static PENDING: Mutex<Vec<Pending>> = Mutex::new(Vec::new());
/// 直近の通信が失敗した。
static FAILED: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
pub static TEST_ORIGIN: Mutex<Option<String>> = Mutex::new(None);

/// クラウドの住所。設定のないビルドでは、この機能を出さない。
fn origin() -> Option<String> {
    #[cfg(test)]
    if let Some(origin) = TEST_ORIGIN.lock().unwrap().clone() {
        return Some(origin);
    }
    crate::setting("NOHACK_CUSTODY_URL", option_env!("NOHACK_CUSTODY_URL")).map(|o| o.trim_end_matches('/').to_owned()).filter(|o| custody_client::valid_origin(o))
}

/// 預け先の記録。秘密は含まない。
#[derive(Clone, Serialize, Deserialize)]
struct Config {
    account: String,
    /// 預けた断片の世代。まだ預けていなければ 0。
    #[serde(default)]
    epoch: u64,
    /// 断片ごとの検証鍵（預けた断片を今も持っているかを確かめるのに使う）。
    #[serde(default)]
    group: Vec<u8>,
    #[serde(default)]
    index: u8,
    /// 利用者がパスキーの登録まで終えて、預けることにした。
    #[serde(default)]
    active: bool,
    /// 別の端末が鍵を作り直したので、預けたものが古い。
    #[serde(default)]
    stale: bool,
}

fn config_path(state: &AppState) -> Option<PathBuf> {
    Some(state.vault_path.parent()?.join(CONFIG))
}

fn load(state: &AppState) -> Option<Config> {
    serde_json::from_slice(&std::fs::read(config_path(state)?).ok()?).ok()
}

fn save(state: &AppState, config: &Config) -> Result<(), String> {
    let failed = || tr!("設定を保存できませんでした。", "Couldn't save the settings.").to_string();
    let json = serde_json::to_vec(config).map_err(|_| failed())?;
    crate::write_private(&config_path(state).ok_or_else(failed)?, &json).map_err(|_| failed())
}

fn failure(e: Error) -> String {
    match e {
        Error::Network => tr!("NoHack のクラウドにつながりませんでした。通信を確かめて、もう一度お試しください。", "Couldn't reach the NoHack cloud. Check your connection and try again.").into(),
        Error::Refused(Refusal::Unauthorized) => tr!("NoHack のクラウドが、この端末を受け付けませんでした。端末の時計が合っているか確かめてください。", "The NoHack cloud didn't accept this device. Check that its clock is right.").into(),
        Error::MissingShare => missing_share(),
        Error::Unopened => tr!(
            "預けてあったものを開けませんでした。もう一方の置き場所の断片が古いか、クラウドのデータが正しくありません。",
            "Couldn't open what was kept in the cloud. The share in your other place may be out of date, or the cloud's data is wrong."
        )
        .into(),
        Error::TooLarge => tr!("Vault が大きすぎて、クラウドに控えを置けません。", "Your vault is too large to keep a copy in the cloud.").into(),
        _ => tr!("NoHack のクラウドで処理に失敗しました。しばらくしてからお試しください。", "The NoHack cloud couldn't do that. Please try again later.").into(),
    }
}

fn missing_share() -> String {
    tr!(
        "もう 1 つの復旧断片が見つかりません。iCloud キーチェーンを有効にするか、下のアカウントに接続してください。前に登録した端末に預けている場合は、「登録した端末から復旧」に進んでください。",
        "Your other recovery share wasn't found. Turn on iCloud Keychain or connect an account below. If it's on a device you registered, use Restore from a registered device."
    )
    .into()
}

fn stored_client(state: &AppState, config: &Config) -> Result<Client, String> {
    let origin = origin().ok_or_else(unconfigured)?;
    let seed = crate::device_store(state)?.get(SEED, 0).map_err(|_| platform::key_store_unavailable())?;
    let seed = seed.and_then(|s| device_sync::parse_seed(&s)).ok_or_else(platform::key_store_unavailable)?;
    Client::new(&origin, &config.account, &seed).map_err(failure)
}

fn unconfigured() -> String {
    tr!("このビルドでは、NoHack のクラウドが設定されていません。", "This build isn't set up to use the NoHack cloud.").into()
}

/// クラウドに預けることになっているか（預け直しのときに、断片を 1 個取り分ける）。
pub fn active(state: &AppState) -> bool {
    origin().is_some() && load(state).is_some_and(|c| c.active)
}

/// 断片を預ける前の準備。クラウドに 1 個を渡し、残りに外側の鍵を添えて返す。
///
/// クラウドに渡せなかったときは、失敗と、残りの断片を返す（呼び出し側は「備えがまだ」にする）。
pub fn deposit(state: &AppState, vault_id: &str, shares: Vec<Zeroizing<String>>) -> (Vec<Zeroizing<String>>, Result<(), String>) {
    let outer = OuterKey::generate(&mut OsRng);
    let kept = shares.iter().skip(1).map(|s| with_outer(s, &outer)).collect();
    let sent = (|| {
        let mut config = load(state).ok_or_else(unconfigured)?;
        let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let epoch = now.max(config.epoch + 1);
        let first = shares.first().ok_or_else(unconfigured)?;
        let (sealed, backup) = crate::with_vault(state, |v| Ok((v.seal_capsule(&shares, epoch, &outer, &mut OsRng)?, v.export_backup()?)))?;
        let backup = custody_client::seal_backup(&outer, vault_id, epoch, &backup, &mut OsRng).map_err(failure)?;
        let client = stored_client(state, &config)?;
        crate::off_runtime(|| client.deposit(epoch, vault_id, first, &sealed, backup)).map_err(failure)?;
        (config.epoch, config.group, config.index, config.stale) = (epoch, sealed.0, 1, false);
        DIRTY.store(false, Ordering::SeqCst);
        save(state, &config)
    })();
    FAILED.store(sent.is_err(), Ordering::SeqCst);
    (kept, sent)
}

/// 項目が変わった。
pub fn touched() {
    DIRTY.store(true, Ordering::SeqCst);
}

/// 別の端末が鍵を作り直した。預けたものは古い鍵のものになった。
pub fn superseded(state: &AppState) {
    if let Some(mut config) = load(state).filter(|c| c.active) {
        (config.active, config.stale) = (false, true);
        let _ = save(state, &config);
    }
}

fn upload(state: &AppState, config: &Config) -> Result<(), String> {
    let exported = {
        // 施錠中は送れない。解錠したあとに送る。
        let inner = state.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.vault.as_ref().and_then(|v| Some((v.vault_id().to_owned(), v.export_backup().ok()?)))
    };
    let (vault_id, bytes) = exported.ok_or("locked")?;
    let kept = crate::device_store(state)?.get(&vault_id, 0).map_err(|_| platform::key_store_unavailable())?;
    let outer = kept.and_then(|text| split_outer(&text).1).ok_or_else(missing_share)?;
    let backup = custody_client::seal_backup(&outer, &vault_id, config.epoch, &bytes, &mut OsRng).map_err(failure)?;
    stored_client(state, config)?.update_backup(config.epoch, backup).map_err(failure)
}

fn look(state: &AppState, config: &Config) -> Result<(), String> {
    let client = stored_client(state, config)?;
    let status = client.status().map_err(failure)?;
    *PENDING.lock().unwrap_or_else(|e| e.into_inner()) = status.pending;
    if status.epoch != Some(config.epoch) || !client.check_holding(&config.group, config.index).map_err(failure)? {
        return Err(tr!("預けた断片を確かめられませんでした。", "Couldn't verify the share in the cloud.").into());
    }
    Ok(())
}

/// 裏の見回り。控えを新しくし、復旧の要求が出ていないかを見る。
pub fn watch(state: &AppState, last: &mut (Option<Instant>, Option<Instant>)) {
    std::thread::sleep(Duration::from_secs(5));
    let Some(config) = load(state).filter(|c| c.active && c.epoch > 0 && origin().is_some()) else { return };
    let due = |at: Option<Instant>, every: Duration| at.is_none_or(|at| at.elapsed() >= every);
    if due(last.1, LOOK_EVERY) {
        last.1 = Some(Instant::now());
        let seen = look(state, &config);
        FAILED.store(seen.is_err(), Ordering::SeqCst);
        if let Err(e) = seen {
            eprintln!("custody: {e}");
        }
    }
    if due(last.0, UPLOAD_AFTER) && DIRTY.swap(false, Ordering::SeqCst) {
        last.0 = Some(Instant::now());
        if let Err(e) = upload(state, &config) {
            DIRTY.store(true, Ordering::SeqCst);
            if e != "locked" {
                eprintln!("custody: {e}");
            }
        }
    }
}

#[derive(Serialize)]
pub struct CustodyStatus {
    /// "unavailable" | "off" | "linking"（パスキーの登録待ち）| "on" | "failed" | "stale"
    state: &'static str,
    /// 端末の外に、もう 1 か所の置き場所があるか。なければ、先に作ってもらう。
    has_place: bool,
    pending: Vec<Pending>,
}

fn has_place(state: &AppState) -> bool {
    state.link().is_some_and(|l| l.recovery_phone().is_some()) || crate::cloud_stores(state).iter().any(|s| s.is_available())
}

/// 画面が定期的に呼ぶ。通信はしない。
#[tauri::command(async)]
pub fn custody_status(state: State<'_, AppState>) -> CustodyStatus {
    let name = match (origin(), load(&state)) {
        (None, _) => "unavailable",
        (_, None) => "off",
        (_, Some(c)) if c.stale => "stale",
        (_, Some(c)) if !c.active => "linking",
        (_, Some(c)) if c.epoch == 0 || FAILED.load(Ordering::SeqCst) => "failed",
        _ => "on",
    };
    let pending = if name == "on" || name == "failed" { PENDING.lock().unwrap_or_else(|e| e.into_inner()).clone() } else { Vec::new() };
    CustodyStatus { state: name, has_place: name != "unavailable" && has_place(&state), pending }
}

/// 預け始める（または、パスキーの画面を開き直す）。アカウントを作り、パスキーを登録する画面を開く。
#[tauri::command(async)]
pub fn custody_begin(state: State<'_, AppState>) -> Result<(), String> {
    drop(state.lock());
    if state.shared().is_some() || !state.user_present() {
        return Err("locked".into());
    }
    origin().ok_or_else(unconfigured)?;
    if !has_place(&state) {
        return Err(tr!(
            "先に、別の端末を登録するか、クラウドのアカウントに接続してください。NoHack のクラウドだけでは復旧できません（それが、クラウドを破られても開けない理由です）。",
            "First add another device or connect a cloud account. The NoHack cloud can't recover your vault on its own, which is why breaking into it isn't enough."
        )
        .into());
    }
    let config = match load(&state) {
        Some(config) => config,
        None => {
            let (_, text) = device_sync::new_seed();
            crate::device_store(&state)?.put(SEED, 0, &text).map_err(|_| platform::key_store_unavailable())?;
            let config = Config { account: custody_client::new_account(&mut OsRng), epoch: 0, group: Vec::new(), index: 0, active: false, stale: false };
            let client = stored_client(&state, &config)?;
            crate::off_runtime(|| client.create()).map_err(failure)?;
            save(&state, &config)?;
            config
        }
    };
    let client = stored_client(&state, &config)?;
    let page = crate::off_runtime(|| client.passkey_page()).map_err(failure)?;
    crate::open_in_browser(&page);
    Ok(())
}

/// パスキーの登録が済んだ。断片を作り直して、1 個をクラウドに預ける。
#[tauri::command(async)]
pub fn custody_enable(state: State<'_, AppState>) -> Result<RecoveryInfo, String> {
    drop(state.lock());
    if !state.user_present() {
        return Err("locked".into());
    }
    let mut config = load(&state).ok_or_else(unconfigured)?;
    let client = stored_client(&state, &config)?;
    let status = crate::off_runtime(|| client.status()).map_err(failure)?;
    if status.passkeys == 0 {
        return Err(tr!("パスキーがまだ登録されていません。ブラウザの画面で登録してください。", "No passkey yet. Finish adding one in your browser.").into());
    }
    // この端末だけにあるパスキーでは、端末を失うと復旧できない。
    if !status.synced_passkey {
        return Err(tr!(
            "登録したパスキーは、この端末の中だけにあります。端末を失うと使えません。もう一度ブラウザの画面を開き、スマートフォンか、同期されるパスキー（iCloud キーチェーンなど）でも登録してください。",
            "The passkey you added exists only on this device, so you'd lose it with the device. Open the page again and add one on your phone, or one that syncs (such as iCloud Keychain)."
        )
        .into());
    }
    config.active = true;
    save(&state, &config)?;
    let info = crate::replace_recovery(&state)?;
    if FAILED.load(Ordering::SeqCst) {
        return Err(failure(Error::Network));
    }
    Ok(info)
}

/// 預けるのをやめる。クラウドのものを全て消し、残りの置き場所に預け直す。
#[tauri::command(async)]
pub fn custody_disable(state: State<'_, AppState>) -> Result<RecoveryInfo, String> {
    drop(state.lock());
    if !state.user_present() {
        return Err("locked".into());
    }
    if let Some(config) = load(&state) {
        let client = stored_client(&state, &config)?;
        match crate::off_runtime(|| client.erase()) {
            // 既に Web の画面から消してある。
            Ok(()) | Err(Error::Refused(Refusal::Unauthorized)) => {}
            Err(e) => return Err(failure(e)),
        }
    }
    if let Some(path) = config_path(&state) {
        let _ = std::fs::remove_file(path);
    }
    let _ = crate::device_store(&state)?.remove(SEED, 0);
    PENDING.lock().unwrap_or_else(|e| e.into_inner()).clear();
    FAILED.store(false, Ordering::SeqCst);
    crate::replace_recovery(&state).inspect_err(|_| crate::recovery_unfinished(&state))
}

/// 身に覚えのない復旧の要求を取り消す。
#[tauri::command(async, rename_all = "snake_case")]
pub fn custody_cancel(state: State<'_, AppState>, id: String) -> Result<(), String> {
    drop(state.lock());
    let config = load(&state).ok_or_else(unconfigured)?;
    let client = stored_client(&state, &config)?;
    crate::off_runtime(|| client.cancel(&id)).map_err(failure)?;
    PENDING.lock().unwrap_or_else(|e| e.into_inner()).retain(|p| p.id != id);
    Ok(())
}

// ---- 新しい端末での復旧 ----

fn recovery_client(state: &AppState) -> Result<Option<Client>, String> {
    let Some(origin) = origin() else { return Ok(None) };
    let seed = crate::device_store(state)?.get(RECOVERY_SEED, 0).map_err(|_| platform::key_store_unavailable())?;
    let Some(seed) = seed.and_then(|s| device_sync::parse_seed(&s)) else { return Ok(None) };
    Client::recovering(&origin, &seed).map(Some).map_err(failure)
}

#[derive(Serialize)]
pub struct CustodyRecovery {
    /// "unavailable" | "none" | "asking"（Web の画面で要求する）| "waiting" | "ready" | "closed"
    state: &'static str,
    /// Web の画面で打ち込む 6 桁。
    code: String,
    /// 受け取れるようになる時刻（UNIX 秒）。
    until: Option<u64>,
}

/// 復旧を始める。この端末の鍵を作り、Web の画面を開く。待機の間、アプリを閉じてもよい。
#[tauri::command(async)]
pub fn custody_recover_begin(state: State<'_, AppState>) -> Result<(), String> {
    if state.shared().is_some() || DeviceVault::exists(&state.vault_path) {
        return Err(tr!("この {device} には既に Vault があります。", "This {device} already has a vault.", device = platform::DEVICE));
    }
    origin().ok_or_else(unconfigured)?;
    if recovery_client(&state)?.is_none() {
        let (_, text) = device_sync::new_seed();
        crate::device_store(&state)?.put(RECOVERY_SEED, 0, &text).map_err(|_| platform::key_store_unavailable())?;
    }
    if let Some(client) = recovery_client(&state)? {
        crate::open_in_browser(&client.recovery_page());
    }
    Ok(())
}

#[tauri::command(async)]
pub fn custody_recover_status(state: State<'_, AppState>) -> Result<CustodyRecovery, String> {
    if origin().is_none() {
        return Ok(CustodyRecovery { state: "unavailable", code: String::new(), until: None });
    }
    let Some(client) = recovery_client(&state)? else { return Ok(CustodyRecovery { state: "none", code: String::new(), until: None }) };
    let (name, until) = match crate::off_runtime(|| client.recovery()).map_err(failure)? {
        Recovery::NotRequested => ("asking", None),
        Recovery::Waiting { until } => ("waiting", Some(until)),
        Recovery::Released(_) => ("ready", None),
        Recovery::Closed => ("closed", None),
    };
    Ok(CustodyRecovery { state: name, code: client.check_code(), until })
}

/// やめる（または、取り消されたあとに最初からやり直す）。
#[tauri::command(async)]
pub fn custody_recover_cancel(state: State<'_, AppState>) -> Result<(), String> {
    crate::device_store(&state)?.remove(RECOVERY_SEED, 0).map_err(|_| platform::key_store_unavailable())
}

/// 待機が終わっていれば、クラウドの計算結果を受け取る。復旧を始めていなければ None。
pub fn released(state: &AppState) -> Option<Box<Released>> {
    let client = recovery_client(state).ok()??;
    match crate::off_runtime(|| client.recovery()) {
        Ok(Recovery::Released(released)) => Some(released),
        _ => None,
    }
}

/// クラウドの計算結果と手元の断片で、この端末に Vault を作る。
pub fn restore(state: &AppState, released: &Released, kept: &[Zeroizing<String>]) -> Result<(DeviceVault, Vec<Zeroizing<String>>), String> {
    let opened = released.open(kept).map_err(failure)?;
    let made = Vault::restore_from_capsule(&state.vault_path, provider()?, &opened.backup, &opened.payload, state.protection, &mut OsRng);
    let (vault, shares, skipped) = made.map_err(crate::message)?;
    if !skipped.is_empty() {
        eprintln!("{} items could not be restored", skipped.len());
    }
    let _ = crate::device_store(state)?.remove(RECOVERY_SEED, 0);
    Ok((vault, shares))
}

/// 復旧する。もう 1 つの断片は、つないであるクラウド（iCloud キーチェーンなど）から集める。
#[tauri::command(async)]
pub fn custody_recover_finish(state: State<'_, AppState>) -> Result<RecoveryInfo, String> {
    if state.shared().is_some() || DeviceVault::exists(&state.vault_path) {
        return Err(tr!("この {device} には既に Vault があります。", "This {device} already has a vault.", device = platform::DEVICE));
    }
    let released = released(&state).ok_or_else(|| tr!("まだ受け取れません。待機が終わるまでお待ちください。", "It isn't ready yet. Please wait until the waiting period ends.").to_string())?;
    let kept = crate::collect_shares(&state, &released.vault_id)?;
    let (vault, shares) = restore(&state, &released, &kept)?;
    let vault_id = released.vault_id.clone();
    state.lock().vault = Some(vault);
    let info = crate::place_shares(&state, &vault_id, shares)?;
    crate::backup_now(&state);
    Ok(info)
}
