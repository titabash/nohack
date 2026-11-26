//! デスクトップ常駐アプリ（メニューバー）。
//!
//! Vault と鍵はこのプロセス（Rust 側）だけが持つ。画面（WebView）には一覧に出す情報と、
//! 利用者が明示的に表示を求めたパスワードだけを渡す。コピーは Rust 側でクリップボードへ
//! 書き込むので、パスワードは WebView を通らない。
//!
//! 未監査。実際の認証情報に使わないこと。

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod approval;
mod bridge;

use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant};

use hardware_security::SecureEnclave;
use rand_core::{OsRng, RngCore};
use recovery_engine::RecoveryError;
use serde::{Deserialize, Serialize};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Manager, Runtime, State, WindowEvent};
use vault_core::{ItemInput, ItemSummary, KdfParams, Vault, VaultError};
use zeroize::Zeroizing;

/// 操作がないまま施錠するまでの時間。
const AUTO_LOCK: Duration = Duration::from_secs(5 * 60);
/// コピーしたパスワードをクリップボードから消すまでの時間。
const CLIPBOARD_CLEAR: Duration = Duration::from_secs(30);
/// ブラウザ拡張への入力の確認を待つ時間。過ぎたら拒否として扱う。
const APPROVAL_TIMEOUT: Duration = Duration::from_secs(30);

type DeviceVault = Vault<SecureEnclave>;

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
}

impl AppState {
    fn lock(&self) -> MutexGuard<'_, Inner> {
        // 別スレッドがパニックしても、施錠できなくなるよりは続行する。
        let mut inner = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        inner.last_activity = Instant::now();
        inner
    }
}

fn provider() -> Result<SecureEnclave, String> {
    SecureEnclave::new().map_err(|_| {
        "この Mac では Secure Enclave を使えません。ソフトウェアの鍵には切り替えません。".to_string()
    })
}

/// 画面に出す文言。内部の詳細は出さない。
fn message(e: VaultError) -> String {
    match e {
        VaultError::Locked => "locked".into(),
        VaultError::AlreadyExists => "Vault は既に作成されています。".into(),
        VaultError::NoVault => "Vault がまだありません。".into(),
        VaultError::WeakPassphrase => "パスフレーズは 8 文字以上にしてください。".into(),
        VaultError::Unlock => "パスフレーズが違うか、この Vault は別の端末のものです。".into(),
        VaultError::NotFound => "項目が見つかりません。".into(),
        VaultError::Recovery(RecoveryError::MalformedShare) => {
            "復旧断片の形式が正しくありません。書き写しの誤りがないか確かめてください。".into()
        }
        VaultError::Recovery(RecoveryError::NotEnoughShares { .. }) => {
            "復旧断片が足りません。異なる断片が 2 個必要です。".into()
        }
        VaultError::Recovery(_) => "この断片ではこの Vault を復旧できません。".into(),
        VaultError::Corrupt(what) => format!("Vault のデータを検証できません（{what}）。"),
        VaultError::Storage(_) => "データベースの読み書きに失敗しました。".into(),
        VaultError::Hardware(_) => "Secure Enclave の操作に失敗しました。".into(),
    }
}

#[derive(Serialize)]
struct Status {
    exists: bool,
    unlocked: bool,
    /// ブラウザ拡張への入力の確認待ち。あれば画面は確認を最優先で出す。
    approval: Option<approval::ApprovalView>,
}

#[derive(Deserialize)]
struct ItemForm {
    title: String,
    username: String,
    url: String,
    /// 空なら既存のパスワードを保つ（編集時）。
    password: String,
    notes: String,
}

fn with_vault<T>(state: &AppState, f: impl FnOnce(&mut DeviceVault) -> Result<T, VaultError>) -> Result<T, String> {
    let mut inner = state.lock();
    let vault = inner.vault.as_mut().ok_or_else(|| message(VaultError::Locked))?;
    f(vault).map_err(message)
}

#[tauri::command(async)]
fn status(state: State<'_, AppState>) -> Status {
    // 状態の問い合わせは「操作」に数えない（画面が定期的に呼ぶため）。
    let inner = state.inner.lock().unwrap_or_else(|e| e.into_inner());
    Status {
        exists: inner.vault.is_some() || DeviceVault::exists(&state.vault_path),
        unlocked: inner.vault.as_ref().is_some_and(DeviceVault::is_unlocked),
        approval: state.approvals.view(),
    }
}

/// 確認画面での利用者の答え。
#[tauri::command(async, rename_all = "snake_case")]
fn answer_approval(state: State<'_, AppState>, id: u64, allow: bool) {
    drop(state.lock()); // 利用者の操作として数える
    state.approvals.answer(id, allow);
}

#[tauri::command(async, rename_all = "snake_case")]
fn create_vault(state: State<'_, AppState>, passphrase: String) -> Result<Vec<String>, String> {
    let passphrase = Zeroizing::new(passphrase);
    let mut inner = state.lock();
    let (vault, shares) = Vault::create(&state.vault_path, provider()?, &passphrase, KdfParams::default(), &mut OsRng)
        .map_err(message)?;
    inner.vault = Some(vault);
    Ok(shares.iter().map(|s| s.to_string()).collect())
}

#[tauri::command(async, rename_all = "snake_case")]
fn unlock(state: State<'_, AppState>, passphrase: String) -> Result<(), String> {
    let passphrase = Zeroizing::new(passphrase);
    let mut inner = state.lock();
    if inner.vault.is_none() {
        inner.vault = Some(Vault::open(&state.vault_path, provider()?).map_err(message)?);
    }
    inner.vault.as_mut().expect("just opened").unlock(&passphrase).map_err(message)
}

fn lock_now(state: &AppState) {
    // 施錠したら、確認待ちの入力も取り消す。
    state.approvals.cancel();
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
fn recover(state: State<'_, AppState>, shares: Vec<String>, new_passphrase: String) -> Result<Vec<String>, String> {
    let shares: Vec<Zeroizing<String>> = shares.into_iter().map(Zeroizing::new).collect();
    let new_passphrase = Zeroizing::new(new_passphrase);
    let mut inner = state.lock();
    // 復旧はファイルを開き直すので、開いている Vault を先に閉じる。
    inner.vault = None;
    let refs: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
    let (vault, new_shares) =
        Vault::recover(&state.vault_path, provider()?, &refs, &new_passphrase, KdfParams::default(), &mut OsRng)
            .map_err(message)?;
    inner.vault = Some(vault);
    Ok(new_shares.iter().map(|s| s.to_string()).collect())
}

#[tauri::command(async)]
fn list_items(state: State<'_, AppState>) -> Result<Vec<ItemSummary>, String> {
    with_vault(&state, |v| v.list())
}

#[tauri::command(async, rename_all = "snake_case")]
fn save_item(state: State<'_, AppState>, id: Option<String>, form: ItemForm) -> Result<(), String> {
    if form.title.trim().is_empty() {
        return Err("題名を入力してください。".into());
    }
    with_vault(&state, |v| {
        let mut input = ItemInput {
            title: form.title.trim().to_owned(),
            username: form.username.clone(),
            url: form.url.trim().to_owned(),
            password: form.password.clone(),
            notes: form.notes.clone(),
        };
        match &id {
            Some(id) => {
                if input.password.is_empty() {
                    input.password = v.reveal(id)?.password.clone();
                }
                v.update(id, &input, &mut OsRng)
            }
            None => v.add(&input, &mut OsRng).map(|_| ()),
        }
    })
}

#[tauri::command(async, rename_all = "snake_case")]
fn delete_item(state: State<'_, AppState>, id: String) -> Result<(), String> {
    with_vault(&state, |v| v.delete(&id))
}

/// 利用者が表示を求めた 1 項目のパスワードとメモを画面へ渡す。
#[tauri::command(async, rename_all = "snake_case")]
fn reveal_item(state: State<'_, AppState>, id: String) -> Result<(String, String), String> {
    with_vault(&state, |v| v.reveal(&id).map(|s| (s.password.clone(), s.notes.clone())))
}

fn set_clipboard(text: &str) -> Result<(), String> {
    arboard::Clipboard::new()
        .and_then(|mut c| c.set_text(text))
        .map_err(|_| "クリップボードに書き込めませんでした。".to_string())
}

/// パスワードをクリップボードへ書き込む。画面には渡さない。一定時間後、まだ同じ内容なら消す。
#[tauri::command(async, rename_all = "snake_case")]
fn copy_password<R: Runtime>(app: AppHandle<R>, state: State<'_, AppState>, id: String) -> Result<(), String> {
    let password = Zeroizing::new(with_vault(&state, |v| v.reveal(&id).map(|s| s.password.clone()))?);
    set_clipboard(&password)?;
    let generation = state.clipboard_generation.fetch_add(1, Ordering::SeqCst) + 1;
    std::thread::spawn(move || {
        std::thread::sleep(CLIPBOARD_CLEAR);
        let state = app.state::<AppState>();
        if state.clipboard_generation.load(Ordering::SeqCst) != generation {
            return;
        }
        if let Ok(mut clipboard) = arboard::Clipboard::new() {
            if clipboard.get_text().is_ok_and(|current| current == *password) {
                let _ = clipboard.set_text("");
            }
        }
    });
    Ok(())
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

fn show_main(app: &AppHandle) {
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
        status,
        answer_approval,
        create_vault,
        unlock,
        lock,
        recover,
        list_items,
        save_item,
        delete_item,
        reveal_item,
        copy_password,
        copy_text,
        generate_password,
    ])
}

fn main() {
    with_commands(tauri::Builder::default())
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
            };
            app.manage(state);

            let open = MenuItem::with_id(app, "open", "NoHack を開く", true, None::<&str>)?;
            let lock = MenuItem::with_id(app, "lock", "今すぐロック", true, None::<&str>)?;
            let quit = MenuItem::with_id(app, "quit", "終了", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&open, &lock, &quit])?;
            TrayIconBuilder::with_id("main")
                .icon(tauri::image::Image::from_bytes(include_bytes!("../icons/tray.png"))?)
                .icon_as_template(true)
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

            // 操作がない時間が続いたら施錠する。
            let handle = app.handle().clone();
            std::thread::spawn(move || {
                loop {
                    std::thread::sleep(Duration::from_secs(10));
                    let state = handle.state::<AppState>();
                    let idle = state.inner.lock().unwrap_or_else(|e| e.into_inner()).last_activity.elapsed();
                    if idle >= AUTO_LOCK {
                        lock_now(&state);
                    }
                }
            });

            // ブラウザ拡張からの要求の受け口。作れなくてもアプリ本体は動かす。
            let handle = app.handle().clone();
            let allowed = vec![browser_protocol::extension_origin(browser_protocol::DEV_EXTENSION_ID)];
            let socket = app.state::<AppState>().vault_path.with_file_name("bridge.sock");
            let listening = bridge::listen(&socket, move |envelope| {
                let state = handle.state::<AppState>();
                let snapshot = |inner: &Inner| inner.vault.is_some() || DeviceVault::exists(&state.vault_path);
                // 判定。認証情報はまだ取り出さない。
                let (item, origin) = {
                    let inner = state.inner.lock().unwrap_or_else(|e| e.into_inner());
                    match bridge::plan(inner.vault.as_ref(), snapshot(&inner), &allowed, &envelope) {
                        bridge::Plan::Respond(response) => return response,
                        bridge::Plan::Confirm { item, origin } => (item, origin),
                    }
                };
                // 利用者に確認する。待つ間は Vault の鍵を握らない（画面の操作を止めないため）。
                let app = handle.clone();
                let allowed_by_user =
                    state.approvals.request(&origin, &item.title, &item.username, APPROVAL_TIMEOUT, move || show_main(&app));
                if !allowed_by_user {
                    return browser_protocol::Response::error(browser_protocol::ErrorCode::Denied);
                }
                // 許可された。状態が変わっていないか確かめ直してから渡す。
                let inner = state.lock();
                bridge::reveal_confirmed(inner.vault.as_ref(), snapshot(&inner), &allowed, &envelope, &item)
            });
            if let Err(e) = listening {
                eprintln!("browser bridge is disabled: {e}");
            }

            if std::env::var_os("NOHACK_SHOW_ON_START").is_some() {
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
        .run(tauri::generate_context!())
        .expect("failed to start the application");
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
        if SecureEnclave::new().is_err() {
            eprintln!("Secure Enclave is not available here; skipping");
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
        });
        let w = tauri::WebviewWindowBuilder::new(&app, "main", Default::default()).build().unwrap();

        // 初回: Vault がない
        let status: Value = call(&w, "status", json!({})).unwrap();
        assert_eq!(status, json!({ "exists": false, "unlocked": false, "approval": null }));
        let weak = call::<Vec<String>>(&w, "create_vault", json!({ "passphrase": "short" }));
        assert!(weak.unwrap_err().contains("8 文字以上"));

        // 作成すると復旧断片が 3 個返り、解錠済みになる
        let shares: Vec<String> = call(&w, "create_vault", json!({ "passphrase": "test passphrase 1" })).unwrap();
        assert_eq!(shares.len(), 3);
        let status: Value = call(&w, "status", json!({})).unwrap();
        assert_eq!(status, json!({ "exists": true, "unlocked": true, "approval": null }));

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
        assert!(call::<()>(&w, "unlock", json!({ "passphrase": "wrong passphrase" })).is_err());
        call::<()>(&w, "unlock", json!({ "passphrase": "test passphrase 1" })).unwrap();
        assert_eq!(call::<Vec<Value>>(&w, "list_items", json!({})).unwrap().len(), 1);

        // 復旧: 断片 1 個では不可、2 個で新しいパスフレーズに切り替わる
        call::<()>(&w, "lock", json!({})).unwrap();
        let one = call::<Vec<String>>(&w, "recover", json!({ "shares": [shares[0], shares[0]], "new_passphrase": "test passphrase 2" }));
        assert!(one.unwrap_err().contains("足りません"));
        let typo = call::<Vec<String>>(&w, "recover", json!({ "shares": ["nhr1-1-zz", shares[1]], "new_passphrase": "test passphrase 2" }));
        assert!(typo.unwrap_err().contains("形式"));
        let new_shares: Vec<String> =
            call(&w, "recover", json!({ "shares": [shares[0], shares[2]], "new_passphrase": "test passphrase 2" })).unwrap();
        assert_eq!(new_shares.len(), 3);
        assert_ne!(new_shares, shares);
        let (password, _): (String, String) = call(&w, "reveal_item", json!({ "id": id })).unwrap();
        assert_eq!(password, "first-password");
        call::<()>(&w, "lock", json!({})).unwrap();
        assert!(call::<()>(&w, "unlock", json!({ "passphrase": "test passphrase 1" })).is_err());
        call::<()>(&w, "unlock", json!({ "passphrase": "test passphrase 2" })).unwrap();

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
}
