//! 自動更新。GitHub の Releases に置いた目録（latest.json）を読み、新しい版があれば画面に知らせる。
//! 入れるのは利用者が「更新」を押したときだけ。更新ファイルは Tauri の更新用の鍵で署名してあり、
//! アプリに埋め込んだ公開鍵で確かめてから入れる（改ざんされたものは入れない）。
//!
//! 開発中のビルド（版が 0.0.0）では確かめない。問い合わせ先は github.com だけで、送るのは
//! いまの版と OS の種類だけ（Vault の中身や利用者の情報は送らない）。

use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, Runtime};
use tauri_plugin_updater::UpdaterExt;

/// 起動してから最初に確かめるまでの時間と、その後の間隔。
const FIRST_CHECK: Duration = Duration::from_secs(30);
const INTERVAL: Duration = Duration::from_secs(6 * 60 * 60);

#[derive(Clone, Debug, Default, Serialize)]
pub struct UpdateStatus {
    /// いまの版。
    pub current: String,
    /// 新しい版があれば、その版。
    pub available: Option<String>,
    /// 新しい版の説明（リリースノート）。
    pub notes: String,
    /// "idle" | "checking" | "downloading" | "ready" | "error" | "disabled"
    pub phase: &'static str,
    /// 失敗したときの説明。
    pub error: String,
}

#[derive(Default)]
pub struct Updates(Mutex<UpdateStatus>);

/// 開発中のビルドかどうか。版が 0.0.0 なら、更新は確かめない。
fn enabled<R: Runtime>(app: &AppHandle<R>) -> bool {
    app.package_info().version.to_string() != "0.0.0"
}

fn set<R: Runtime>(app: &AppHandle<R>, change: impl FnOnce(&mut UpdateStatus)) -> UpdateStatus {
    let state = app.state::<Updates>();
    let mut status = state.0.lock().unwrap_or_else(|e| e.into_inner());
    change(&mut status);
    let snapshot = status.clone();
    drop(status);
    let _ = app.emit("update-status", &snapshot);
    snapshot
}

pub fn status<R: Runtime>(app: &AppHandle<R>) -> UpdateStatus {
    let current = app.package_info().version.to_string();
    let enabled = enabled(app);
    set(app, |s| {
        s.current = current;
        if !enabled {
            s.phase = "disabled";
        } else if s.phase.is_empty() {
            s.phase = "idle";
        }
    })
}

/// 新しい版を確かめる。
pub async fn check<R: Runtime>(app: AppHandle<R>) -> UpdateStatus {
    if !enabled(&app) {
        return status(&app);
    }
    set(&app, |s| {
        s.phase = "checking";
        s.error.clear();
    });
    let found = match app.updater() {
        Ok(updater) => updater.check().await.map_err(|e| e.to_string()),
        Err(e) => Err(e.to_string()),
    };
    match found {
        Ok(Some(update)) => set(&app, |s| {
            s.available = Some(update.version.clone());
            s.notes = update.body.clone().unwrap_or_default();
            s.phase = "idle";
        }),
        Ok(None) => set(&app, |s| {
            s.available = None;
            s.notes.clear();
            s.phase = "idle";
        }),
        Err(e) => {
            eprintln!("update check failed: {e}");
            set(&app, |s| {
                s.phase = "error";
                s.error = i18n::tr!("更新を確かめられませんでした。ネットワークを確かめてください。", "Couldn't check for updates. Check your network connection.").into();
            })
        }
    }
}

/// 新しい版を入れて、アプリを起動し直す。入れる前に署名を確かめる（プラグインが行う）。
pub async fn install<R: Runtime>(app: AppHandle<R>) -> Result<(), String> {
    if !enabled(&app) {
        return Err(i18n::tr!("開発中のビルドは更新できません。", "Development builds can't be updated.").into());
    }
    let fail = |app: &AppHandle<R>, e: String| {
        eprintln!("update install failed: {e}");
        set(app, |s| {
            s.phase = "error";
            s.error = i18n::tr!("更新を入れられませんでした。", "Couldn't install the update.").into();
        });
        s_error()
    };
    set(&app, |s| s.phase = "downloading");
    let updater = app.updater().map_err(|e| fail(&app, e.to_string()))?;
    let update = match updater.check().await {
        Ok(Some(update)) => update,
        Ok(None) => {
            set(&app, |s| {
                s.available = None;
                s.phase = "idle";
            });
            return Ok(());
        }
        Err(e) => return Err(fail(&app, e.to_string())),
    };
    update.download_and_install(|_, _| {}, || {}).await.map_err(|e| fail(&app, e.to_string()))?;
    set(&app, |s| s.phase = "ready");
    // 入れ替えたので、起動し直す（Windows はインストーラーが自分で起動し直す）。
    app.restart();
}

fn s_error() -> String {
    i18n::tr!("更新を入れられませんでした。", "Couldn't install the update.").into()
}

/// 起動のあと、定期的に新しい版を確かめる。
pub fn start<R: Runtime>(app: &AppHandle<R>) {
    if !enabled(app) {
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(FIRST_CHECK).await;
        loop {
            check(app.clone()).await;
            tokio::time::sleep(INTERVAL).await;
        }
    });
}

#[tauri::command(rename_all = "snake_case")]
pub fn update_status<R: Runtime>(app: AppHandle<R>) -> UpdateStatus {
    status(&app)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn check_update<R: Runtime>(app: AppHandle<R>) -> Result<UpdateStatus, String> {
    Ok(check(app).await)
}

#[tauri::command(rename_all = "snake_case")]
pub async fn install_update<R: Runtime>(app: AppHandle<R>) -> Result<(), String> {
    install(app).await
}
