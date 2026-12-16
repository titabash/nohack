//! AI エージェントの窓口（`agent-gateway`）を、このアプリの Vault と承認につなぐ。
//!
//! 判断（どのサイトか、どの項目か、何を返すか）は `agent-gateway` が行う。ここは、
//! Vault の中身を見せる・利用者に許可を求める・記録を残す、の 3 つを受け持つ。

use std::io::Write;
use std::time::{SystemTime, UNIX_EPOCH};

use agent_gateway::{Host, Item, Record, VaultState};
use tauri::AppHandle;

use crate::bridge::ItemSource;
use crate::{link, show_main, AppState, DeviceVault, APPROVAL_TIMEOUT};

/// 記録の置き場（データ置き場の中）。1 行に 1 件。認証情報は入らない。
const LOG_NAME: &str = "agent-log.jsonl";

pub struct AppHost<'a> {
    pub app: &'a AppHandle,
    pub state: &'a AppState,
}

impl AppHost<'_> {
    /// 項目の出どころ（単独の Vault か分散 Vault）を選んで処理する。`touch` は、利用者の操作として数えるか。
    fn with_source<T>(&self, touch: bool, f: impl FnOnce(Option<&dyn ItemSource>, bool) -> T) -> T {
        if let Some(shared) = self.state.shared_ready() {
            if touch {
                drop(self.state.lock());
            }
            return f(Some(shared.as_ref()), true);
        }
        let inner = if touch { self.state.lock() } else { self.state.inner.lock().unwrap_or_else(|e| e.into_inner()) };
        let exists = inner.vault.is_some() || DeviceVault::exists(&self.state.vault_path);
        f(inner.vault.as_ref().map(|v| v as &dyn ItemSource), exists)
    }
}

impl Host for AppHost<'_> {
    fn state(&self) -> VaultState {
        self.with_source(false, |source, exists| match source.filter(|s| s.is_unlocked()) {
            Some(_) => VaultState::Unlocked,
            None if exists => VaultState::Locked,
            None => VaultState::NoVault,
        })
    }

    fn items(&self) -> Option<Vec<Item>> {
        self.with_source(false, |source, _| {
            let items = source.filter(|s| s.is_unlocked())?.list()?;
            Some(items.into_iter().map(|i| Item { id: i.id, title: i.title, username: i.username, url: i.url }).collect())
        })
    }

    fn approve(&self, agent: &str, origin: &str, item: &Item) -> bool {
        match self.state.device_guard() {
            // 端末が登録されていれば、画面の確認では許可しない。端末の署名だけが許可になる。
            Some(link) => link.approve(link::agent_operation(agent, origin, &item.id, &item.title, &item.username)),
            None => {
                let app = self.app.clone();
                self.state.approvals.request_from("agent_fill", agent, origin, &item.title, &item.username, APPROVAL_TIMEOUT, move || {
                    show_main(&app)
                })
            }
        }
    }

    fn password(&self, item: &Item) -> Option<String> {
        // 許可を待つ間に状態が変わっているかもしれない。施錠された、項目が消えた、内容が変わった場合は渡さない。
        self.with_source(true, |source, _| {
            let source = source.filter(|s| s.is_unlocked())?;
            let now = source.list()?.into_iter().find(|i| i.id == item.id)?;
            let unchanged = (&now.title, &now.username, &now.url) == (&item.title, &item.username, &item.url);
            unchanged.then(|| source.password(&item.id)).flatten()
        })
    }

    fn record(&self, record: &Record) {
        let Some(dir) = self.state.vault_path.parent() else { return };
        let Ok(mut value) = serde_json::to_value(record) else { return };
        let at = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
        value["at"] = at.into();
        // 記録に失敗しても、入力そのものは止めない。
        if let Ok(mut file) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join(LOG_NAME)) {
            let _ = writeln!(file, "{value}");
        }
    }
}
