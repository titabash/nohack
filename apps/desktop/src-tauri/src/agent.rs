//! AI エージェントの窓口（`agent-gateway`）を、このアプリの Vault と承認につなぐ。
//!
//! 判断（どのサイトか、どの項目か、何を返すか）は `agent-gateway` が行う。ここは、
//! Vault の中身を見せる・利用者に許可を求める・記録を残す、の 3 つを受け持つ。

use std::io::Write;
use std::sync::atomic::Ordering;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use agent_gateway::{Answer, Host, Item, NewLogin, Record, VaultState};
use browser_protocol::{Request, Response};
use rand_core::OsRng;
use tauri::{AppHandle, Manager, Runtime};
use vault_core::ItemInput;
use zeroize::Zeroizing;

use crate::bridge::ItemSource;
use crate::{backup_now, fetch_missing_icons, link, passkey_request, show_main, with_vault, AppState, DeviceVault, APPROVAL_TIMEOUT};

/// 記録の置き場（データ置き場の中）。1 行に 1 件。認証情報は入らない。
const LOG_NAME: &str = "agent-log.jsonl";

/// 施錠中に依頼が来たとき、利用者が解錠するのを待つ時間。
const UNLOCK_WAIT: Duration = Duration::from_secs(60);

/// 確認コードの入力を待つ時間。届いたコードは数分で切れるので、窓口の許可（3 分）より短くする。
const CODE_WAIT: Duration = Duration::from_secs(120);

/// 利用者が端末で認めて開いた秘密を、そのログインの続きのために預かる時間。窓口の許可の長さと同じ。
const HOLD: Duration = Duration::from_secs(180);

/// 利用者の確認を求める端末（スマートフォン）が認めて開いた、項目 1 つ分の秘密。
struct Held {
    item_id: String,
    opened: crate::shared::Opened,
    at: Instant,
}

pub struct AppHost<R: Runtime> {
    app: AppHandle<R>,
    /// 分散 Vault で、端末の確認を通して開いた秘密。パスワードと確認コードを 1 回ずつ渡したら消える。
    held: Mutex<Option<Held>>,
    /// 分散 Vault で、端末に確認を頼むために先に保存した、新しいログイン情報の項目 ID。
    prepared: Mutex<Option<String>>,
}

/// 新しいアカウントの、保存する項目。
fn new_item(login: &NewLogin) -> ItemInput {
    ItemInput {
        title: login.title.clone(),
        username: login.username.clone(),
        url: login.url.clone(),
        password: login.password.to_string(),
        notes: String::new(),
        totp: String::new(),
    }
}

/// パスワードを作り直した項目。サイトが前のものを受け付けていたときに備えて、前のパスワードをメモに残す。
fn renewed(login: &NewLogin, notes: &str, totp: &str, old: &str) -> ItemInput {
    let label = i18n::tr!("以前のパスワード", "Previous password");
    let notes = Zeroizing::new(if notes.is_empty() { format!("{label}: {old}") } else { format!("{notes}\n{label}: {old}") });
    let mut input = new_item(login);
    input.notes = notes.to_string();
    input.totp = totp.to_owned();
    input
}

/// 2 段階認証の設定を足した項目。サイトで登録が済まなかったときに備えて、前の設定をメモに残す。
fn with_two_factor(item: &Item, password: &str, notes: &str, old: &str, setup: &str) -> ItemInput {
    let label = i18n::tr!("以前の 2 段階認証の設定", "Previous 2FA setup");
    let notes = match (old.is_empty() || old == setup, notes.is_empty()) {
        (true, _) => notes.to_owned(),
        (false, true) => format!("{label}: {old}"),
        (false, false) => format!("{notes}\n{label}: {old}"),
    };
    ItemInput {
        title: item.title.clone(),
        username: item.username.clone(),
        url: item.url.clone(),
        password: password.to_owned(),
        notes,
        totp: setup.to_owned(),
    }
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

impl<R: Runtime> AppHost<R> {
    pub fn new(app: AppHandle<R>) -> Self {
        Self { app, held: Mutex::new(None), prepared: Mutex::new(None) }
    }

    /// 利用者の確認を求める端末がいる分散 Vault。この構成では、その端末での確認が許可になる
    /// （この端末の画面には聞かない。前に人がいなくても使えるようにするため）。
    fn confirming(&self) -> Option<Arc<crate::shared::SharedMode>> {
        self.app.state::<AppState>().shared_ready().filter(|s| s.has_confirming_device())
    }

    /// 預かっている秘密から、`pick` が選んだ値を 1 回だけ取り出す。
    fn take_held(&self, item: &Item, pick: impl FnOnce(&mut crate::shared::Opened) -> String) -> Option<String> {
        let mut held = self.held.lock().unwrap_or_else(|e| e.into_inner());
        if held.as_ref().is_some_and(|h| h.item_id != item.id || h.at.elapsed() > HOLD) {
            *held = None;
        }
        let value = pick(&mut held.as_mut()?.opened);
        if held.as_ref().is_some_and(|h| h.opened.password.is_empty() && h.opened.totp.is_empty()) {
            *held = None;
        }
        (!value.is_empty()).then_some(value)
    }

    /// この端末の画面か、登録した端末で、エージェントの依頼を許すか聞く。
    #[allow(clippy::too_many_arguments)]
    fn ask_user(&self, kind: &'static str, agent: &str, purpose: &str, origin: &str, id: Option<&str>, title: &str, username: &str) -> Answer {
        let state = self.app.state::<AppState>();
        match state.device_guard() {
            // 端末が登録されていれば、画面の確認では許可しない。端末の署名だけが許可になる。
            Some(link) if link.approve(link::agent_operation(kind, agent, purpose, origin, id, title, username)) => Answer::Allowed,
            Some(_) => Answer::Denied,
            None => {
                let app = self.app.clone();
                let notify = move || show_main(&app);
                match state.approvals.request_outcome(kind, agent, purpose, origin, title, username, APPROVAL_TIMEOUT, notify) {
                    crate::approval::Outcome::Allowed => Answer::Allowed,
                    crate::approval::Outcome::Denied => Answer::Denied,
                    crate::approval::Outcome::NoAnswer => Answer::NoAnswer,
                    crate::approval::Outcome::Busy => Answer::Busy,
                }
            }
        }
    }

    /// 項目の出どころ（単独の Vault か分散 Vault）を選んで処理する。`touch` は、利用者の操作として数えるか。
    fn with_source<T>(&self, touch: bool, f: impl FnOnce(Option<&dyn ItemSource>, bool) -> T) -> T {
        let state = self.app.state::<AppState>();
        if let Some(shared) = state.shared_ready() {
            if touch {
                drop(state.lock());
            }
            return f(Some(shared.as_ref()), true);
        }
        let inner = if touch { state.lock() } else { state.inner.lock().unwrap_or_else(|e| e.into_inner()) };
        let exists = inner.vault.is_some() || DeviceVault::exists(&state.vault_path);
        f(inner.vault.as_ref().map(|v| v as &dyn ItemSource), exists)
    }
}

impl<R: Runtime> Host for AppHost<R> {
    fn state(&self) -> VaultState {
        // 無人で動かす端末は、一覧を開いておく。秘密は、他の端末が認めない限り開けない。
        if let Some(shared) = self.app.state::<AppState>().shared_ready() {
            shared.ensure_open();
        }
        self.with_source(false, |source, exists| match source.filter(|s| s.is_unlocked()) {
            Some(_) => VaultState::Unlocked,
            None if exists => VaultState::Locked,
            None => VaultState::NoVault,
        })
    }

    fn items(&self) -> Option<Vec<Item>> {
        self.with_source(false, |source, _| {
            let items = source.filter(|s| s.is_unlocked())?.list()?;
            Some(items.into_iter().map(|i| Item { id: i.id, title: i.title, username: i.username, url: i.url, has_totp: i.has_totp }).collect())
        })
    }

    fn invite_unlock(&self, agent: &str) -> bool {
        let state = self.app.state::<AppState>();
        {
            // 解錠の案内は、同時に 1 件だけ。
            let mut wanted = state.unlock_wanted.lock().unwrap_or_else(|e| e.into_inner());
            if wanted.is_some() {
                return false;
            }
            *wanted = Some(agent.to_owned());
        }
        // 解錠の画面を前に出すだけ。本人確認を始めるのは、利用者がボタンを押したとき。
        show_main(&self.app);
        let until = Instant::now() + UNLOCK_WAIT;
        let mut unlocked = false;
        while !unlocked && Instant::now() < until {
            std::thread::sleep(Duration::from_millis(250));
            unlocked = self.state() == VaultState::Unlocked;
        }
        *state.unlock_wanted.lock().unwrap_or_else(|e| e.into_inner()) = None;
        unlocked
    }

    fn approve(&self, agent: &str, purpose: &str, origin: &str, item: &Item) -> Answer {
        let answer = |allowed: bool| if allowed { Answer::Allowed } else { Answer::Denied };
        if let Some(shared) = self.confirming() {
            // 端末に、どの AI がどのサイトで使うかを伝えて頼む。端末の利用者が本人確認を通したときだけ開く。
            let purpose = sync_engine::Purpose { kind: "agent_fill".into(), agent: agent.into(), origin: origin.into(), note: purpose.into() };
            let opened = shared.open(&item.id, Some(&purpose), true).ok();
            let approved = opened.is_some();
            *self.held.lock().unwrap_or_else(|e| e.into_inner()) =
                opened.map(|opened| Held { item_id: item.id.clone(), opened, at: Instant::now() });
            return answer(approved);
        }
        self.ask_user("agent_fill", agent, purpose, origin, Some(&item.id), &item.title, &item.username)
    }

    fn approve_sign_up(&self, agent: &str, purpose: &str, origin: &str, login: &NewLogin, id: Option<&str>) -> Answer {
        let Some(shared) = self.confirming() else {
            return self.ask_user("agent_signup", agent, purpose, origin, id, &login.title, &login.username);
        };
        // 端末に確認を頼めるのは「項目を開くこと」だけ。新しい項目を先に保存して、それを開いてよいか聞く。
        // 断られたら消す。
        let (item, added) = match id {
            Some(id) => (id.to_owned(), false),
            None => match shared.save_item(None, &new_item(login)) {
                Ok(id) => (id, true),
                Err(_) => return Answer::Denied,
            },
        };
        let purpose = sync_engine::Purpose { kind: "agent_signup".into(), agent: agent.into(), origin: origin.into(), note: purpose.into() };
        let allowed = shared.open(&item, Some(&purpose), true).is_ok();
        if added {
            if allowed {
                *self.prepared.lock().unwrap_or_else(|e| e.into_inner()) = Some(item);
            } else {
                let _ = shared.delete_item(&item);
            }
        }
        if allowed { Answer::Allowed } else { Answer::Denied }
    }

    fn save_login(&self, login: &NewLogin, id: Option<&str>) -> Option<String> {
        let state = self.app.state::<AppState>();
        let state: &AppState = &state;
        if let Some(shared) = state.shared_ready() {
            let prepared = self.prepared.lock().unwrap_or_else(|e| e.into_inner()).take();
            return match (id, &login.replaced) {
                (None, _) => prepared.or_else(|| shared.save_item(None, &new_item(login)).ok()),
                // 同じパスワードでのやり直し。書き換えるものがない。
                (Some(id), None) => Some(id.to_owned()),
                (Some(id), Some(old)) => {
                    let opened = shared.open(id, None, false).ok()?;
                    shared.save_item(Some(id), &renewed(login, &opened.notes, &opened.totp, old)).ok()
                }
            };
        }
        let saved = with_vault(state, |v| match (id, &login.replaced) {
            (None, _) => v.add(&new_item(login), &mut OsRng),
            (Some(id), None) => Ok(id.to_owned()),
            (Some(id), Some(old)) => {
                let input = {
                    let now = v.reveal(id)?;
                    renewed(login, &now.notes, &now.totp, old)
                };
                v.update(id, &input, &mut OsRng).map(|()| id.to_owned())
            }
        })
        .ok()?;
        state.items_rev.fetch_add(1, Ordering::SeqCst);
        backup_now(state);
        fetch_missing_icons(&self.app);
        Some(saved)
    }

    fn discard_login(&self, id: &str) {
        let state = self.app.state::<AppState>();
        let state: &AppState = &state;
        if let Some(shared) = state.shared_ready() {
            let _ = shared.delete_item(id);
        } else if with_vault(state, |v| v.delete(id)).is_ok() {
            state.items_rev.fetch_add(1, Ordering::SeqCst);
            backup_now(state);
        }
    }

    fn approve_two_factor(&self, agent: &str, purpose: &str, origin: &str, item: &Item) -> Answer {
        let Some(shared) = self.confirming() else {
            let kind = if item.has_totp { "agent_2fa_replace" } else { "agent_2fa" };
            return self.ask_user(kind, agent, purpose, origin, Some(&item.id), &item.title, &item.username);
        };
        // 書き換えるには、項目を開く必要がある。開いたものは、保存するときに 1 回だけ使う。
        let kind = if item.has_totp { "agent_2fa_replace" } else { "agent_2fa" };
        let purpose = sync_engine::Purpose { kind: kind.into(), agent: agent.into(), origin: origin.into(), note: purpose.into() };
        let opened = shared.open(&item.id, Some(&purpose), true).ok();
        let approved = opened.is_some();
        *self.held.lock().unwrap_or_else(|e| e.into_inner()) =
            opened.map(|opened| Held { item_id: item.id.clone(), opened, at: Instant::now() });
        if approved { Answer::Allowed } else { Answer::Denied }
    }

    fn save_two_factor(&self, item: &Item, setup: &str) -> bool {
        // 許可を待つ間に項目が変わっていたら、書き換えない。
        let unchanged = self.items().is_some_and(|now| {
            now.iter().any(|i| i.id == item.id && (&i.title, &i.username, &i.url, i.has_totp) == (&item.title, &item.username, &item.url, item.has_totp))
        });
        let state = self.app.state::<AppState>();
        let state: &AppState = &state;
        if let Some(shared) = state.shared_ready() {
            let held = self.held.lock().unwrap_or_else(|e| e.into_inner()).take().filter(|h| h.item_id == item.id && h.at.elapsed() <= HOLD);
            let opened = match held {
                Some(held) => Some(held.opened),
                None if shared.has_confirming_device() => None,
                None => shared.open(&item.id, None, false).ok(),
            };
            let Some(opened) = opened.filter(|_| unchanged) else { return false };
            return shared.save_item(Some(&item.id), &with_two_factor(item, &opened.password, &opened.notes, &opened.totp, setup)).is_ok();
        }
        let saved = unchanged
            && with_vault(state, |v| {
                let input = {
                    let now = v.reveal(&item.id)?;
                    with_two_factor(item, &now.password, &now.notes, &now.totp, setup)
                };
                v.update(&item.id, &input, &mut OsRng)
            })
            .is_ok();
        if saved {
            state.items_rev.fetch_add(1, Ordering::SeqCst);
            // なくすとサイトに入れなくなる。すぐバックアップに入れる。
            backup_now(state);
        }
        saved
    }

    fn password(&self, item: &Item) -> Option<String> {
        if self.confirming().is_some() {
            return self.take_held(item, |o| std::mem::take(&mut *o.password));
        }
        // 許可を待つ間に状態が変わっているかもしれない。施錠された、項目が消えた、内容が変わった場合は渡さない。
        self.with_source(true, |source, _| {
            let source = source.filter(|s| s.is_unlocked())?;
            let now = source.list()?.into_iter().find(|i| i.id == item.id)?;
            let unchanged = (&now.title, &now.username, &now.url) == (&item.title, &item.username, &item.url);
            unchanged.then(|| source.password(&item.id)).flatten()
        })
    }

    fn code(&self, item: &Item) -> Option<String> {
        let setup = if self.confirming().is_some() {
            self.take_held(item, |o| std::mem::take(&mut *o.totp))?
        } else {
            self.with_source(true, |source, _| {
                let source = source.filter(|s| s.is_unlocked())?;
                let now = source.list()?.into_iter().find(|i| i.id == item.id)?;
                let unchanged = (&now.title, &now.username, &now.url) == (&item.title, &item.username, &item.url);
                unchanged.then(|| source.totp(&item.id)).flatten()
            })?
        };
        let totp = totp::Totp::parse(&setup).ok()?;
        let code = totp.at(now());
        // 切り替わる直前のコードは、届く前に無効になる。次のコードを待つ。
        if code.seconds_left <= 3 {
            std::thread::sleep(std::time::Duration::from_secs(code.seconds_left));
            return Some(totp.at(now()).code);
        }
        Some(code.code)
    }

    fn ask_code(&self, agent: &str, purpose: &str, origin: &str, item: &Item) -> Option<String> {
        let state = self.app.state::<AppState>();
        let app = self.app.clone();
        // 利用者がこの画面で入力する（遠隔の画面共有でも、Mac の前で入力しても同じ）。
        // ブラウザで直接入力するときは、ここでキャンセルしてもらう。
        state.approvals.request_code(agent, purpose, origin, &item.title, &item.username, CODE_WAIT, move || show_main(&app))
    }

    fn passkey(&self, agent: &str, purpose: &str, request: &Request) -> Response {
        passkey_request(&self.app, &self.app.state::<AppState>(), request, Some((agent, purpose)))
    }

    fn record(&self, record: &Record) {
        let state = self.app.state::<AppState>();
        let Some(dir) = state.vault_path.parent() else { return };
        let Ok(mut value) = serde_json::to_value(record) else { return };
        value["at"] = now().into();
        // 記録に失敗しても、入力そのものは止めない。
        let mut options = std::fs::OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        if let Ok(mut file) = options.open(dir.join(LOG_NAME)) {
            let _ = writeln!(file, "{value}");
        }
    }
}
