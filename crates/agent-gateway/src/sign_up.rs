//! エージェントの依頼で、新しいアカウントを作る。
//!
//! エージェントは、登録フォームのパスワード以外の欄を埋めてから頼む。NoHack は利用者の許可を取り、
//! パスワードを作って **先に Vault に保存し**、それからフォームに入れて送信する。順番を逆にすると、
//! アカウントはできたのにパスワードが残らないことがある。
//!
//! 守れないこと: 登録フォームにはエージェントが埋めた欄があるので、別のタブでは進められない。
//! 新しいパスワードは、送信が済むまでの間（長くて数秒）エージェントのページにある。送信のあとは、
//! 欄に残ったものを消してから返す。

use std::time::{Duration, Instant};

use browser_protocol::{checked_username, web_origin, AgentBrowser, ErrorCode, PasswordHints, Response};
use rand_core::OsRng;
use zeroize::Zeroizing;

use crate::channel::{Job, JobResult};
use crate::password::{Asked, Policy};
use crate::{cdp, code_name, via_name, Answer, ExtensionPage, Gateway, Host, Page, Record, CONNECT, LOCATE_TIMEOUT};

/// 送信が受け付けられなかったアカウントを、同じ項目でやり直せる時間。
const DRAFT: Duration = Duration::from_secs(30 * 60);

/// これから保存する、新しいログイン情報。
pub struct NewLogin {
    pub title: String,
    pub username: String,
    /// サイトのオリジン。
    pub url: String,
    pub password: Zeroizing<String>,
    /// やり直しで置き換える前のパスワード。サイトが実は受け付けていたときに備えて、メモに残す。
    pub replaced: Option<Zeroizing<String>>,
}

/// 作りかけのアカウント: 保存はしたが、サイトが受け付けたとは言えないもの。
pub(crate) struct Draft {
    origin: String,
    username: String,
    id: String,
    password: Zeroizing<String>,
    until: Instant,
}

impl Draft {
    fn is_for(&self, origin: &str, username: &str) -> bool {
        self.origin == origin && self.username.eq_ignore_ascii_case(username)
    }
}

/// 見つけた登録フォーム: ページ、届き方、ページの場所、パスワード欄の決まり。
type Found<'a> = Result<(Box<dyn Page + 'a>, &'static str, String, PasswordHints), cdp::OpenError>;

/// ページが答えた、登録フォームの様子。頼めるなら Ok。
pub(crate) fn readiness(state: &str) -> Result<(), ErrorCode> {
    match state {
        "ready" => Ok(()),
        "incomplete" => Err(ErrorCode::FormIncomplete),
        "other_username" => Err(ErrorCode::OtherUsername),
        _ => Err(ErrorCode::NoField),
    }
}

/// 入力の終わり方の名前を、応答に直す。
pub(crate) fn ended(name: &str) -> Result<String, ErrorCode> {
    match name {
        "submitted" | "still_here" | "not_submitted" => Ok(name.to_owned()),
        "navigated" => Err(ErrorCode::Navigated),
        "bad_request" | "" => Err(ErrorCode::NoBrowser),
        other => Err(readiness(other).err().unwrap_or(ErrorCode::NoField)),
    }
}

/// 項目の題名にする、サイトの名前（ホスト名）。
fn title(origin: &str) -> String {
    let host = origin.split_once("://").map_or(origin, |(_, rest)| rest);
    let host = if host.starts_with('[') { host } else { host.split(':').next().unwrap_or(host) };
    host.strip_prefix("www.").unwrap_or(host).to_owned()
}

impl Gateway {
    pub(crate) fn sign_up(&self, host: &dyn Host, agent: &str, purpose: &str, via: &AgentBrowser, username: &str, asked: &Asked) -> Response {
        let mut record = Record {
            agent: agent.to_owned(),
            purpose: purpose.to_owned(),
            via: via_name(via),
            origin: None,
            title: None,
            username: None,
            step: Some("sign_up"),
            outcome: String::new(),
        };
        let response = self.sign_up_inner(host, agent, purpose, via, username, asked, &mut record).unwrap_or_else(Response::error);
        record.outcome = match &response {
            Response::AgentSignedUp { outcome, .. } => outcome.clone(),
            Response::AgentPages { .. } => "choose_page".into(),
            Response::Error { code } => code_name(*code),
            _ => String::new(),
        };
        host.record(&record);
        response
    }

    /// 登録フォームを開いているページを見つける。
    fn find_sign_up(&self, via: &AgentBrowser, username: &str) -> Found<'_> {
        let extension = || -> Found<'_> {
            if !self.channel.await_connection(CONNECT) {
                return Err(ErrorCode::NoBrowser.into());
            }
            if self.channel.busy() {
                return Err(ErrorCode::Busy.into());
            }
            let job = Job::LocateNew { username: username.to_owned() };
            let JobResult { origin, tab, outcome, hints, .. } = self.channel.run(job, LOCATE_TIMEOUT).ok_or(ErrorCode::NoBrowser)?;
            let origin = origin.ok_or(ErrorCode::NoField)?;
            readiness(outcome.as_deref().unwrap_or(""))?;
            Ok((Box::new(ExtensionPage { channel: &self.channel, tab, apart: None }), "extension", origin, hints.unwrap_or_default()))
        };
        let direct = |endpoint: Option<&str>, target: Option<&str>| -> Found<'_> {
            let (page, origin, hints) = cdp::CdpPage::open_sign_up(endpoint, target, username)?;
            Ok((Box::new(page), "cdp", origin, hints))
        };
        match via {
            AgentBrowser::Extension => extension(),
            AgentBrowser::Cdp { endpoint, target } => direct(endpoint.as_deref(), target.as_deref()),
            AgentBrowser::Auto => match direct(None, None) {
                // デバッグ接続のブラウザに登録フォームがないときだけ、拡張のあるブラウザを見る。
                Err(cdp::OpenError::Failed(first @ (ErrorCode::NoBrowser | ErrorCode::NoField))) if self.channel.connected() => {
                    extension().map_err(|second| match second {
                        cdp::OpenError::Failed(ErrorCode::NoBrowser) => first.into(),
                        other => other,
                    })
                }
                found => found,
            },
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn sign_up_inner(
        &self,
        host: &dyn Host,
        agent: &str,
        purpose: &str,
        via: &AgentBrowser,
        username: &str,
        asked: &Asked,
        record: &mut Record,
    ) -> Result<Response, ErrorCode> {
        let username = checked_username(username).ok_or(ErrorCode::BadRequest)?;
        if host.state() == crate::VaultState::NoVault {
            return Err(ErrorCode::NoVault);
        }
        let (mut page, via, origin, hints) = match self.find_sign_up(via, &username) {
            Ok(found) => found,
            Err(cdp::OpenError::Choose(pages)) => return Ok(Response::AgentPages { pages }),
            Err(cdp::OpenError::Failed(code)) => return Err(code),
        };
        record.via = via;
        if web_origin(&origin).as_deref() != Some(origin.as_str()) {
            return Err(ErrorCode::UnsupportedPage);
        }
        record.origin = Some(origin.clone());
        record.username = Some(username.clone());
        let policy = Policy::new(&hints, asked).ok_or(ErrorCode::UnsupportedPage)?;
        self.unlocked(host, agent)?;

        let saved = host
            .items()
            .ok_or(ErrorCode::Unavailable)?
            .into_iter()
            .filter(|i| web_origin(&i.url).as_deref() == Some(origin.as_str()) && i.username.trim().eq_ignore_ascii_case(&username))
            .collect::<Vec<_>>();
        // 作りかけなら、その項目を使う。利用者が消していたら、新しく作る。
        let draft = {
            let mut drafts = self.drafts.lock().unwrap_or_else(|e| e.into_inner());
            drafts.retain(|d| Instant::now() < d.until);
            drafts.iter().find(|d| d.is_for(&origin, &username) && saved.iter().any(|i| i.id == d.id)).map(|d| (d.id.clone(), d.password.clone()))
        };
        let taken = draft.is_none().then(|| saved.first().map(|i| i.id.clone())).flatten();
        let (id, previous) = draft.unzip();
        // 前のパスワードがいまの決まりに合っていれば、そのまま使う（サイトが受け付けていたときに食い違わない）。
        let (password, replaced) = match previous {
            Some(previous) if policy.accepts(&previous) => (previous, None),
            previous => (policy.generate(&mut OsRng), previous),
        };
        let login = NewLogin { title: title(&origin), username, url: origin.clone(), password, replaced };
        record.title = Some(login.title.clone());
        match host.approve_sign_up(agent, purpose, &origin, &login, id.as_deref().or(taken.as_deref())) {
            Answer::Allowed => {}
            Answer::Denied => return Err(ErrorCode::Denied),
            Answer::NoAnswer => return Err(ErrorCode::NoAnswer),
            Answer::Busy => return Err(ErrorCode::Busy),
        }
        // すでに保存しているアカウントがあることは、許可のあとで伝える（当て推量で、保存しているアカウントを探らせない）。
        if taken.is_some() {
            return Err(ErrorCode::AccountExists);
        }
        // 保存できなければ、フォームには何も入れない。
        let saved = host.save_login(&login, id.as_deref()).ok_or_else(|| match host.state() {
            crate::VaultState::Locked => ErrorCode::Locked,
            _ => ErrorCode::Unavailable,
        })?;
        {
            let mut drafts = self.drafts.lock().unwrap_or_else(|e| e.into_inner());
            drafts.retain(|d| !d.is_for(&origin, &login.username));
            drafts.push(Draft {
                origin: origin.clone(),
                username: login.username.clone(),
                id: saved.clone(),
                password: login.password.clone(),
                until: Instant::now() + DRAFT,
            });
        }
        let outcome = match page.fill_new(&origin, &login.username, &login.password) {
            Ok(outcome) => outcome,
            // 何も送信していない。作ったばかりの項目は、使われないので残さない。
            Err(code) => {
                if id.is_none() {
                    self.drafts.lock().unwrap_or_else(|e| e.into_inner()).retain(|d| d.id != saved);
                    host.discard_login(&saved);
                }
                return Err(code);
            }
        };
        if outcome == "submitted" {
            self.drafts.lock().unwrap_or_else(|e| e.into_inner()).retain(|d| !d.is_for(&origin, &login.username));
        }
        Ok(Response::AgentSignedUp { origin, title: login.title, username: login.username, outcome })
    }
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};

    use browser_protocol::{Envelope, Request};

    use super::*;
    use crate::{Item, VaultState};

    const EXTENSION: &str = "chrome-extension://abc/";
    const SITE: &str = "https://www.shop.example";

    struct FakeHost {
        answer: Answer,
        saves: bool,
        items: Mutex<Vec<(Item, String, Option<String>)>>,
        asked: Mutex<Vec<String>>,
        log: Arc<Mutex<Vec<String>>>,
    }

    impl Host for FakeHost {
        fn state(&self) -> VaultState {
            VaultState::Unlocked
        }
        fn items(&self) -> Option<Vec<Item>> {
            Some(self.items.lock().unwrap().iter().map(|(i, _, _)| i.clone()).collect())
        }
        fn approve(&self, _: &str, _: &str, _: &str, _: &Item) -> Answer {
            unreachable!("a sign-up is not a sign-in")
        }
        fn password(&self, _: &Item) -> Option<String> {
            None
        }
        fn code(&self, _: &Item) -> Option<String> {
            None
        }
        fn approve_sign_up(&self, agent: &str, _: &str, origin: &str, login: &NewLogin, _: Option<&str>) -> Answer {
            self.asked.lock().unwrap().push(format!("{agent} {origin} {} {}", login.title, login.username));
            self.answer
        }
        fn save_login(&self, login: &NewLogin, id: Option<&str>) -> Option<String> {
            if !self.saves {
                return None;
            }
            self.log.lock().unwrap().push("save".into());
            let mut items = self.items.lock().unwrap();
            let id = id.map_or_else(|| format!("new-{}", items.len()), str::to_owned);
            items.retain(|(i, _, _)| i.id != id);
            let item = Item { id: id.clone(), title: login.title.clone(), username: login.username.clone(), url: login.url.clone(), has_totp: false };
            items.push((item, login.password.to_string(), login.replaced.as_ref().map(|p| p.to_string())));
            Some(id)
        }
        fn discard_login(&self, id: &str) {
            self.items.lock().unwrap().retain(|(i, _, _)| i.id != id);
        }
        fn passkey(&self, _: &str, _: &str, _: &Request) -> Response {
            Response::error(ErrorCode::Denied)
        }
        fn record(&self, record: &Record) {
            self.log.lock().unwrap().push(format!("record {}", record.outcome));
        }
    }

    struct Scene {
        gateway: Arc<Gateway>,
        fake: Arc<FakeHost>,
        host: Arc<dyn Host>,
    }

    fn scene(answer: Answer) -> Scene {
        let fake = Arc::new(FakeHost { answer, saves: true, items: Mutex::default(), asked: Mutex::default(), log: Arc::default() });
        Scene { gateway: Arc::new(Gateway::new(vec![EXTENSION.into()])), host: fake.clone(), fake }
    }

    fn envelope(caller: &str, request: Request) -> Envelope {
        Envelope { caller: caller.into(), request }
    }

    impl Scene {
        /// 拡張の役をつけて、1 回頼む。`state` はフォームの様子、`end` は入力の終わり方。
        fn ask(&self, symbols: Option<&str>, state: &'static str, end: &'static str) -> Response {
            self.gateway.channel.wait(Duration::from_millis(1));
            let (gateway, host, log) = (Arc::clone(&self.gateway), Arc::clone(&self.host), Arc::clone(&self.fake.log));
            let extension = std::thread::spawn(move || {
                while let Response::AgentJob { job, action, origin, username, password, .. } =
                    gateway.handle(&host, &envelope(EXTENSION, Request::AgentWait)).unwrap()
                {
                    let (origin, outcome) = if action == "locate_new" {
                        assert!(password.is_none());
                        (Some(SITE.to_owned()), state)
                    } else {
                        assert_eq!((action.as_str(), origin.as_deref()), ("fill_new", Some(SITE)));
                        log.lock().unwrap().push(format!("type {} {}", username.unwrap(), password.unwrap()));
                        (None, end)
                    };
                    let hints = Some(PasswordHints { min: None, max: Some(16), rules: String::new() });
                    let result = Request::AgentResult { job, origin, tab: Some(5), outcome: Some(outcome.into()), hints, setup: None };
                    gateway.handle(&host, &envelope(EXTENSION, result)).unwrap();
                }
            });
            let request = Request::AgentSignUp {
                via: AgentBrowser::Extension,
                username: " me@example.com ".into(),
                max_length: None,
                symbols: symbols.map(str::to_owned),
                purpose: "p".into(),
            };
            let response = self.gateway.handle(&self.host, &envelope("agent:test", request)).unwrap();
            extension.join().unwrap();
            response
        }

        fn log(&self) -> Vec<String> {
            std::mem::take(&mut *self.fake.log.lock().unwrap())
        }

        fn only_item(&self) -> (Item, String, Option<String>) {
            let items = self.fake.items.lock().unwrap();
            assert_eq!(items.len(), 1);
            items[0].clone()
        }
    }

    #[test]
    fn a_new_password_is_saved_before_it_is_typed_and_never_returned() {
        let scene = scene(Answer::Allowed);
        let response = scene.ask(None, "ready", "submitted");
        let (item, password, _) = scene.only_item();
        assert_eq!(password.len(), 16);
        assert_eq!((item.title.as_str(), item.username.as_str(), item.url.as_str()), ("shop.example", "me@example.com", SITE));
        assert_eq!(scene.log(), ["save".to_owned(), format!("type me@example.com {password}"), "record submitted".to_owned()]);
        assert!(!serde_json::to_string(&response).unwrap().contains(&password));
        assert!(matches!(response, Response::AgentSignedUp { outcome, .. } if outcome == "submitted"));
        assert_eq!(*scene.fake.asked.lock().unwrap(), ["test https://www.shop.example shop.example me@example.com"]);
        // できあがったアカウントを、もう一度は作らない。保存したものも変えない。
        assert_eq!(scene.ask(None, "ready", "submitted"), Response::error(ErrorCode::AccountExists));
        assert_eq!(scene.only_item().1, password);
        assert_eq!(scene.log(), ["record account_exists"]);
    }

    #[test]
    fn nothing_is_saved_or_typed_without_approval() {
        for (answer, code) in [(Answer::Denied, ErrorCode::Denied), (Answer::NoAnswer, ErrorCode::NoAnswer), (Answer::Busy, ErrorCode::Busy)] {
            let scene = scene(answer);
            assert_eq!(scene.ask(None, "ready", "submitted"), Response::error(code));
            assert!(scene.fake.items.lock().unwrap().is_empty());
            assert_eq!(scene.log().len(), 1);
        }
    }

    #[test]
    fn a_form_that_is_not_ready_does_not_bother_the_user() {
        for (state, code) in [("incomplete", ErrorCode::FormIncomplete), ("other_username", ErrorCode::OtherUsername), ("no_field", ErrorCode::NoField)] {
            let scene = scene(Answer::Allowed);
            assert_eq!(scene.ask(None, state, "submitted"), Response::error(code));
            assert!(scene.fake.asked.lock().unwrap().is_empty());
        }
    }

    #[test]
    fn a_password_that_cannot_be_saved_is_not_typed() {
        let mut scene = scene(Answer::Allowed);
        scene.fake = Arc::new(FakeHost { answer: Answer::Allowed, saves: false, items: Mutex::default(), asked: Mutex::default(), log: Arc::default() });
        scene.host = scene.fake.clone();
        assert_eq!(scene.ask(None, "ready", "submitted"), Response::error(ErrorCode::Unavailable));
        assert_eq!(scene.log(), ["record unavailable"]);
    }

    #[test]
    fn a_rejected_sign_up_is_retried_on_the_same_item() {
        let scene = scene(Answer::Allowed);
        scene.ask(None, "ready", "still_here");
        let (first, password, _) = scene.only_item();
        // 同じ決まりなら、同じパスワード。
        scene.ask(None, "ready", "not_submitted");
        assert_eq!(scene.only_item(), (first.clone(), password.clone(), None));
        // 記号を使えないと分かったら作り直し、前のものは控えに残す。
        assert!(matches!(scene.ask(Some(""), "ready", "submitted"), Response::AgentSignedUp { .. }));
        let (item, renewed, replaced) = scene.only_item();
        assert_eq!(item.id, first.id);
        assert!(renewed.chars().all(|c| c.is_ascii_alphanumeric()));
        assert_eq!(replaced, Some(password));
        assert_eq!(scene.fake.asked.lock().unwrap().len(), 3);
    }

    #[test]
    fn a_login_that_was_never_sent_is_not_kept() {
        let scene = scene(Answer::Allowed);
        assert_eq!(scene.ask(None, "ready", "navigated"), Response::error(ErrorCode::Navigated));
        assert!(scene.fake.items.lock().unwrap().is_empty());
        // やり直しのときは、前に送ったかもしれない項目なので残す。
        scene.ask(None, "ready", "still_here");
        assert_eq!(scene.ask(None, "ready", "navigated"), Response::error(ErrorCode::Navigated));
        scene.only_item();
    }

    #[test]
    fn only_agents_with_a_usable_name_can_ask() {
        let scene = scene(Answer::Allowed);
        let ask = |caller: &str, username: &str| {
            let request =
                Request::AgentSignUp { via: AgentBrowser::Extension, username: username.into(), max_length: None, symbols: None, purpose: "p".into() };
            scene.gateway.handle(&scene.host, &envelope(caller, request)).unwrap()
        };
        assert_eq!(ask(EXTENSION, "me"), Response::error(ErrorCode::NotAllowed));
        assert_eq!(ask("agent:test", " "), Response::error(ErrorCode::BadRequest));
        assert_eq!(ask("agent:test", "me\u{202E}moc"), Response::error(ErrorCode::BadRequest));
    }
}
