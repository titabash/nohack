//! AI エージェントからの依頼を受けて、ブラウザにログイン情報を入力する。
//!
//! 守ること:
//! - エージェントに認証情報を返さない。応答は「入力した」か、断った理由だけ。
//! - どのサイトかは、ブラウザの報告で決める。エージェントの言い分は使わない。
//! - 項目の URL のオリジンが、開いているページのオリジンと完全に一致するときだけ入力する。
//! - 入力の前に、毎回、利用者の許可を取る。
//! - 何をしたかを記録する（認証情報は記録しない）。
//!
//! 守れないこと: 入力したパスワードは、ページの中にある。ページを自由に読めるエージェントは、
//! 送信までの間に読み取れる。入力と送信を続けて行うことで、その時間を短くするだけ。

#![forbid(unsafe_code)]

pub mod cdp;
pub mod channel;

use std::time::Duration;

use browser_protocol::{
    web_origin, AgentBrowser, Envelope, ErrorCode, MatchedItem, Request, Response, AGENT_CALLER_PREFIX,
};
use serde::Serialize;

use channel::{Channel, Job, JobResult};

/// 拡張の「待つ」を、作業がないまま返すまでの時間。中継プログラムの待ち時間（45 秒）より短くする。
const WAIT: Duration = Duration::from_secs(25);
const LOCATE_TIMEOUT: Duration = Duration::from_secs(8);
const FILL_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultState {
    NoVault,
    Locked,
    Unlocked,
}

/// 記録 1 件。認証情報は入れない。
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Record {
    /// エージェントが名乗った名前。確かめようはない。
    pub agent: String,
    /// "extension" | "cdp"
    pub via: &'static str,
    pub origin: Option<String>,
    pub title: Option<String>,
    pub username: Option<String>,
    /// "submitted" | "filled" | 断った理由
    pub outcome: String,
}

/// 窓口が、アプリに求めるもの。
pub trait Host {
    fn state(&self) -> VaultState;
    /// 一覧（パスワードは含まない）。開けなければ None。
    fn items(&self) -> Option<Vec<Item>>;
    /// 利用者に許可を求める。答えが出るまで待つ。
    fn approve(&self, agent: &str, origin: &str, item: &Item) -> bool;
    /// 許可のあとに、パスワードを取り出す。項目が変わっていたら None。
    fn password(&self, item: &Item) -> Option<String>;
    fn record(&self, record: &Record);
}

/// エージェントが動かしているページ。
trait Page {
    /// ブラウザが報告した、ページの場所。
    fn origin(&mut self) -> Result<String, ErrorCode>;
    fn fill(&mut self, origin: &str, username: &str, password: &str, submit: bool) -> Result<String, ErrorCode>;
}

struct ExtensionPage<'a> {
    channel: &'a Channel,
    tab: Option<i64>,
}

impl Page for ExtensionPage<'_> {
    fn origin(&mut self) -> Result<String, ErrorCode> {
        if !self.channel.connected() {
            return Err(ErrorCode::NoBrowser);
        }
        let JobResult { origin, tab, outcome } = self.channel.run(Job::Locate, LOCATE_TIMEOUT).ok_or(ErrorCode::NoBrowser)?;
        // 欄がないページで、利用者に許可を求めない。
        if outcome.as_deref() == Some("no_field") {
            return Err(ErrorCode::NoField);
        }
        self.tab = tab;
        origin.ok_or(ErrorCode::UnsupportedPage)
    }

    fn fill(&mut self, origin: &str, username: &str, password: &str, submit: bool) -> Result<String, ErrorCode> {
        let tab = self.tab.ok_or(ErrorCode::NoBrowser)?;
        let job = Job::Fill { tab, origin: origin.to_owned(), username: username.to_owned(), password: password.to_owned(), submit };
        let result = self.channel.run(job, FILL_TIMEOUT).ok_or(ErrorCode::NoBrowser)?;
        outcome(result.outcome.as_deref().unwrap_or(""))
    }
}

/// 入力の結果の名前を、応答に直す。
fn outcome(name: &str) -> Result<String, ErrorCode> {
    match name {
        "submitted" | "filled" => Ok(name.to_owned()),
        "no_field" | "username_only" => Err(ErrorCode::NoField),
        "navigated" => Err(ErrorCode::Navigated),
        _ => Err(ErrorCode::NoBrowser),
    }
}

fn code_name(code: ErrorCode) -> String {
    serde_json::to_value(code).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()
}

pub struct Gateway {
    channel: Channel,
    /// 作業を受け取ってよい拡張。
    extensions: Vec<String>,
}

impl Gateway {
    pub fn new(extensions: Vec<String>) -> Self {
        Self { channel: Channel::default(), extensions }
    }

    /// エージェントに関わる要求なら処理して応答を返す。それ以外は None。
    pub fn handle(&self, host: &dyn Host, envelope: &Envelope) -> Option<Response> {
        let from_extension = self.extensions.contains(&envelope.caller);
        Some(match &envelope.request {
            Request::AgentWait if from_extension => match self.channel.wait(WAIT) {
                Some((job, Job::Locate)) => Response::AgentJob {
                    job,
                    action: "locate".into(),
                    tab: None,
                    origin: None,
                    username: None,
                    password: None,
                    submit: false,
                },
                Some((job, Job::Fill { tab, origin, username, password, submit })) => Response::AgentJob {
                    job,
                    action: "fill".into(),
                    tab: Some(tab),
                    origin: Some(origin),
                    username: Some(username),
                    password: Some(password),
                    submit,
                },
                None => Response::AgentIdle,
            },
            Request::AgentResult { job, origin, tab, outcome } if from_extension => {
                self.channel.deliver(*job, JobResult { origin: origin.clone(), tab: *tab, outcome: outcome.clone() });
                Response::AgentIdle
            }
            Request::AgentFill { via, item, submit } => match envelope.caller.strip_prefix(AGENT_CALLER_PREFIX) {
                Some(agent) => self.fill(host, agent, via, item.as_deref(), *submit),
                None => Response::error(ErrorCode::NotAllowed),
            },
            Request::AgentWait | Request::AgentResult { .. } => Response::error(ErrorCode::NotAllowed),
            _ => return None,
        })
    }

    fn fill(&self, host: &dyn Host, agent: &str, via: &AgentBrowser, wanted: Option<&str>, submit: bool) -> Response {
        let mut record = Record {
            agent: agent.to_owned(),
            via: match via {
                AgentBrowser::Extension => "extension",
                AgentBrowser::Cdp { .. } => "cdp",
            },
            origin: None,
            title: None,
            username: None,
            outcome: String::new(),
        };
        let response = match self.fill_inner(host, agent, via, wanted, submit, &mut record) {
            Ok(response) => response,
            Err(code) => Response::error(code),
        };
        record.outcome = match &response {
            Response::AgentFilled { outcome, .. } => outcome.clone(),
            Response::AgentChoose { .. } => "choose_item".into(),
            Response::AgentPages { .. } => "choose_page".into(),
            Response::Error { code } => code_name(*code),
            _ => String::new(),
        };
        host.record(&record);
        response
    }

    fn fill_inner(
        &self,
        host: &dyn Host,
        agent: &str,
        via: &AgentBrowser,
        wanted: Option<&str>,
        submit: bool,
        record: &mut Record,
    ) -> Result<Response, ErrorCode> {
        match host.state() {
            VaultState::NoVault => return Err(ErrorCode::NoVault),
            VaultState::Locked => return Err(ErrorCode::Locked),
            VaultState::Unlocked => {}
        }
        let mut page: Box<dyn Page + '_> = match via {
            AgentBrowser::Extension => Box::new(ExtensionPage { channel: &self.channel, tab: None }),
            AgentBrowser::Cdp { endpoint, target } => match cdp::CdpPage::open(endpoint, target.as_deref()) {
                Ok(page) => Box::new(page),
                Err(cdp::OpenError::Choose(pages)) => return Ok(Response::AgentPages { pages }),
                Err(cdp::OpenError::Failed(code)) => return Err(code),
            },
        };
        let origin = page.origin()?;
        // 正規化して変わる値や、対象外のページ（https 以外など）は受け付けない。
        if web_origin(&origin).as_deref() != Some(origin.as_str()) {
            return Err(ErrorCode::UnsupportedPage);
        }
        record.origin = Some(origin.clone());
        let mut matching: Vec<Item> = host
            .items()
            .ok_or(ErrorCode::Unavailable)?
            .into_iter()
            .filter(|i| web_origin(&i.url).as_deref() == Some(origin.as_str()))
            .collect();
        let item = match wanted {
            // 別のサイトの項目を指定されても、存在しないのと同じ応答にする。
            Some(id) => matching.into_iter().find(|i| i.id == id).ok_or(ErrorCode::NotFound)?,
            None if matching.len() == 1 => matching.remove(0),
            None if matching.is_empty() => return Err(ErrorCode::NotFound),
            None => {
                let items = matching.into_iter().map(|i| MatchedItem { id: i.id, title: i.title, username: i.username }).collect();
                return Ok(Response::AgentChoose { origin, items });
            }
        };
        record.title = Some(item.title.clone());
        record.username = Some(item.username.clone());
        if !host.approve(agent, &origin, &item) {
            return Err(ErrorCode::Denied);
        }
        let password = host.password(&item).ok_or(ErrorCode::NotFound)?;
        let outcome = page.fill(&origin, &item.username, &password, submit)?;
        Ok(Response::AgentFilled { origin, title: item.title, username: item.username, outcome })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{Arc, Mutex};

    const EXTENSION: &str = "chrome-extension://abc/";

    struct FakeHost {
        state: VaultState,
        allow: bool,
        asked: Mutex<Vec<String>>,
        records: Mutex<Vec<Record>>,
    }

    impl FakeHost {
        fn new(allow: bool) -> Self {
            Self { state: VaultState::Unlocked, allow, asked: Mutex::default(), records: Mutex::default() }
        }
    }

    impl Host for FakeHost {
        fn state(&self) -> VaultState {
            self.state
        }
        fn items(&self) -> Option<Vec<Item>> {
            let item = |id: &str, title: &str, url: &str| Item { id: id.into(), title: title.into(), username: format!("{title}-user"), url: url.into() };
            Some(vec![
                item("1", "Shop", "https://shop.example/login"),
                item("2", "Bank", "https://bank.example"),
                item("3", "Bank2", "https://bank.example/other"),
            ])
        }
        fn approve(&self, agent: &str, origin: &str, item: &Item) -> bool {
            self.asked.lock().unwrap().push(format!("{agent} {origin} {}", item.title));
            self.allow
        }
        fn password(&self, item: &Item) -> Option<String> {
            Some(format!("secret-{}", item.id))
        }
        fn record(&self, record: &Record) {
            self.records.lock().unwrap().push(record.clone());
        }
    }

    fn envelope(caller: &str, request: Request) -> Envelope {
        Envelope { caller: caller.into(), request }
    }

    fn fill_request(item: Option<&str>) -> Envelope {
        envelope("agent:test", Request::AgentFill { via: AgentBrowser::Extension, item: item.map(str::to_owned), submit: true })
    }

    /// 拡張の役。前面のタブは `origin` にあると答え、入力の作業で受け取った中身を返す。
    fn extension(gateway: &Arc<Gateway>, origin: &'static str) -> std::thread::JoinHandle<Vec<(String, String, String)>> {
        let gateway = Arc::clone(gateway);
        // 先に 1 回「待つ」を出して、つながっていることにする。
        gateway.channel.wait(Duration::from_millis(1));
        std::thread::spawn(move || {
            let host = FakeHost::new(true);
            let mut filled = Vec::new();
            loop {
                match gateway.handle(&host, &envelope(EXTENSION, Request::AgentWait)).unwrap() {
                    Response::AgentJob { job, action, tab, origin: to, username, password, .. } => {
                        let result = if action == "locate" {
                            Request::AgentResult { job, origin: Some(origin.into()), tab: Some(5), outcome: None }
                        } else {
                            assert_eq!(tab, Some(5));
                            filled.push((to.unwrap(), username.unwrap(), password.unwrap()));
                            Request::AgentResult { job, origin: None, tab: None, outcome: Some("submitted".into()) }
                        };
                        gateway.handle(&host, &envelope(EXTENSION, result)).unwrap();
                        if action == "fill" || origin != "https://shop.example" {
                            return filled;
                        }
                    }
                    _ => return filled,
                }
            }
        })
    }

    #[test]
    fn fills_the_matching_item_after_approval_and_never_returns_the_password() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let host = FakeHost::new(true);
        let ext = extension(&gateway, "https://shop.example");
        let response = gateway.handle(&host, &fill_request(None)).unwrap();
        assert_eq!(
            response,
            Response::AgentFilled { origin: "https://shop.example".into(), title: "Shop".into(), username: "Shop-user".into(), outcome: "submitted".into() }
        );
        assert!(!serde_json::to_string(&response).unwrap().contains("secret"));
        assert_eq!(ext.join().unwrap(), vec![("https://shop.example".to_owned(), "Shop-user".to_owned(), "secret-1".to_owned())]);
        assert_eq!(*host.asked.lock().unwrap(), vec!["test https://shop.example Shop"]);
        let records = host.records.lock().unwrap();
        assert_eq!((records[0].outcome.as_str(), records[0].title.as_deref()), ("submitted", Some("Shop")));
        assert!(!serde_json::to_string(&*records).unwrap().contains("secret"));
    }

    #[test]
    fn a_denied_request_fills_nothing() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let host = FakeHost::new(false);
        let ext = extension(&gateway, "https://shop.example");
        assert_eq!(gateway.handle(&host, &fill_request(None)), Some(Response::error(ErrorCode::Denied)));
        // 拡張は、入力の作業を受け取らないまま終わる。
        gateway.channel.run(Job::Locate, Duration::from_millis(1));
        drop(ext);
        assert_eq!(host.records.lock().unwrap()[0].outcome, "denied");
    }

    #[test]
    fn an_item_of_another_site_is_not_found_and_nobody_is_asked() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let host = FakeHost::new(true);
        // ページは別のサイト。エージェントが銀行の項目を名指ししても、入力しない。
        let ext = extension(&gateway, "https://evil.example");
        assert_eq!(gateway.handle(&host, &fill_request(Some("2"))), Some(Response::error(ErrorCode::NotFound)));
        ext.join().unwrap();
        assert!(host.asked.lock().unwrap().is_empty());
    }

    #[test]
    fn several_matches_are_listed_without_passwords() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let host = FakeHost::new(true);
        let ext = extension(&gateway, "https://bank.example");
        match gateway.handle(&host, &fill_request(None)).unwrap() {
            Response::AgentChoose { origin, items } => {
                assert_eq!(origin, "https://bank.example");
                assert_eq!(items.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(), ["2", "3"]);
            }
            other => panic!("{other:?}"),
        }
        ext.join().unwrap();
        assert!(host.asked.lock().unwrap().is_empty());
    }

    #[test]
    fn callers_are_kept_to_their_own_requests() {
        let gateway = Gateway::new(vec![EXTENSION.into()]);
        let host = FakeHost::new(true);
        let not_allowed = Some(Response::error(ErrorCode::NotAllowed));
        // エージェントの窓口は、拡張への作業（パスワードが載る）を受け取れない。
        assert_eq!(gateway.handle(&host, &envelope("agent:test", Request::AgentWait)), not_allowed);
        let forged = Request::AgentResult { job: 1, origin: Some("https://bank.example".into()), tab: Some(1), outcome: None };
        assert_eq!(gateway.handle(&host, &envelope("agent:test", forged)), not_allowed);
        // 拡張は、エージェントの依頼を出せない。
        let fill = Request::AgentFill { via: AgentBrowser::Extension, item: None, submit: true };
        assert_eq!(gateway.handle(&host, &envelope(EXTENSION, fill)), not_allowed);
        // 関係のない要求には触れない。
        assert_eq!(gateway.handle(&host, &envelope(EXTENSION, Request::Status)), None);
    }

    #[test]
    fn a_locked_vault_or_a_missing_extension_stops_early() {
        let gateway = Gateway::new(vec![EXTENSION.into()]);
        let mut host = FakeHost::new(true);
        assert_eq!(gateway.handle(&host, &fill_request(None)), Some(Response::error(ErrorCode::NoBrowser)));
        host.state = VaultState::Locked;
        assert_eq!(gateway.handle(&host, &fill_request(None)), Some(Response::error(ErrorCode::Locked)));
    }
}
