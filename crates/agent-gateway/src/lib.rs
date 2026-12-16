//! AI エージェントからの依頼を受けて、ブラウザにログイン情報を入力する。
//!
//! 守ること:
//! - エージェントに認証情報を返さない。応答は「入力した」か、断った理由だけ。
//! - どのサイトかは、ブラウザの報告で決める。エージェントの言い分は使わない。
//! - 項目の URL のオリジンが、開いているページのオリジンと完全に一致するときだけ入力する。
//! - 入力の前に、利用者の許可を取る。1 回の許可で入れるのは、そのログインの続き
//!   （ユーザー名 → パスワード → 確認コード）だけ。同じエージェント・同じサイト・同じ項目で、3 分以内、各 1 回。
//! - パスキーは、署名だけをページに返す。秘密鍵はブラウザにもエージェントにも渡らない。
//! - 何をしたかを記録する（認証情報は記録しない）。
//!
//! 守れないこと: 入力したパスワードは、ページの中にある。ページを自由に読めるエージェントは、
//! 送信までの間に読み取れる。入力と送信を続けて行うことで、その時間を短くするだけ。

#![forbid(unsafe_code)]

pub mod cdp;
pub mod channel;

use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use browser_protocol::{
    web_origin, AgentBrowser, Envelope, ErrorCode, MatchedItem, Request, Response, AGENT_CALLER_PREFIX,
};
use serde::Serialize;

use channel::{Channel, Job, JobResult};

/// 拡張の「待つ」を、作業がないまま返すまでの時間。中継プログラムの待ち時間（45 秒）より短くする。
#[cfg(not(test))]
const WAIT: Duration = Duration::from_secs(25);
#[cfg(test)]
const WAIT: Duration = Duration::from_millis(400);
const LOCATE_TIMEOUT: Duration = Duration::from_secs(8);
const FILL_TIMEOUT: Duration = Duration::from_secs(15);
/// 拡張がつながるのを待つ時間。
#[cfg(not(test))]
const CONNECT: Duration = Duration::from_secs(6);
#[cfg(test)]
const CONNECT: Duration = Duration::from_millis(50);
/// 1 回の許可で、ログインの続きを入力できる時間。
const GRANT: Duration = Duration::from_secs(180);
/// パスキーの依頼を、エージェントのページで受け付ける時間。
const WATCH: Duration = Duration::from_secs(600);
const MAX_WATCHES: usize = 4;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Item {
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: String,
    /// 確認コード（2FA）の設定が保存されているか。
    pub has_totp: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VaultState {
    NoVault,
    Locked,
    Unlocked,
}

/// ログイン画面が求めているもの。ブラウザの報告で決まる。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Step {
    Username,
    Password,
    Code,
}

impl Step {
    pub fn name(self) -> &'static str {
        match self {
            Step::Username => "username",
            Step::Password => "password",
            Step::Code => "code",
        }
    }

    fn parse(name: &str) -> Option<Self> {
        [Step::Username, Step::Password, Step::Code].into_iter().find(|s| s.name() == name)
    }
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
    /// 入力したもの: "username" | "password" | "code"。パスキーは "passkey"。
    pub step: Option<&'static str>,
    /// "submitted" | "filled" | "watching" | "passkey_created" | "passkey_asserted" | 断った理由
    pub outcome: String,
}

/// 窓口が、アプリに求めるもの。
pub trait Host: Send + Sync {
    fn state(&self) -> VaultState;
    /// 一覧（パスワードは含まない）。開けなければ None。
    fn items(&self) -> Option<Vec<Item>>;
    /// このエージェントが、このサイトにこの項目でログインしてよいか、利用者に聞く。答えが出るまで待つ。
    fn approve(&self, agent: &str, origin: &str, item: &Item) -> bool;
    /// 許可のあとに、パスワードを取り出す。項目が変わっていたら None。
    fn password(&self, item: &Item) -> Option<String>;
    /// 許可のあとに、いまの確認コードを作る。設定がなければ None。
    fn code(&self, item: &Item) -> Option<String>;
    /// パスキーの作成・ログイン（`request` は PasskeyCreate / PasskeyGet。オリジンは窓口がブラウザの報告から入れた）。
    /// 利用者の許可を取り、署名までここで行う。
    fn passkey(&self, agent: &str, request: &Request) -> Response;
    fn record(&self, record: &Record);
}

/// エージェントが動かしているページ。
trait Page {
    /// ブラウザが報告した、ページの場所と、ページが求めているもの。
    fn locate(&mut self) -> Result<(String, Step), ErrorCode>;
    /// `secret` は、パスワードか確認コード。ユーザー名だけの画面では None。
    fn fill(&mut self, origin: &str, step: Step, username: &str, secret: Option<&str>, submit: bool) -> Result<String, ErrorCode>;
}

struct ExtensionPage<'a> {
    channel: &'a Channel,
    tab: Option<i64>,
}

impl Page for ExtensionPage<'_> {
    fn locate(&mut self) -> Result<(String, Step), ErrorCode> {
        if !self.channel.await_connection(CONNECT) {
            return Err(ErrorCode::NoBrowser);
        }
        let JobResult { origin, tab, outcome } = self.channel.run(Job::Locate, LOCATE_TIMEOUT).ok_or(ErrorCode::NoBrowser)?;
        let origin = origin.ok_or(ErrorCode::UnsupportedPage)?;
        // 欄がないページで、利用者に許可を求めない。
        let step = outcome.as_deref().and_then(Step::parse).ok_or(ErrorCode::NoField)?;
        self.tab = tab;
        Ok((origin, step))
    }

    fn fill(&mut self, origin: &str, step: Step, username: &str, secret: Option<&str>, submit: bool) -> Result<String, ErrorCode> {
        let tab = self.tab.ok_or(ErrorCode::NoBrowser)?;
        let secret = secret.map(str::to_owned);
        let job = Job::Fill {
            tab,
            origin: origin.to_owned(),
            username: (step != Step::Code).then(|| username.to_owned()),
            password: if step == Step::Password { secret.clone() } else { None },
            code: if step == Step::Code { secret } else { None },
            submit,
        };
        let result = self.channel.run(job, FILL_TIMEOUT).ok_or(ErrorCode::NoBrowser)?;
        outcome(result.outcome.as_deref().unwrap_or(""))
    }
}

/// 入力の結果の名前を、応答に直す。
fn outcome(name: &str) -> Result<String, ErrorCode> {
    match name {
        "submitted" | "filled" => Ok(name.to_owned()),
        "no_field" => Err(ErrorCode::NoField),
        "navigated" | "changed" => Err(ErrorCode::Navigated),
        _ => Err(ErrorCode::NoBrowser),
    }
}

fn code_name(code: ErrorCode) -> String {
    serde_json::to_value(code).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default()
}

fn via_name(via: &AgentBrowser) -> &'static str {
    match via {
        AgentBrowser::Extension => "extension",
        AgentBrowser::Cdp { .. } => "cdp",
    }
}

/// 利用者が許可した、1 回のログイン。
struct Grant {
    agent: String,
    via: &'static str,
    origin: String,
    item: String,
    until: Instant,
    used: Vec<Step>,
}

impl Grant {
    fn covers(&self, agent: &str, via: &'static str, origin: &str, step: Step) -> bool {
        self.agent == agent && self.via == via && self.origin == origin && Instant::now() < self.until && !self.used.contains(&step)
    }
}

pub struct Gateway {
    channel: Channel,
    /// 作業を受け取ってよい拡張。
    extensions: Vec<String>,
    grant: Mutex<Option<Grant>>,
    /// パスキーの依頼を受け付けているページ。
    watches: Arc<Mutex<HashSet<String>>>,
}

impl Gateway {
    pub fn new(extensions: Vec<String>) -> Self {
        Self { channel: Channel::default(), extensions, grant: Mutex::default(), watches: Arc::default() }
    }

    /// エージェントに関わる要求なら処理して応答を返す。それ以外は None。
    pub fn handle(&self, host: &Arc<dyn Host>, envelope: &Envelope) -> Option<Response> {
        let from_extension = self.extensions.contains(&envelope.caller);
        let agent = envelope.caller.strip_prefix(AGENT_CALLER_PREFIX);
        Some(match &envelope.request {
            Request::AgentWait if from_extension => match self.channel.wait(WAIT) {
                Some((job, Job::Locate)) => Response::AgentJob {
                    job,
                    action: "locate".into(),
                    tab: None,
                    origin: None,
                    username: None,
                    password: None,
                    code: None,
                    submit: false,
                },
                Some((job, Job::Fill { tab, origin, username, password, code, submit })) => Response::AgentJob {
                    job,
                    action: "fill".into(),
                    tab: Some(tab),
                    origin: Some(origin),
                    username,
                    password,
                    code,
                    submit,
                },
                None => Response::AgentIdle,
            },
            Request::AgentResult { job, origin, tab, outcome } if from_extension => {
                self.channel.deliver(*job, JobResult { origin: origin.clone(), tab: *tab, outcome: outcome.clone() });
                Response::AgentIdle
            }
            Request::AgentFill { via, item, submit } => match agent {
                Some(agent) => self.fill(host.as_ref(), agent, via, item.as_deref(), *submit),
                None => Response::error(ErrorCode::NotAllowed),
            },
            Request::AgentPasskey { via } => match agent {
                Some(agent) => self.passkey(host, agent, via),
                None => Response::error(ErrorCode::NotAllowed),
            },
            Request::AgentWait | Request::AgentResult { .. } => Response::error(ErrorCode::NotAllowed),
            _ => return None,
        })
    }

    fn fill(&self, host: &dyn Host, agent: &str, via: &AgentBrowser, wanted: Option<&str>, submit: bool) -> Response {
        let mut record =
            Record { agent: agent.to_owned(), via: via_name(via), origin: None, title: None, username: None, step: None, outcome: String::new() };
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
        let (origin, step) = page.locate()?;
        // 正規化して変わる値や、対象外のページ（https 以外など）は受け付けない。
        if web_origin(&origin).as_deref() != Some(origin.as_str()) {
            return Err(ErrorCode::UnsupportedPage);
        }
        record.origin = Some(origin.clone());
        record.step = Some(step.name());
        let mut matching: Vec<Item> = host
            .items()
            .ok_or(ErrorCode::Unavailable)?
            .into_iter()
            .filter(|i| web_origin(&i.url).as_deref() == Some(origin.as_str()))
            .collect();
        // すでに許可されたログインの続きなら、その項目を使う。
        let via = via_name(via);
        let granted = {
            let grant = self.grant.lock().unwrap_or_else(|e| e.into_inner());
            grant.as_ref().filter(|g| g.covers(agent, via, &origin, step) && wanted.is_none_or(|w| w == g.item)).map(|g| g.item.clone())
        };
        let item = match (granted.as_deref().or(wanted), matching.len()) {
            // 別のサイトの項目を指定されても、存在しないのと同じ応答にする。
            (Some(id), _) => matching.into_iter().find(|i| i.id == id).ok_or(ErrorCode::NotFound)?,
            (None, 0) => return Err(ErrorCode::NotFound),
            (None, 1) => matching.remove(0),
            (None, _) => {
                let items = matching.into_iter().map(|i| MatchedItem { id: i.id, title: i.title, username: i.username }).collect();
                return Ok(Response::AgentChoose { origin, items });
            }
        };
        record.title = Some(item.title.clone());
        record.username = Some(item.username.clone());
        // 確認コードの設定がなければ、許可を求める前に断る。
        if step == Step::Code && !item.has_totp {
            return Err(ErrorCode::NoCode);
        }
        if granted.is_none() {
            if !host.approve(agent, &origin, &item) {
                return Err(ErrorCode::Denied);
            }
            let grant = Grant { agent: agent.to_owned(), via, origin: origin.clone(), item: item.id.clone(), until: Instant::now() + GRANT, used: Vec::new() };
            *self.grant.lock().unwrap_or_else(|e| e.into_inner()) = Some(grant);
        }
        let secret = match step {
            Step::Username => None,
            Step::Password => Some(host.password(&item).ok_or(ErrorCode::NotFound)?),
            Step::Code => Some(host.code(&item).ok_or(ErrorCode::NoCode)?),
        };
        let outcome = page.fill(&origin, step, &item.username, secret.as_deref(), submit)?;
        // 同じものを、同じ許可で 2 度は入れない。
        if let Some(grant) = self.grant.lock().unwrap_or_else(|e| e.into_inner()).as_mut().filter(|g| g.item == item.id) {
            grant.used.push(step);
        }
        Ok(Response::AgentFilled { origin, title: item.title, username: item.username, step: step.name().into(), outcome })
    }

    /// エージェントのページで、パスキーの依頼を受け付け始める。
    fn passkey(&self, host: &Arc<dyn Host>, agent: &str, via: &AgentBrowser) -> Response {
        let mut record =
            Record { agent: agent.to_owned(), via: via_name(via), origin: None, title: None, username: None, step: Some("passkey"), outcome: String::new() };
        let result = match via {
            // 拡張のあるブラウザでは、拡張がいつでもページの依頼を中継している。
            AgentBrowser::Extension if self.channel.await_connection(CONNECT) => Ok(String::new()),
            AgentBrowser::Extension => Err(ErrorCode::NoBrowser),
            AgentBrowser::Cdp { .. } if host.state() != VaultState::Unlocked => {
                Err(if host.state() == VaultState::Locked { ErrorCode::Locked } else { ErrorCode::NoVault })
            }
            AgentBrowser::Cdp { endpoint, target } => {
                let (watcher, name) = (Arc::clone(host), agent.to_owned());
                let handler = move |request: Request| {
                    let response = watcher.passkey(&name, &request);
                    let origin = match &request {
                        Request::PasskeyCreate { origin, .. } | Request::PasskeyGet { origin, .. } => Some(origin.clone()),
                        _ => None,
                    };
                    let outcome = match &response {
                        Response::PasskeyCreated { .. } => "passkey_created".to_owned(),
                        Response::PasskeyAsserted { .. } => "passkey_asserted".to_owned(),
                        Response::Error { code } => format!("passkey_{}", code_name(*code)),
                        _ => String::new(),
                    };
                    watcher.record(&Record { agent: name.clone(), via: "cdp", origin, title: None, username: None, step: Some("passkey"), outcome });
                    response
                };
                match cdp::watch(endpoint, target.as_deref(), &self.watches, MAX_WATCHES, WATCH, Box::new(handler)) {
                    Ok(origin) => Ok(origin),
                    Err(cdp::OpenError::Choose(pages)) => {
                        record.outcome = "choose_page".into();
                        host.record(&record);
                        return Response::AgentPages { pages };
                    }
                    Err(cdp::OpenError::Failed(code)) => Err(code),
                }
            }
        };
        let response = match result {
            Ok(origin) => {
                record.origin = Some(origin.clone()).filter(|o| !o.is_empty());
                let seconds = if matches!(via, AgentBrowser::Cdp { .. }) { WATCH.as_secs() } else { 0 };
                Response::AgentWatching { origin, seconds }
            }
            Err(code) => Response::error(code),
        };
        record.outcome = match &response {
            Response::Error { code } => code_name(*code),
            _ => "watching".into(),
        };
        host.record(&record);
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const EXTENSION: &str = "chrome-extension://abc/";

    struct FakeHost {
        state: VaultState,
        allow: bool,
        asked: Mutex<Vec<String>>,
        records: Mutex<Vec<Record>>,
    }

    fn fake(allow: bool) -> (Arc<FakeHost>, Arc<dyn Host>) {
        let host = Arc::new(FakeHost { state: VaultState::Unlocked, allow, asked: Mutex::default(), records: Mutex::default() });
        (Arc::clone(&host), host)
    }

    impl Host for FakeHost {
        fn state(&self) -> VaultState {
            self.state
        }
        fn items(&self) -> Option<Vec<Item>> {
            let item = |id: &str, title: &str, url: &str| Item {
                id: id.into(),
                title: title.into(),
                username: format!("{title}-user"),
                url: url.into(),
                has_totp: id == "1",
            };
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
        fn code(&self, item: &Item) -> Option<String> {
            item.has_totp.then(|| "123456".to_owned())
        }
        fn passkey(&self, _agent: &str, _request: &Request) -> Response {
            Response::error(ErrorCode::Denied)
        }
        fn record(&self, record: &Record) {
            self.records.lock().unwrap().push(record.clone());
        }
    }

    fn envelope(caller: &str, request: Request) -> Envelope {
        Envelope { caller: caller.into(), request }
    }

    fn fill_from(agent: &str, item: Option<&str>) -> Envelope {
        envelope(agent, Request::AgentFill { via: AgentBrowser::Extension, item: item.map(str::to_owned), submit: true })
    }

    fn fill_request(item: Option<&str>) -> Envelope {
        fill_from("agent:test", item)
    }

    /// 入力の作業で受け取った（ユーザー名、パスワード、確認コード）。
    type Filled = (Option<String>, Option<String>, Option<String>);

    /// 拡張の役。前面のタブは `origin` にあり、聞かれるたびに `steps` を順に答える（尽きたら最後のものを繰り返す）。
    /// 作業が来なくなったら、受け取った入力を返して終わる。
    fn extension(gateway: &Arc<Gateway>, origin: &'static str, steps: &'static [&'static str]) -> std::thread::JoinHandle<Vec<Filled>> {
        let gateway = Arc::clone(gateway);
        // 先に 1 回「待つ」を出して、つながっていることにする。
        gateway.channel.wait(Duration::from_millis(1));
        std::thread::spawn(move || {
            let (_, host) = fake(true);
            let (mut filled, mut asked) = (Vec::new(), 0);
            loop {
                match gateway.handle(&host, &envelope(EXTENSION, Request::AgentWait)).unwrap() {
                    Response::AgentJob { job, action, tab, origin: to, username, password, code, .. } => {
                        let result = if action == "locate" {
                            let step = steps[asked.min(steps.len() - 1)];
                            asked += 1;
                            Request::AgentResult { job, origin: Some(origin.into()), tab: Some(5), outcome: Some(step.into()) }
                        } else {
                            assert_eq!((tab, to.as_deref()), (Some(5), Some(origin)));
                            filled.push((username, password, code));
                            Request::AgentResult { job, origin: None, tab: None, outcome: Some("submitted".into()) }
                        };
                        gateway.handle(&host, &envelope(EXTENSION, result)).unwrap();
                    }
                    _ => return filled,
                }
            }
        })
    }

    fn filled(origin: &str, title: &str, step: &str) -> Response {
        Response::AgentFilled { origin: origin.into(), title: title.into(), username: format!("{title}-user"), step: step.into(), outcome: "submitted".into() }
    }

    #[test]
    fn fills_the_matching_item_after_approval_and_never_returns_the_password() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (fake, host) = fake(true);
        let ext = extension(&gateway, "https://shop.example", &["password"]);
        let response = gateway.handle(&host, &fill_request(None)).unwrap();
        assert_eq!(response, filled("https://shop.example", "Shop", "password"));
        assert!(!serde_json::to_string(&response).unwrap().contains("secret"));
        assert_eq!(ext.join().unwrap(), vec![(Some("Shop-user".to_owned()), Some("secret-1".to_owned()), None)]);
        assert_eq!(*fake.asked.lock().unwrap(), vec!["test https://shop.example Shop"]);
        let records = fake.records.lock().unwrap();
        assert_eq!((records[0].outcome.as_str(), records[0].title.as_deref(), records[0].step), ("submitted", Some("Shop"), Some("password")));
        assert!(!serde_json::to_string(&*records).unwrap().contains("secret"));
    }

    #[test]
    fn one_approval_covers_the_steps_of_one_login_and_nothing_else() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (fake, host) = fake(true);
        let ext = extension(&gateway, "https://shop.example", &["username", "password", "code", "password", "password"]);
        // ユーザー名だけの画面 → パスワード → 確認コード。聞かれるのは最初の 1 回。
        for step in ["username", "password", "code"] {
            assert_eq!(gateway.handle(&host, &fill_request(None)).unwrap(), filled("https://shop.example", "Shop", step));
        }
        assert_eq!(fake.asked.lock().unwrap().len(), 1);
        // 同じものをもう一度入れるには、もう一度の許可が要る。
        assert_eq!(gateway.handle(&host, &fill_request(None)).unwrap(), filled("https://shop.example", "Shop", "password"));
        assert_eq!(fake.asked.lock().unwrap().len(), 2);
        // 別のエージェントは、その許可を使えない。
        gateway.grant.lock().unwrap().as_mut().unwrap().used.clear();
        assert_eq!(gateway.handle(&host, &fill_from("agent:other", None)).unwrap(), filled("https://shop.example", "Shop", "password"));
        assert_eq!(fake.asked.lock().unwrap().last().unwrap(), "other https://shop.example Shop");
        let user = || Some("Shop-user".to_owned());
        assert_eq!(
            ext.join().unwrap(),
            vec![
                (user(), None, None),
                (user(), Some("secret-1".into()), None),
                (None, None, Some("123456".into())),
                (user(), Some("secret-1".into()), None),
                (user(), Some("secret-1".into()), None),
            ]
        );
        assert!(!serde_json::to_string(&*fake.records.lock().unwrap()).unwrap().contains("123456"));
    }

    #[test]
    fn a_code_is_refused_without_asking_when_the_item_has_none() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (fake, host) = fake(true);
        let ext = extension(&gateway, "https://bank.example", &["code"]);
        assert_eq!(gateway.handle(&host, &fill_request(Some("2"))), Some(Response::error(ErrorCode::NoCode)));
        assert!(ext.join().unwrap().is_empty());
        assert!(fake.asked.lock().unwrap().is_empty());
    }

    #[test]
    fn a_denied_request_fills_nothing() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (fake, host) = fake(false);
        let ext = extension(&gateway, "https://shop.example", &["password"]);
        assert_eq!(gateway.handle(&host, &fill_request(None)), Some(Response::error(ErrorCode::Denied)));
        assert!(ext.join().unwrap().is_empty());
        assert_eq!(fake.records.lock().unwrap()[0].outcome, "denied");
        assert!(gateway.grant.lock().unwrap().is_none());
    }

    #[test]
    fn an_item_of_another_site_is_not_found_and_nobody_is_asked() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (fake, host) = fake(true);
        // ページは別のサイト。エージェントが銀行の項目を名指ししても、入力しない。
        let ext = extension(&gateway, "https://evil.example", &["password"]);
        assert_eq!(gateway.handle(&host, &fill_request(Some("2"))), Some(Response::error(ErrorCode::NotFound)));
        assert!(ext.join().unwrap().is_empty());
        assert!(fake.asked.lock().unwrap().is_empty());
    }

    #[test]
    fn a_page_without_fields_asks_nobody() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (fake, host) = fake(true);
        let ext = extension(&gateway, "https://shop.example", &["no_field"]);
        assert_eq!(gateway.handle(&host, &fill_request(None)), Some(Response::error(ErrorCode::NoField)));
        ext.join().unwrap();
        assert!(fake.asked.lock().unwrap().is_empty());
    }

    #[test]
    fn several_matches_are_listed_without_passwords() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (fake, host) = fake(true);
        let ext = extension(&gateway, "https://bank.example", &["password"]);
        match gateway.handle(&host, &fill_request(None)).unwrap() {
            Response::AgentChoose { origin, items } => {
                assert_eq!(origin, "https://bank.example");
                assert_eq!(items.iter().map(|i| i.id.as_str()).collect::<Vec<_>>(), ["2", "3"]);
            }
            other => panic!("{other:?}"),
        }
        ext.join().unwrap();
        assert!(fake.asked.lock().unwrap().is_empty());
    }

    #[test]
    fn callers_are_kept_to_their_own_requests() {
        let gateway = Gateway::new(vec![EXTENSION.into()]);
        let (_, host) = fake(true);
        let not_allowed = Some(Response::error(ErrorCode::NotAllowed));
        // エージェントの窓口は、拡張への作業（パスワードが載る）を受け取れない。
        assert_eq!(gateway.handle(&host, &envelope("agent:test", Request::AgentWait)), not_allowed);
        let forged = Request::AgentResult { job: 1, origin: Some("https://bank.example".into()), tab: Some(1), outcome: None };
        assert_eq!(gateway.handle(&host, &envelope("agent:test", forged)), not_allowed);
        // 拡張は、エージェントの依頼を出せない。
        let fill = Request::AgentFill { via: AgentBrowser::Extension, item: None, submit: true };
        assert_eq!(gateway.handle(&host, &envelope(EXTENSION, fill)), not_allowed);
        assert_eq!(gateway.handle(&host, &envelope(EXTENSION, Request::AgentPasskey { via: AgentBrowser::Extension })), not_allowed);
        // 関係のない要求には触れない。
        assert_eq!(gateway.handle(&host, &envelope(EXTENSION, Request::Status)), None);
    }

    #[test]
    fn a_locked_vault_or_a_missing_extension_stops_early() {
        let gateway = Gateway::new(vec![EXTENSION.into()]);
        let (_, host) = fake(true);
        assert_eq!(gateway.handle(&host, &fill_request(None)), Some(Response::error(ErrorCode::NoBrowser)));
        let passkey = envelope("agent:test", Request::AgentPasskey { via: AgentBrowser::Extension });
        assert_eq!(gateway.handle(&host, &passkey), Some(Response::error(ErrorCode::NoBrowser)));
        let locked: Arc<dyn Host> = Arc::new(FakeHost { state: VaultState::Locked, allow: true, asked: Mutex::default(), records: Mutex::default() });
        assert_eq!(gateway.handle(&locked, &fill_request(None)), Some(Response::error(ErrorCode::Locked)));
        // この端末の外のデバッグ接続では、パスキーも受け付けない。
        let far = AgentBrowser::Cdp { endpoint: "http://192.168.1.5:9222".into(), target: None };
        assert_eq!(gateway.handle(&host, &envelope("agent:test", Request::AgentPasskey { via: far })), Some(Response::error(ErrorCode::BadRequest)));
    }
}
