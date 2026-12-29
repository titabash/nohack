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
//! - パスワードは、できるだけエージェントが見ていない別のタブに入れる。同じログイン画面を別のタブで開き、
//!   ユーザー名 → パスワード → 確認コードを最後まで進めてからタブを閉じ、エージェントのタブを行き先へ進める。
//!   エージェントのページにパスワードが載ることはなく、呼び出しが返るときには、入力したページも残っていない。
//!
//! 守れないこと: 別のタブで進められないサイト（別のタブで開き直すとログイン画面にならない、ログインの状態が
//! タブごと、など）では、これまでどおりエージェントのページに入力する。そのパスワードは、送信までの間、
//! ページを自由に読めるエージェントから読める。また、別のタブも同じブラウザの中にあるので、ブラウザ全体を
//! 操作できるエージェントが、ログインの最中にそのタブを見に行くことは止められない。

#![forbid(unsafe_code)]

pub mod cdp;
pub mod channel;
mod password;
mod sign_up;
mod two_factor;

pub use sign_up::NewLogin;

use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use browser_protocol::{
    mask_username, tidy_agent_name, tidy_purpose, web_origin, AgentBrowser, Envelope, ErrorCode, MatchedItem, Request, Response, AGENT_CALLER_PREFIX,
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
/// 別のタブを開く・落ち着くのを待つ・片付ける作業の待ち時間。拡張の側の待ち（10 秒）より長くする。
const SIGN_UP_TIMEOUT: Duration = Duration::from_secs(24);
const APART_TIMEOUT: Duration = Duration::from_secs(16);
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
    /// エージェントが申告した作業の説明（整えたもの）。
    pub purpose: String,
    /// "extension" | "cdp"
    pub via: &'static str,
    pub origin: Option<String>,
    pub title: Option<String>,
    pub username: Option<String>,
    /// 入力したもの: "username" | "password" | "code"。パスキーは "passkey"。
    pub step: Option<&'static str>,
    /// "submitted" | "filled" | "not_submitted" | "watching" | "passkey_created" | "passkey_asserted" | 断った理由
    pub outcome: String,
}

/// 利用者に許可を求めた結果。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    Allowed,
    /// 利用者が断った。
    Denied,
    /// 確認を出したが、時間内に答えがなかった。
    NoAnswer,
    /// 別の確認が出ている最中で、この確認は出さなかった。
    Busy,
}

/// 窓口が、アプリに求めるもの。
pub trait Host: Send + Sync {
    fn state(&self) -> VaultState;
    /// 施錠中のとき、利用者に解錠を頼んで、しばらく待つ。解錠されたら真。
    /// 窓口から解錠はできない。解錠するのは、端末の本人確認を通した利用者だけ。
    fn invite_unlock(&self, _agent: &str) -> bool {
        false
    }
    /// 一覧（パスワードは含まない）。開けなければ None。
    fn items(&self) -> Option<Vec<Item>>;
    /// このエージェントが、このサイトにこの項目でログインしてよいか、利用者に聞く。答えが出るまで待つ。
    /// `purpose` は、エージェントが申告した作業の説明（整えたもの。空のこともある）。
    fn approve(&self, agent: &str, purpose: &str, origin: &str, item: &Item) -> Answer;
    /// 許可のあとに、パスワードを取り出す。項目が変わっていたら None。
    fn password(&self, item: &Item) -> Option<String>;
    /// 許可のあとに、いまの確認コードを作る。設定がなければ None。
    fn code(&self, item: &Item) -> Option<String>;
    /// 確認コードの設定がない項目のために、いま届いているコード（SMS・メールなど）を利用者に入力してもらう。
    /// 入力されたコードは、そのまま 1 回だけ使う（保存も、AI への返信もしない）。入力されなかったら None。
    /// 利用者がブラウザで直接入力するときも None を返す（窓口は、利用者が入力するまでページを止める）。
    fn ask_code(&self, _agent: &str, _purpose: &str, _origin: &str, _item: &Item) -> Option<String> {
        None
    }
    /// このエージェントが、このサイトに新しいアカウントを作ってよいか、利用者に聞く。
    /// `id` は、作りかけのアカウントをやり直すときの、保存済みの項目。
    fn approve_sign_up(&self, _agent: &str, _purpose: &str, _origin: &str, _login: &NewLogin, _id: Option<&str>) -> Answer {
        Answer::Denied
    }
    /// 許可のあとに、新しいログイン情報を保存する（`id` があれば、その項目のパスワードを置き換える）。保存した項目の ID を返す。
    fn save_login(&self, _login: &NewLogin, _id: Option<&str>) -> Option<String> {
        None
    }
    /// いま新しく保存したログイン情報を取り消す。フォームに何も送らずに終わったときだけ呼ぶ。
    fn discard_login(&self, _id: &str) {}
    /// このエージェントが、この項目に 2 段階認証を登録してよいか、利用者に聞く。
    /// `item.has_totp` なら、すでにある設定を置き換えることも伝える。
    fn approve_two_factor(&self, _agent: &str, _purpose: &str, _origin: &str, _item: &Item) -> Answer {
        Answer::Denied
    }
    /// 許可のあとに、2 段階認証の設定（キーか otpauth:// の URI）を項目に保存する。前の設定は失わないようにする。
    /// 保存できたら真。項目が変わっていたら保存しない。
    fn save_two_factor(&self, _item: &Item, _setup: &str) -> bool {
        false
    }
    /// パスキーの作成・ログイン（`request` は PasskeyCreate / PasskeyGet。オリジンは窓口がブラウザの報告から入れた）。
    /// 利用者の許可を取り、署名までここで行う。
    fn passkey(&self, agent: &str, purpose: &str, request: &Request) -> Response;
    fn record(&self, record: &Record);
}

/// ページの様子: 場所と、求めているもの。対象外のページや、読めなかったときは、場所が None。
type Seen = (Option<String>, Option<Step>);

/// エージェントが動かしているページ。
trait Page {
    /// どのブラウザの、どのタブか。許可は、このページにだけ効く。
    fn key(&self) -> String;
    /// ブラウザが報告した、ページの場所と、ページが求めているもの。
    fn locate(&mut self) -> Result<(String, Step), ErrorCode>;
    /// `secret` は、パスワードか確認コード。ユーザー名だけの画面では None。
    /// 別のタブを開いている間は、そのタブに入力する。
    /// 入力したら、そのまま送信する。送信せずに秘密を置いたままにする頼み方は、ない。
    fn fill(&mut self, origin: &str, step: Step, username: &str, secret: Option<&str>) -> Result<String, ErrorCode>;
    /// エージェントのページにパスワードや確認コードを入れたあと、送信が効くのを少し待って、欄に残っているものを消す
    /// （エージェントが読み出せないように）。同じページの見えている欄に残っていた（送信できていない）なら真。
    fn wipe(&mut self) -> bool;
    /// 同じログイン画面を、エージェントが見ていない別のタブで開く。開いたタブの様子を返す。
    fn isolate(&mut self, origin: &str) -> Result<Seen, ErrorCode>;
    /// 送信のあと、別のタブが落ち着くのを待って、その様子を返す。
    fn settle(&mut self) -> Seen;
    /// 別のタブを閉じる。`carry` なら、エージェントのページを、別のタブがいた場所へ進めて、その様子を返す。
    fn finish(&mut self, carry: bool) -> Seen;
    /// 登録フォームに新しいパスワードを入れて送信し、欄に残ったものを消す。どう終わっても、パスワードを残さない。
    /// "submitted" | "still_here" | "not_submitted"。
    fn fill_new(&mut self, origin: &str, username: &str, password: &str) -> Result<String, ErrorCode>;
    /// 2 段階認証の設定画面に確認コードを入れて送信する。"submitted" | "still_here" | "not_submitted"。
    fn enter_code(&mut self, origin: &str, code: &str) -> Result<String, ErrorCode>;
}

struct ExtensionPage<'a> {
    channel: &'a Channel,
    tab: Option<i64>,
    /// ログインを進めている別のタブ。
    apart: Option<i64>,
}

impl ExtensionPage<'_> {
    fn seen(result: Option<JobResult>) -> Seen {
        match result {
            Some(JobResult { origin, outcome, .. }) => (origin, outcome.as_deref().and_then(Step::parse)),
            None => (None, None),
        }
    }
}

impl Page for ExtensionPage<'_> {
    fn key(&self) -> String {
        self.tab.map_or_else(String::new, |tab| tab.to_string())
    }

    fn locate(&mut self) -> Result<(String, Step), ErrorCode> {
        if !self.channel.await_connection(CONNECT) {
            return Err(ErrorCode::NoBrowser);
        }
        // 別の依頼の作業が進んでいる。ブラウザが見つからないのとは違う。
        if self.channel.busy() {
            return Err(ErrorCode::Busy);
        }
        let JobResult { origin, tab, outcome, .. } = self.channel.run(Job::Locate, LOCATE_TIMEOUT).ok_or(ErrorCode::NoBrowser)?;
        let origin = origin.ok_or(ErrorCode::UnsupportedPage)?;
        // 欄がないページで、利用者に許可を求めない。
        let step = outcome.as_deref().and_then(Step::parse).ok_or(ErrorCode::NoField)?;
        self.tab = tab;
        Ok((origin, step))
    }

    fn fill(&mut self, origin: &str, step: Step, username: &str, secret: Option<&str>) -> Result<String, ErrorCode> {
        let tab = self.apart.or(self.tab).ok_or(ErrorCode::NoBrowser)?;
        let secret = secret.map(str::to_owned);
        let job = Job::Fill {
            tab,
            origin: origin.to_owned(),
            username: (step != Step::Code).then(|| username.to_owned()),
            password: if step == Step::Password { secret.clone() } else { None },
            code: if step == Step::Code { secret } else { None },
            submit: true,
        };
        let result = self.channel.run(job, FILL_TIMEOUT).ok_or(ErrorCode::NoBrowser)?;
        outcome(result.outcome.as_deref().unwrap_or(""))
    }

    fn wipe(&mut self) -> bool {
        let Some(tab) = self.tab else { return false };
        self.channel.run(Job::Wipe { tab }, APART_TIMEOUT).is_some_and(|r| r.outcome.as_deref() == Some("left"))
    }

    fn isolate(&mut self, origin: &str) -> Result<Seen, ErrorCode> {
        let tab = self.tab.ok_or(ErrorCode::NoBrowser)?;
        let result = self.channel.run(Job::Isolate { tab, origin: origin.to_owned() }, APART_TIMEOUT).ok_or(ErrorCode::NoBrowser)?;
        self.apart = Some(result.tab.ok_or(ErrorCode::NoBrowser)?);
        Ok(Self::seen(Some(result)))
    }

    fn settle(&mut self) -> Seen {
        match self.apart {
            Some(tab) => Self::seen(self.channel.run(Job::Settle { tab }, APART_TIMEOUT)),
            None => (None, None),
        }
    }

    fn finish(&mut self, carry: bool) -> Seen {
        match (self.apart.take(), self.tab) {
            (Some(tab), Some(agent)) => Self::seen(self.channel.run(Job::Finish { tab, agent, carry }, APART_TIMEOUT)),
            _ => (None, None),
        }
    }

    fn fill_new(&mut self, origin: &str, username: &str, password: &str) -> Result<String, ErrorCode> {
        let tab = self.tab.ok_or(ErrorCode::NoBrowser)?;
        let job = Job::FillNew { tab, origin: origin.to_owned(), username: username.to_owned(), password: password.to_owned() };
        // 返事がなければ、送信されたかどうか分からない。
        let Some(result) = self.channel.run(job, SIGN_UP_TIMEOUT) else { return Ok("still_here".into()) };
        sign_up::ended(result.outcome.as_deref().unwrap_or(""))
    }

    fn enter_code(&mut self, origin: &str, code: &str) -> Result<String, ErrorCode> {
        let tab = self.tab.ok_or(ErrorCode::NoBrowser)?;
        let job = Job::FillSetup { tab, origin: origin.to_owned(), code: code.to_owned() };
        let Some(result) = self.channel.run(job, SIGN_UP_TIMEOUT) else { return Ok("still_here".into()) };
        sign_up::ended(result.outcome.as_deref().unwrap_or(""))
    }
}

/// 見つけたログイン画面: ページ、届き方（"extension" | "cdp"）、ページの場所、求めているもの。
type Found<'a> = Result<(Box<dyn Page + 'a>, &'static str, String, Step), cdp::OpenError>;

/// 別のタブでのログインの終わり方。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum End {
    /// サイトが何も求めなくなった（または、別のサイトへ進んだ）。
    SignedIn,
    /// 入力したものを、もう一度求められた。受け付けられなかった見込み。
    StillAsking,
    /// 確認コードを求められたが、設定が保存されていない。
    NeedsCode,
    /// 送信はしたが、そのあとのページを読めなかった。
    Unknown,
    /// ログインの続きが、別のサイトに移って、そこで次のものを求めている。そこには入力していない。
    MovedSite,
    /// 途中まで進めたが、次の段階を入力できなかった。
    Interrupted,
}

impl End {
    fn name(self) -> &'static str {
        match self {
            End::SignedIn => "signed_in",
            End::StillAsking => "still_asking",
            End::NeedsCode => "needs_code",
            End::Unknown => "unknown",
            End::MovedSite => "moved_site",
            End::Interrupted => "interrupted",
        }
    }
}

/// 別のタブでログインを進めた結果。
enum Apart {
    /// 入力したものと、終わり方。別のタブは閉じて、エージェントのページは行き先へ進めた。
    Done(Vec<Step>, End),
    /// 別のタブでは進められなかった。エージェントのページが求めている、これを入力する。
    InPlace(Step),
}

/// 同じログイン画面を別のタブで開いて、求められるものを順に入力していく。
/// どの道を通っても、別のタブは閉じてから返る。
/// 確認コードを用意する。保存した設定があればそれで作り、なければ利用者に入力してもらう。
fn code_for(host: &dyn Host, agent: &str, purpose: &str, origin: &str, item: &Item) -> Option<String> {
    if item.has_totp { host.code(item) } else { host.ask_code(agent, purpose, origin, item) }
}

fn sign_in_apart(host: &dyn Host, page: &mut dyn Page, agent: &str, purpose: &str, origin: &str, item: &Item, asked: Step) -> Result<Apart, ErrorCode> {
    let Ok((mut at, mut asks)) = page.isolate(origin) else {
        page.finish(false);
        return Ok(Apart::InPlace(asked));
    };
    let mut filled: Vec<Step> = Vec::new();
    let end = loop {
        // 別のサイトへ進んだ。そこには入力しない。
        if at.as_deref() != Some(origin) {
            break match (&at, asks) {
                // 行き先のサイトが、まだ何かを求めている（ユーザー名とパスワードでサイトが分かれている作りなど）。
                (Some(_), Some(_)) => End::MovedSite,
                (Some(_), None) => End::SignedIn,
                (None, _) => End::Unknown,
            };
        }
        let Some(step) = asks else { break End::SignedIn };
        if filled.contains(&step) {
            break End::StillAsking;
        }
        let secret = match step {
            Step::Username => None,
            Step::Password => match host.password(item) {
                Some(password) => Some(password),
                None if filled.is_empty() => {
                    page.finish(false);
                    return Err(gone(host));
                }
                None => break End::Interrupted,
            },
            Step::Code => match code_for(host, agent, purpose, origin, item) {
                Some(code) => Some(code),
                None => break End::NeedsCode,
            },
        };
        // 入力できなかった、または、入力したが送信できなかった（送信の手段が見つからない）。
        if page.fill(origin, step, &item.username, secret.as_deref()).ok().as_deref() != Some("submitted") {
            break if filled.is_empty() { End::Unknown } else { End::Interrupted };
        }
        filled.push(step);
        (at, asks) = page.settle();
    };
    // 何も入力していない（別のタブではログイン画面にならなかった）。エージェントのページはそのままにする。
    if filled.is_empty() {
        page.finish(false);
        return Ok(Apart::InPlace(asked));
    }
    let (back, wants) = page.finish(true);
    // ログインは済んだはずなのに、エージェントのページが同じものをまだ求めている。ログインの状態がタブごとのサイト。
    match wants {
        Some(step) if end == End::SignedIn && back.as_deref() == Some(origin) && filled.contains(&step) => Ok(Apart::InPlace(step)),
        _ => Ok(Apart::Done(filled, end)),
    }
}

/// 許可のあとで、パスワードを取り出せなかった理由。待つ間に施錠されたか、項目が変わった・消えた。
fn gone(host: &dyn Host) -> ErrorCode {
    if host.state() == VaultState::Locked { ErrorCode::Locked } else { ErrorCode::NotFound }
}

/// エージェントが指定した項目。ID（前の応答の候補から）か、ユーザー名（利用者から聞いたもの）。
#[derive(Clone, Copy)]
struct Wanted<'a> {
    id: Option<&'a str>,
    username: Option<&'a str>,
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
        AgentBrowser::Auto => "auto",
    }
}

/// 利用者が許可した、1 回のログイン。
struct Grant {
    agent: String,
    via: &'static str,
    /// 許可したときのページ（[`Page::key`]）。別のブラウザや別のタブには使えない。
    page: String,
    origin: String,
    item: String,
    until: Instant,
    /// もう渡した段階。渡す前に書く（失敗しても、同じ許可で 2 度は渡さない）。
    used: Vec<Step>,
}

impl Grant {
    fn covers(&self, agent: &str, via: &'static str, page: &str, origin: &str, step: Step) -> bool {
        self.agent == agent && self.via == via && self.page == page && self.origin == origin && Instant::now() < self.until && !self.used.contains(&step)
    }
}

pub struct Gateway {
    channel: Channel,
    /// 作業を受け取ってよい拡張。
    extensions: Vec<String>,
    grant: Mutex<Option<Grant>>,
    /// 作りかけのアカウント。
    drafts: Mutex<Vec<sign_up::Draft>>,
    /// 2 段階認証の登録の途中。
    pending: Mutex<Vec<two_factor::Pending>>,
    /// パスキーの依頼を受け付けているページ。
    watches: cdp::Watches,
}

impl Gateway {
    pub fn new(extensions: Vec<String>) -> Self {
        Self { channel: Channel::default(), extensions, grant: Mutex::default(), drafts: Mutex::default(), pending: Mutex::default(), watches: cdp::Watches::default() }
    }

    /// エージェントに関わる要求なら処理して応答を返す。それ以外は None。
    pub fn handle(&self, host: &Arc<dyn Host>, envelope: &Envelope) -> Option<Response> {
        let from_extension = self.extensions.contains(&envelope.caller);
        // 名前は自己申告。窓口（MCP）を通さずにつないだ相手のものも、画面と記録に出せる形にする。
        let agent = envelope.caller.strip_prefix(AGENT_CALLER_PREFIX).map(tidy_agent_name);
        let agent = agent.as_deref();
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
                    other: None,
                    carry: false,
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
                    other: None,
                    carry: false,
                },
                Some((job, Job::LocateNew { username })) => Response::AgentJob {
                    job,
                    action: "locate_new".into(),
                    tab: None,
                    origin: None,
                    username: Some(username),
                    password: None,
                    code: None,
                    submit: false,
                    other: None,
                    carry: false,
                },
                Some((job, Job::FillNew { tab, origin, username, password })) => Response::AgentJob {
                    job,
                    action: "fill_new".into(),
                    tab: Some(tab),
                    origin: Some(origin),
                    username: Some(username),
                    password: Some(password),
                    code: None,
                    submit: true,
                    other: None,
                    carry: false,
                },
                Some((job, Job::LocateSetup { coded })) => Response::AgentJob {
                    job,
                    action: if coded { "locate_setup_or_code" } else { "locate_setup" }.into(),
                    tab: None,
                    origin: None,
                    username: None,
                    password: None,
                    code: None,
                    submit: false,
                    other: None,
                    carry: false,
                },
                Some((job, Job::FillSetup { tab, origin, code })) => Response::AgentJob {
                    job,
                    action: "fill_setup".into(),
                    tab: Some(tab),
                    origin: Some(origin),
                    username: None,
                    password: None,
                    code: Some(code),
                    submit: true,
                    other: None,
                    carry: false,
                },
                Some((job, apart)) => {
                    let (action, tab, origin, other, carry) = match apart {
                        Job::Isolate { tab, origin } => ("isolate", tab, Some(origin), None, false),
                        Job::Settle { tab } => ("settle", tab, None, None, false),
                        Job::Wipe { tab } => ("wipe", tab, None, None, false),
                        Job::Finish { tab, agent, carry } => ("finish", tab, None, Some(agent), carry),
                        Job::Locate | Job::Fill { .. } | Job::LocateNew { .. } | Job::FillNew { .. } | Job::LocateSetup { .. } | Job::FillSetup { .. } => unreachable!("handled above"),
                    };
                    Response::AgentJob {
                        job,
                        action: action.into(),
                        tab: Some(tab),
                        origin,
                        username: None,
                        password: None,
                        code: None,
                        submit: false,
                        other,
                        carry,
                    }
                }
                None => Response::AgentIdle,
            },
            Request::AgentResult { job, origin, tab, outcome, hints, setup } if from_extension => {
                self.channel.deliver(*job, JobResult { origin: origin.clone(), tab: *tab, outcome: outcome.clone(), hints: hints.clone(), setup: setup.clone() });
                Response::AgentIdle
            }
            Request::AgentFill { via, item, username, purpose, .. } => match agent {
                Some(agent) => {
                    let wanted = Wanted { id: item.as_deref(), username: username.as_deref() };
                    self.fill(host.as_ref(), agent, &tidy_purpose(purpose), via, wanted)
                }
                None => Response::error(ErrorCode::NotAllowed),
            },
            Request::AgentSignUp { via, username, max_length, symbols, purpose } => match agent {
                Some(agent) => {
                    let asked = password::Asked { max_length: *max_length, symbols: symbols.clone() };
                    self.sign_up(host.as_ref(), agent, &tidy_purpose(purpose), via, username, &asked)
                }
                None => Response::error(ErrorCode::NotAllowed),
            },
            Request::AgentTwoFactor { via, item, username, purpose } => match agent {
                Some(agent) => self.two_factor(host.as_ref(), agent, &tidy_purpose(purpose), via, item.as_deref(), username.as_deref()),
                None => Response::error(ErrorCode::NotAllowed),
            },
            Request::AgentPasskey { via, purpose } => match agent {
                Some(agent) => self.passkey(host, agent, &tidy_purpose(purpose), via),
                None => Response::error(ErrorCode::NotAllowed),
            },
            Request::AgentWait | Request::AgentResult { .. } => Response::error(ErrorCode::NotAllowed),
            // エージェントが、利用者に何も聞かずに確かめられるのは、アプリが動いているかと、開いているかだけ。
            Request::Status if agent.is_some() => {
                let state = host.state();
                Response::Status { exists: state != VaultState::NoVault, unlocked: state == VaultState::Unlocked }
            }
            _ => return None,
        })
    }

    fn fill(&self, host: &dyn Host, agent: &str, purpose: &str, via: &AgentBrowser, wanted: Wanted<'_>) -> Response {
        let mut record =
            Record { agent: agent.to_owned(), purpose: purpose.to_owned(), via: via_name(via), origin: None, title: None, username: None, step: None, outcome: String::new() };
        let response = match self.fill_inner(host, agent, purpose, via, wanted, &mut record) {
            Ok(response) => response,
            Err(code) => Response::error(code),
        };
        record.outcome = match &response {
            Response::AgentFilled { outcome, .. } | Response::AgentSignedIn { outcome, .. } => outcome.clone(),
            Response::AgentChoose { .. } => "choose_item".into(),
            Response::AgentPages { .. } => "choose_page".into(),
            Response::Error { code } => code_name(*code),
            _ => String::new(),
        };
        host.record(&record);
        response
    }

    /// ログイン画面を開いているページを見つける。（ページ、届き方、ページの場所、求めているもの）を返す。
    fn find_login(&self, via: &AgentBrowser) -> Found<'_> {
        let extension = || -> Found<'_> {
            let mut page = ExtensionPage { channel: &self.channel, tab: None, apart: None };
            let (origin, step) = page.locate()?;
            Ok((Box::new(page), "extension", origin, step))
        };
        let direct = |endpoint: Option<&str>, target: Option<&str>| -> Found<'_> {
            let (page, origin, step) = cdp::CdpPage::open_login(endpoint, target)?;
            Ok((Box::new(page), "cdp", origin, step))
        };
        match via {
            AgentBrowser::Extension => extension(),
            AgentBrowser::Cdp { endpoint, target } => direct(endpoint.as_deref(), target.as_deref()),
            // エージェントが動かすブラウザは、たいていデバッグ接続を受け付けている。まずそこを探す。
            // そこにログイン画面がなく、拡張がつながっていれば、拡張のあるブラウザを見る。
            AgentBrowser::Auto => match direct(None, None) {
                Err(cdp::OpenError::Failed(first)) if self.channel.connected() => extension().map_err(|second| match second {
                    cdp::OpenError::Failed(ErrorCode::NoBrowser) => first.into(),
                    other => other,
                }),
                found => found,
            },
        }
    }

    /// Vault が開いていることを確かめる。施錠中なら、利用者に解錠を頼んで待つ。
    fn unlocked(&self, host: &dyn Host, agent: &str) -> Result<(), ErrorCode> {
        match host.state() {
            VaultState::Unlocked => Ok(()),
            VaultState::NoVault => Err(ErrorCode::NoVault),
            VaultState::Locked if host.invite_unlock(agent) && host.state() == VaultState::Unlocked => Ok(()),
            VaultState::Locked => Err(ErrorCode::Locked),
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn fill_inner(
        &self,
        host: &dyn Host,
        agent: &str,
        purpose: &str,
        via: &AgentBrowser,
        wanted: Wanted<'_>,
        record: &mut Record,
    ) -> Result<Response, ErrorCode> {
        if host.state() == VaultState::NoVault {
            return Err(ErrorCode::NoVault);
        }
        let (mut page, via, origin, mut step) = match self.find_login(via) {
            Ok(found) => found,
            Err(cdp::OpenError::Choose(pages)) => return Ok(Response::AgentPages { pages }),
            Err(cdp::OpenError::Failed(code)) => return Err(code),
        };
        record.via = via;
        // 正規化して変わる値や、対象外のページ（https 以外など）は受け付けない。
        if web_origin(&origin).as_deref() != Some(origin.as_str()) {
            return Err(ErrorCode::UnsupportedPage);
        }
        record.origin = Some(origin.clone());
        record.step = Some(step.name());
        // 施錠中なら、ログイン画面が開いていると分かってから、利用者に解錠を頼んで待つ
        // （欄のないページのために、利用者を呼び出さない）。
        if host.state() == VaultState::Locked {
            // 施錠をまたいで、前の許可を使わせない。
            self.set_grant(None);
        }
        self.unlocked(host, agent)?;
        let mut matching: Vec<Item> = host
            .items()
            .ok_or(ErrorCode::Unavailable)?
            .into_iter()
            .filter(|i| web_origin(&i.url).as_deref() == Some(origin.as_str()))
            .collect();
        // ユーザー名で指定されたら、そのサイトの項目のうち、ユーザー名が一致する 1 つを使う。
        // 一致がない・決まらないときは、項目がないのと同じ応答にする（当て推量で、保存しているアカウントを探らせない）。
        let named = match (wanted.id, wanted.username.map(str::trim).filter(|name| !name.is_empty())) {
            (None, Some(name)) => {
                let mut same = matching.iter().filter(|i| i.username.eq_ignore_ascii_case(name));
                match (same.next(), same.next()) {
                    (Some(item), None) => Some(item.id.clone()),
                    _ => return Err(ErrorCode::NotFound),
                }
            }
            _ => None,
        };
        let wanted = wanted.id.or(named.as_deref());
        // すでに許可されたログインの続きなら、その項目を使う。この段階は、ここで使い切る
        // （同時に来た依頼や、失敗したあとのやり直しに、同じ許可で 2 度は渡さない）。
        let key = page.key();
        let granted = {
            let mut grant = self.grant.lock().unwrap_or_else(|e| e.into_inner());
            grant.as_mut().filter(|g| g.covers(agent, via, &key, &origin, step) && wanted.is_none_or(|w| w == g.item)).map(|g| {
                g.used.push(step);
                g.item.clone()
            })
        };
        let item = match (granted.as_deref().or(wanted), matching.len()) {
            // 別のサイトの項目を指定されても、存在しないのと同じ応答にする。
            (Some(id), _) => matching.into_iter().find(|i| i.id == id).ok_or(ErrorCode::NotFound)?,
            (None, 0) => return Err(ErrorCode::NotFound),
            (None, 1) => matching.remove(0),
            (None, _) => {
                let items = matching.into_iter().map(|i| MatchedItem { id: i.id, title: i.title, username: mask_username(&i.username), brand: None, icon: String::new() }).collect();
                return Ok(Response::AgentChoose { origin, items });
            }
        };
        record.title = Some(item.title.clone());
        record.username = Some(item.username.clone());
        if granted.is_none() {
            match host.approve(agent, purpose, &origin, &item) {
                Answer::Allowed => {}
                Answer::Denied => return Err(ErrorCode::Denied),
                Answer::NoAnswer => return Err(ErrorCode::NoAnswer),
                Answer::Busy => return Err(ErrorCode::Busy),
            }
            // 前のログインの許可は、ここで終わり。
            self.set_grant(None);
        }
        // 許可をもらったばかりなら、エージェントが見ていない別のタブで最後まで進める。
        if granted.is_none() {
            match sign_in_apart(host, page.as_mut(), agent, purpose, &origin, &item, step)? {
                Apart::Done(filled, end) => {
                    // このログインは終わり。許可は残さない（続きを頼まれたら、もう一度利用者に聞く）。
                    record.step = filled.last().map(|s| s.name());
                    let steps = filled.iter().map(|s| s.name().to_owned()).collect();
                    return Ok(Response::AgentSignedIn { origin, title: item.title, username: item.username, steps, outcome: end.name().into() });
                }
                Apart::InPlace(now) => {
                    step = now;
                    record.step = Some(step.name());
                }
            }
            // エージェントのページに 1 段階ずつ入れる。続きの段階のために、許可を覚えておく。
            self.set_grant(Some(Grant { agent: agent.to_owned(), via, page: key, origin: origin.clone(), item: item.id.clone(), until: Instant::now() + GRANT, used: vec![step] }));
        }
        let done = self.fill_in_place(host, page.as_mut(), agent, purpose, &origin, &item, step);
        if done.is_err() {
            // 途中で止まった許可を、残さない。
            self.set_grant(None);
        }
        Ok(Response::AgentFilled { origin, title: item.title, username: item.username, step: step.name().into(), outcome: done? })
    }

    fn set_grant(&self, grant: Option<Grant>) {
        *self.grant.lock().unwrap_or_else(|e| e.into_inner()) = grant;
    }

    /// エージェントのページに、1 段階だけ入力する。
    #[allow(clippy::too_many_arguments)]
    fn fill_in_place(&self, host: &dyn Host, page: &mut dyn Page, agent: &str, purpose: &str, origin: &str, item: &Item, step: Step) -> Result<String, ErrorCode> {
        let secret = match step {
            Step::Username => None,
            Step::Password => Some(host.password(item).ok_or_else(|| gone(host))?),
            Step::Code => Some(code_for(host, agent, purpose, origin, item).ok_or(ErrorCode::NoCode)?),
        };
        let filled = page.fill(origin, step, &item.username, secret.as_deref());
        // エージェントのページに秘密を残さない。途中で失敗したときも消す。
        let left = secret.is_some() && page.wipe();
        let mut outcome = filled?;
        if secret.is_some() && (left || outcome == "filled") {
            outcome = "not_submitted".into();
        }
        Ok(outcome)
    }

    /// エージェントのページで、パスキーの依頼を受け付け始める。
    fn passkey(&self, host: &Arc<dyn Host>, agent: &str, purpose: &str, via: &AgentBrowser) -> Response {
        let mut record =
            Record { agent: agent.to_owned(), purpose: purpose.to_owned(), via: via_name(via), origin: None, title: None, username: None, step: Some("passkey"), outcome: String::new() };
        // 拡張のあるブラウザでは、拡張がいつでもページの依頼を中継している。
        let extension = matches!(via, AgentBrowser::Extension) && self.channel.await_connection(CONNECT)
            || matches!(via, AgentBrowser::Auto) && self.channel.connected();
        let direct = match via {
            AgentBrowser::Extension => None,
            AgentBrowser::Cdp { endpoint, target } => Some((endpoint.as_deref(), target.as_deref())),
            AgentBrowser::Auto => Some((None, None)),
        };
        // 拡張のないブラウザでは、デバッグ接続でページの依頼を受ける。（ページの場所、受け付ける秒数）
        let watching: Result<(String, u64), ErrorCode> = match direct {
            None if extension => Ok((String::new(), 0)),
            None => Err(ErrorCode::NoBrowser),
            Some(_) if self.unlocked(host.as_ref(), agent).is_err() => {
                Err(if host.state() == VaultState::Locked { ErrorCode::Locked } else { ErrorCode::NoVault })
            }
            Some((endpoint, target)) => {
                let (watcher, name, why) = (Arc::clone(host), agent.to_owned(), purpose.to_owned());
                let handler = move |request: Request| {
                    let response = watcher.passkey(&name, &why, &request);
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
                    watcher.record(&Record { agent: name.clone(), purpose: why.clone(), via: "cdp", origin, title: None, username: None, step: Some("passkey"), outcome });
                    response
                };
                match cdp::watch(endpoint, target, &self.watches, MAX_WATCHES, WATCH, Arc::new(handler)) {
                    Ok(origin) => Ok((origin, WATCH.as_secs())),
                    // おまかせで、デバッグ接続のブラウザを決められなくても、拡張がつながっていればそれで足りる。
                    Err(_) if extension => Ok((String::new(), 0)),
                    Err(cdp::OpenError::Choose(pages)) => {
                        record.outcome = "choose_page".into();
                        host.record(&record);
                        return Response::AgentPages { pages };
                    }
                    Err(cdp::OpenError::Failed(code)) => Err(code),
                }
            }
        };
        let response = match watching {
            Ok((origin, seconds)) => {
                record.origin = Some(origin.clone()).filter(|o| !o.is_empty());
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
        state: Mutex<VaultState>,
        /// 解錠を頼まれたら、開けるか。
        unlocks: bool,
        allow: bool,
        /// 利用者が確認コードの入力欄に入れる値。None なら入力しない。
        typed: Option<&'static str>,
        asked: Mutex<Vec<String>>,
        records: Mutex<Vec<Record>>,
    }

    fn fake(allow: bool) -> (Arc<FakeHost>, Arc<dyn Host>) {
        let host = Arc::new(FakeHost { state: Mutex::new(VaultState::Unlocked), unlocks: false, allow, typed: None, asked: Mutex::default(), records: Mutex::default() });
        (Arc::clone(&host), host)
    }

    fn fake_typing(allow: bool, code: &'static str) -> (Arc<FakeHost>, Arc<dyn Host>) {
        let host = Arc::new(FakeHost { state: Mutex::new(VaultState::Unlocked), unlocks: false, allow, typed: Some(code), asked: Mutex::default(), records: Mutex::default() });
        (Arc::clone(&host), host)
    }

    impl Host for FakeHost {
        fn state(&self) -> VaultState {
            *self.state.lock().unwrap()
        }
        fn invite_unlock(&self, agent: &str) -> bool {
            self.asked.lock().unwrap().push(format!("unlock for {agent}"));
            if self.unlocks {
                *self.state.lock().unwrap() = VaultState::Unlocked;
            }
            self.unlocks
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
        fn approve(&self, agent: &str, _purpose: &str, origin: &str, item: &Item) -> Answer {
            self.asked.lock().unwrap().push(format!("{agent} {origin} {}", item.title));
            if self.allow { Answer::Allowed } else { Answer::Denied }
        }
        fn password(&self, item: &Item) -> Option<String> {
            Some(format!("secret-{}", item.id))
        }
        fn code(&self, item: &Item) -> Option<String> {
            item.has_totp.then(|| "123456".to_owned())
        }
        fn ask_code(&self, agent: &str, _purpose: &str, origin: &str, item: &Item) -> Option<String> {
            self.asked.lock().unwrap().push(format!("code {agent} {origin} {}", item.title));
            self.typed.map(str::to_owned)
        }
        fn passkey(&self, _agent: &str, _purpose: &str, _request: &Request) -> Response {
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
        envelope(agent, Request::AgentFill { via: AgentBrowser::Extension, item: item.map(str::to_owned), username: None, submit: true, purpose: String::new() })
    }

    fn fill_request(item: Option<&str>) -> Envelope {
        fill_from("agent:test", item)
    }

    /// 入力の作業で受け取った（ユーザー名、パスワード、確認コード）。
    type Filled = (Option<String>, Option<String>, Option<String>);

    /// エージェントのタブと、ログインを進める別のタブ。
    const AGENT_TAB: i64 = 5;
    const APART_TAB: i64 = 9;

    /// 拡張の役の、別のタブのふるまい。
    #[derive(Clone, Copy)]
    struct ApartScript {
        /// 別のタブが求めるもの。開いたとき、そのあとは送信のたびに、順に答える（尽きたら "no_field"）。
        /// 空なら、別のタブは開けない。
        asks: &'static [&'static str],
        /// 別のタブを片付けたあと、エージェントのタブが求めるもの。
        after: &'static str,
        /// エージェントのページで送信が効かず、欄に値が残るか。
        left: bool,
    }

    /// 別のタブを開けない拡張。エージェントのタブに入力する、これまでの形になる。
    const IN_PLACE: ApartScript = ApartScript { asks: &[], after: "no_field", left: false };

    /// 拡張の役。前面のタブは `origin` にあり、聞かれるたびに `steps` を順に答える（尽きたら最後のものを繰り返す）。
    /// 作業が来なくなったら、エージェントのタブで受け取った入力を返して終わる。
    fn extension(gateway: &Arc<Gateway>, origin: &'static str, steps: &'static [&'static str]) -> std::thread::JoinHandle<Vec<Filled>> {
        let both = extension_apart(gateway, origin, steps, IN_PLACE);
        std::thread::spawn(move || both.join().unwrap().0)
    }

    /// 拡張の役。（エージェントのタブで受け取った入力、別のタブで受け取った入力と片付けの記録）を返す。
    fn extension_apart(
        gateway: &Arc<Gateway>,
        origin: &'static str,
        steps: &'static [&'static str],
        apart: ApartScript,
    ) -> std::thread::JoinHandle<(Vec<Filled>, Vec<String>)> {
        let gateway = Arc::clone(gateway);
        // 先に 1 回「待つ」を出して、つながっていることにする。
        gateway.channel.wait(Duration::from_millis(1));
        std::thread::spawn(move || {
            let (_, host) = fake(true);
            let (mut filled, mut log, mut asked, mut seen, mut open) = (Vec::new(), Vec::new(), 0, 0, false);
            let next = |seen: &mut usize| {
                *seen += 1;
                apart.asks.get(*seen - 1).copied().unwrap_or("no_field")
            };
            loop {
                match gateway.handle(&host, &envelope(EXTENSION, Request::AgentWait)).unwrap() {
                    Response::AgentJob { job, action, tab, origin: to, username, password, code, other, carry, .. } => {
                        let answer = |tab: Option<i64>, outcome: &str| Request::AgentResult {
                            job,
                            origin: Some(origin.into()),
                            tab,
                            outcome: Some(outcome.into()),
                            hints: None, setup: None,
                        };
                        let result = match action.as_str() {
                            "locate" => {
                                let step = steps[asked.min(steps.len() - 1)];
                                asked += 1;
                                answer(Some(AGENT_TAB), step)
                            }
                            "wipe" => {
                                assert_eq!(tab, Some(AGENT_TAB), "only the agent's page is wiped");
                                log.push("wipe".to_owned());
                                answer(None, if apart.left { "left" } else { "cleared" })
                            }
                            "isolate" if apart.asks.is_empty() => Request::AgentResult { job, origin: None, tab: None, outcome: None, hints: None, setup: None },
                            "isolate" => {
                                assert_eq!((tab, to.as_deref(), open), (Some(AGENT_TAB), Some(origin), false));
                                open = true;
                                log.push("open".to_owned());
                                answer(Some(APART_TAB), next(&mut seen))
                            }
                            "settle" => {
                                assert_eq!((tab, open), (Some(APART_TAB), true));
                                answer(None, next(&mut seen))
                            }
                            "finish" => {
                                assert_eq!((tab, other, open), (Some(APART_TAB), Some(AGENT_TAB), true));
                                open = false;
                                log.push(format!("close carry={carry}"));
                                answer(None, apart.after)
                            }
                            _ => {
                                assert_eq!(to.as_deref(), Some(origin));
                                if tab == Some(APART_TAB) {
                                    assert!(open, "the tab apart is filled only while it is open");
                                    let what = [("username", &username), ("password", &password), ("code", &code)];
                                    log.extend(what.iter().filter_map(|(name, value)| value.as_ref().map(|v| format!("{name}={v}"))));
                                } else {
                                    assert_eq!(tab, Some(AGENT_TAB));
                                    filled.push((username, password, code));
                                }
                                Request::AgentResult { job, origin: None, tab: None, outcome: Some("submitted".into()), hints: None, setup: None }
                            }
                        };
                        gateway.handle(&host, &envelope(EXTENSION, result)).unwrap();
                    }
                    _ => {
                        assert!(!open, "the tab apart is closed before the work ends");
                        return (filled, log);
                    }
                }
            }
        })
    }

    fn signed_in(steps: &[&str], outcome: &str) -> Response {
        Response::AgentSignedIn {
            origin: "https://shop.example".into(),
            title: "Shop".into(),
            username: "Shop-user".into(),
            steps: steps.iter().map(|s| (*s).to_owned()).collect(),
            outcome: outcome.into(),
        }
    }

    #[test]
    fn a_whole_login_runs_in_a_tab_apart_with_one_approval() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (fake, host) = fake(true);
        let script = ApartScript { asks: &["username", "password", "code"], after: "no_field", left: false };
        let ext = extension_apart(&gateway, "https://shop.example", &["username"], script);
        let response = gateway.handle(&host, &fill_request(None)).unwrap();
        assert_eq!(response, signed_in(&["username", "password", "code"], "signed_in"));
        assert!(!serde_json::to_string(&response).unwrap().contains("secret"));
        let (in_place, log) = ext.join().unwrap();
        // エージェントのタブには、何も入力していない。
        assert!(in_place.is_empty());
        assert_eq!(
            log,
            ["open", "username=Shop-user", "username=Shop-user", "password=secret-1", "code=123456", "close carry=true"]
        );
        assert_eq!(fake.asked.lock().unwrap().len(), 1);
        let records = fake.records.lock().unwrap();
        assert_eq!((records.len(), records[0].outcome.as_str(), records[0].step), (1, "signed_in", Some("code")));
        // 許可は使い切り。続きを頼まれたら、もう一度聞く。
        assert!(gateway.grant.lock().unwrap().is_none());
    }

    #[test]
    fn a_login_the_site_does_not_accept_is_reported_and_not_retried() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (fake, host) = fake(true);
        // パスワードを送ったあと、もう一度パスワードを求められる。
        let script = ApartScript { asks: &["password", "password"], after: "password", left: false };
        let ext = extension_apart(&gateway, "https://shop.example", &["password"], script);
        assert_eq!(gateway.handle(&host, &fill_request(None)).unwrap(), signed_in(&["password"], "still_asking"));
        let (in_place, log) = ext.join().unwrap();
        assert!(in_place.is_empty());
        assert_eq!(log, ["open", "username=Shop-user", "password=secret-1", "close carry=true"]);
        assert_eq!(fake.asked.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_code_the_item_cannot_make_stops_the_login_at_the_code_step() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (_, host) = fake(true);
        let script = ApartScript { asks: &["password", "code"], after: "code", left: false };
        let ext = extension_apart(&gateway, "https://bank.example", &["password"], script);
        let response = gateway.handle(&host, &fill_request(Some("2"))).unwrap();
        assert!(matches!(&response, Response::AgentSignedIn { steps, outcome, .. } if steps == &["password"] && outcome == "needs_code"));
        let (in_place, log) = ext.join().unwrap();
        assert!(in_place.is_empty());
        assert_eq!(log, ["open", "username=Bank-user", "password=secret-2", "close carry=true"]);
    }

    #[test]
    fn a_site_that_shows_no_form_in_another_tab_is_filled_in_place() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (_, host) = fake(true);
        // 別のタブで開き直すと、ログイン画面にならない。
        let script = ApartScript { asks: &["no_field"], after: "no_field", left: false };
        let ext = extension_apart(&gateway, "https://shop.example", &["password"], script);
        assert_eq!(gateway.handle(&host, &fill_request(None)).unwrap(), filled("https://shop.example", "Shop", "password"));
        let (in_place, log) = ext.join().unwrap();
        assert_eq!(in_place, vec![(Some("Shop-user".to_owned()), Some("secret-1".to_owned()), None)]);
        // 別のタブには何も入れず、エージェントのタブも動かさない。
        assert_eq!(log, ["open", "close carry=false", "wipe"]);
    }

    #[test]
    fn a_site_whose_session_stays_in_its_tab_is_filled_in_place_afterwards() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (fake, host) = fake(true);
        // 別のタブではログインできたが、エージェントのタブは、まだパスワードを求めている。
        let script = ApartScript { asks: &["password"], after: "password", left: false };
        let ext = extension_apart(&gateway, "https://shop.example", &["password"], script);
        assert_eq!(gateway.handle(&host, &fill_request(None)).unwrap(), filled("https://shop.example", "Shop", "password"));
        let (in_place, log) = ext.join().unwrap();
        assert_eq!(in_place, vec![(Some("Shop-user".to_owned()), Some("secret-1".to_owned()), None)]);
        assert_eq!(log, ["open", "username=Shop-user", "password=secret-1", "close carry=true", "wipe"]);
        // 利用者に聞くのは 1 回だけ。
        assert_eq!(fake.asked.lock().unwrap().len(), 1);
    }

    #[test]
    fn a_secret_the_page_did_not_take_is_wiped_and_reported() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (_, host) = fake(true);
        let script = ApartScript { asks: &[], after: "password", left: true };
        let ext = extension_apart(&gateway, "https://shop.example", &["password"], script);
        let response = gateway.handle(&host, &fill_request(None)).unwrap();
        assert!(matches!(&response, Response::AgentFilled { outcome, .. } if outcome == "not_submitted"));
        assert_eq!(ext.join().unwrap().1, ["wipe"]);
    }

    #[test]
    fn a_denied_login_opens_no_tab() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (_, host) = fake(false);
        let script = ApartScript { asks: &["password"], after: "no_field", left: false };
        let ext = extension_apart(&gateway, "https://shop.example", &["password"], script);
        assert_eq!(gateway.handle(&host, &fill_request(None)).unwrap(), Response::error(ErrorCode::Denied));
        assert_eq!(ext.join().unwrap(), (vec![], vec![]));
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
    fn an_approval_does_not_reach_another_page() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (fake, host) = fake(true);
        let ext = extension(&gateway, "https://shop.example", &["username", "password"]);
        gateway.handle(&host, &fill_request(None)).unwrap();
        // 許可したのは、別のタブだったことにする。同じ名前・同じサイトでも、もう一度聞く。
        gateway.grant.lock().unwrap().as_mut().unwrap().page = "another tab".into();
        gateway.handle(&host, &fill_request(None)).unwrap();
        assert_eq!(fake.asked.lock().unwrap().len(), 2);
        assert_eq!(ext.join().unwrap().len(), 2);
    }

    #[test]
    fn a_failed_step_ends_the_approval() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (fake, host) = fake(true);
        let ext = extension(&gateway, "https://bank.example", &["username", "code", "password"]);
        gateway.handle(&host, &fill_request(Some("2"))).unwrap();
        // 確認コードは入力されなかった。
        assert_eq!(gateway.handle(&host, &fill_request(Some("2"))), Some(Response::error(ErrorCode::NoCode)));
        assert!(gateway.grant.lock().unwrap().is_none());
        let before = fake.asked.lock().unwrap().len();
        gateway.handle(&host, &fill_request(Some("2"))).unwrap();
        assert_eq!(fake.asked.lock().unwrap().len(), before + 1, "the password needs a new approval");
        ext.join().unwrap();
    }

    #[test]
    fn locking_ends_the_approval() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let fake = Arc::new(FakeHost { state: Mutex::new(VaultState::Unlocked), unlocks: true, allow: true, typed: None, asked: Mutex::default(), records: Mutex::default() });
        let host: Arc<dyn Host> = fake.clone();
        let ext = extension(&gateway, "https://shop.example", &["username", "password"]);
        gateway.handle(&host, &fill_request(None)).unwrap();
        *fake.state.lock().unwrap() = VaultState::Locked;
        gateway.handle(&host, &fill_request(None)).unwrap();
        assert_eq!(*fake.asked.lock().unwrap(), ["test https://shop.example Shop", "unlock for test", "test https://shop.example Shop"]);
        ext.join().unwrap();
    }

    #[test]
    fn a_code_the_user_does_not_enter_stops_the_fill_with_no_code() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        // 利用者は、アプリで入力しなかった（ブラウザで直接入力する）。
        let (fake, host) = fake(true);
        let ext = extension(&gateway, "https://bank.example", &["code"]);
        assert_eq!(gateway.handle(&host, &fill_request(Some("2"))), Some(Response::error(ErrorCode::NoCode)));
        assert!(ext.join().unwrap().is_empty());
        // 許可のあとに、コードを頼んだ。
        assert_eq!(fake.asked.lock().unwrap().len(), 2);
    }

    #[test]
    fn a_code_typed_by_the_user_is_used_once_and_never_returned() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (fake, host) = fake_typing(true, "654321");
        let ext = extension(&gateway, "https://bank.example", &["code"]);
        let response = gateway.handle(&host, &fill_request(Some("2"))).unwrap();
        assert!(matches!(response, Response::AgentFilled { ref step, .. } if step == "code"));
        assert!(!serde_json::to_string(&response).unwrap().contains("654321"));
        assert!(!serde_json::to_string(&*fake.records.lock().unwrap()).unwrap().contains("654321"));
        assert!(ext.join().unwrap().iter().any(|filled| filled.2.as_deref() == Some("654321")));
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
                // 許可の前なので、ユーザー名は手がかりだけ（そのままは返さない）。
                assert!(items.iter().all(|i| i.username.is_empty() || i.username.contains("•••")));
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
        let forged = Request::AgentResult { job: 1, origin: Some("https://bank.example".into()), tab: Some(1), outcome: None, hints: None, setup: None };
        assert_eq!(gateway.handle(&host, &envelope("agent:test", forged)), not_allowed);
        // 拡張は、エージェントの依頼を出せない。
        let fill = Request::AgentFill { via: AgentBrowser::Extension, item: None, username: None, submit: true, purpose: String::new() };
        assert_eq!(gateway.handle(&host, &envelope(EXTENSION, fill)), not_allowed);
        assert_eq!(gateway.handle(&host, &envelope(EXTENSION, Request::AgentPasskey { via: AgentBrowser::Extension, purpose: String::new() })), not_allowed);
        // 関係のない要求には触れない。
        assert_eq!(gateway.handle(&host, &envelope(EXTENSION, Request::Status)), None);
        // エージェントは、利用者に何も聞かずに、開いているかどうかだけを確かめられる。
        assert_eq!(gateway.handle(&host, &envelope("agent:test", Request::Status)), Some(Response::Status { exists: true, unlocked: true }));
    }

    #[test]
    fn a_locked_vault_or_a_missing_extension_stops_early() {
        let gateway = Gateway::new(vec![EXTENSION.into()]);
        let (_, host) = fake(true);
        assert_eq!(gateway.handle(&host, &fill_request(None)), Some(Response::error(ErrorCode::NoBrowser)));
        let passkey = envelope("agent:test", Request::AgentPasskey { via: AgentBrowser::Extension, purpose: String::new() });
        assert_eq!(gateway.handle(&host, &passkey), Some(Response::error(ErrorCode::NoBrowser)));
        let none: Arc<dyn Host> =
            Arc::new(FakeHost { state: Mutex::new(VaultState::NoVault), unlocks: false, allow: true, typed: None, asked: Mutex::default(), records: Mutex::default() });
        assert_eq!(gateway.handle(&none, &fill_request(None)), Some(Response::error(ErrorCode::NoVault)));
        // この端末の外のデバッグ接続では、パスキーも受け付けない。
        let far = AgentBrowser::Cdp { endpoint: Some("http://192.168.1.5:9222".into()), target: None };
        assert_eq!(gateway.handle(&host, &envelope("agent:test", Request::AgentPasskey { via: far, purpose: String::new() })), Some(Response::error(ErrorCode::BadRequest)));
    }

    fn locked(unlocks: bool) -> (Arc<FakeHost>, Arc<dyn Host>) {
        let host =
            Arc::new(FakeHost { state: Mutex::new(VaultState::Locked), unlocks, allow: true, typed: None, asked: Mutex::default(), records: Mutex::default() });
        (Arc::clone(&host), host)
    }

    #[test]
    fn a_locked_vault_asks_the_user_to_unlock_and_then_goes_on() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (fake, host) = locked(true);
        assert_eq!(gateway.handle(&host, &envelope("agent:test", Request::Status)), Some(Response::Status { exists: true, unlocked: false }));
        let ext = extension(&gateway, "https://shop.example", &["password"]);
        assert_eq!(gateway.handle(&host, &fill_request(None)).unwrap(), filled("https://shop.example", "Shop", "password"));
        ext.join().unwrap();
        // 解錠を頼んでから、いつもどおり許可を求める。解錠は許可の代わりにならない。
        assert_eq!(*fake.asked.lock().unwrap(), vec!["unlock for test", "test https://shop.example Shop"]);
    }

    #[test]
    fn a_vault_that_stays_locked_gives_nothing() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (fake, host) = locked(false);
        let ext = extension(&gateway, "https://shop.example", &["password"]);
        assert_eq!(gateway.handle(&host, &fill_request(None)), Some(Response::error(ErrorCode::Locked)));
        assert!(ext.join().unwrap().is_empty());
        assert_eq!(*fake.asked.lock().unwrap(), vec!["unlock for test"]);
    }

    #[test]
    fn nobody_is_asked_to_unlock_for_a_page_without_a_login_form() {
        let gateway = Arc::new(Gateway::new(vec![EXTENSION.into()]));
        let (fake, host) = locked(true);
        let ext = extension(&gateway, "https://shop.example", &["no_field"]);
        assert_eq!(gateway.handle(&host, &fill_request(None)), Some(Response::error(ErrorCode::NoField)));
        ext.join().unwrap();
        assert!(fake.asked.lock().unwrap().is_empty());
    }
}
