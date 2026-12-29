//! 拡張のないブラウザへの入力。ブラウザのデバッグ接続（Chrome DevTools Protocol）を使う。
//!
//! - つなぐ先は、この端末の中（127.0.0.1 / localhost / ::1）だけ。
//! - ページの場所は、ブラウザが報告するフレームの URL から取る。ページの中のスクリプトには聞かない。
//! - 欄を探すスクリプトは、ページのスクリプトから切り離した世界（isolated world）で動かす。
//!   ページが組み込みの関数を書き換えていても、影響を受けない。
//! - パスワードと確認コードは `Input.insertText`（キー入力の代わり）でだけ渡す。スクリプトの文面には入れない。
//!   文面は、同じブラウザにつないでいる他の接続から見えることがあるため。

use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use browser_protocol::{web_origin, AgentPage, ErrorCode, PasswordHints, Request, Response, TwoFactorPage};

use crate::Step;
use serde_json::{json, Value};
use tungstenite::{Message, WebSocket};

const TIMEOUT: Duration = Duration::from_secs(8);
/// ページが落ち着くのを待つ、いちばん長い時間。
const ARRIVE: Duration = Duration::from_secs(10);
const POLL: Duration = Duration::from_millis(250);
/// エージェントのページに入力したあと、送信が効くのを待つ、いちばん長い時間。過ぎたら、欄の中身を消す。
const BEFORE_WIPE: Duration = Duration::from_secs(3);
/// 登録の送信のあと、欄を消してから、さらにページが進むのを待つ時間（アカウントの作成は時間がかかることがある）。
const AFTER_WIPE: Duration = Duration::from_secs(8);
/// 欄が見えているページを、落ち着いたと見なすまでの時間。
const SETTLED: Duration = Duration::from_millis(600);
/// 欄のないページを、ログインが済んだと見なすまでの時間。読み込み直したページと、同じ読み込みのままのページ。
const NO_FIELD: Duration = Duration::from_millis(1200);
const NO_FIELD_SAME_PAGE: Duration = Duration::from_millis(2500);

pub enum OpenError {
    /// ページが複数あって、どれか決められない。
    Choose(Vec<AgentPage>),
    Failed(ErrorCode),
}

impl From<ErrorCode> for OpenError {
    fn from(code: ErrorCode) -> Self {
        Self::Failed(code)
    }
}

/// `http://127.0.0.1:9222` や `ws://localhost:9222/devtools/browser/…` から、つなぐ先を取り出す。
/// この端末の中でなければ None。
pub fn local_endpoint(endpoint: &str) -> Option<(String, u16)> {
    let rest = ["http://", "ws://"].iter().find_map(|scheme| endpoint.strip_prefix(scheme))?;
    let authority = rest.split('/').next()?;
    let (host, port) = authority.rsplit_once(':')?;
    let port: u16 = port.parse().ok()?;
    matches!(host, "127.0.0.1" | "localhost" | "[::1]").then(|| (host.to_owned(), port))
}

fn connect(host: &str, port: u16) -> Option<TcpStream> {
    let address = (host.trim_matches(|c| c == '[' || c == ']'), port).to_socket_addrs().ok()?.find(|a| a.ip().is_loopback())?;
    let stream = TcpStream::connect_timeout(&address, Duration::from_secs(3)).ok()?;
    stream.set_read_timeout(Some(TIMEOUT)).ok()?;
    stream.set_write_timeout(Some(TIMEOUT)).ok()?;
    Some(stream)
}

/// プロセスのコマンドラインから、デバッグ接続のポートを取り出す。ブラウザ本体でなければ None。
/// `--remote-debugging-port=0`（空いているポートを使う）のときは、プロファイルの置き場にブラウザが書く
/// `DevToolsActivePort` から読む。`read` は、そのファイルを読む関数。
fn debugging_port(command: &str, read: &dyn Fn(&std::path::Path) -> Option<String>) -> Option<u16> {
    // 描画などの子プロセスは対象外。
    if command.contains("--type=") {
        return None;
    }
    let value = |flag: &str| command.split_once(flag).map(|(_, rest)| rest);
    let digits: String = value("--remote-debugging-port=")?.chars().take_while(char::is_ascii_digit).collect();
    match digits.parse::<u16>().ok()? {
        0 => {
            let rest = value("--user-data-dir=")?;
            // 引用符つきならその中。そうでなければ、次のオプションの手前まで（場所に空白が入ることがある）。
            let dir = match rest.strip_prefix('"') {
                Some(quoted) => quoted.split('"').next()?,
                None => rest.split(" --").next()?.trim(),
            };
            let file = read(&std::path::Path::new(dir).join("DevToolsActivePort"))?;
            file.lines().next()?.trim().parse().ok().filter(|port| *port != 0)
        }
        port => Some(port),
    }
}

/// 動いているプロセスのコマンドライン。
fn process_commands() -> Vec<String> {
    use std::process::{Command, Stdio};
    #[cfg(not(windows))]
    let mut command = {
        let mut command = Command::new("/bin/ps");
        // 自分（この利用者）のプロセスだけを見る。ほかの利用者が「ブラウザ」を名乗るプロセスを置いても、相手にしない。
        command.args(["-xww", "-o", "command="]);
        command
    };
    #[cfg(windows)]
    let mut command = {
        let mut command = Command::new("powershell.exe");
        command.args(["-NoProfile", "-NonInteractive", "-Command", "$s = (Get-Process -Id $PID).SessionId; Get-CimInstance Win32_Process -Filter \"SessionId = $s\" | ForEach-Object { $_.CommandLine }"]);
        command
    };
    let Ok(output) = command.stdin(Stdio::null()).stderr(Stdio::null()).output() else { return Vec::new() };
    String::from_utf8_lossy(&output.stdout).lines().map(str::to_owned).collect()
}

/// この端末で、デバッグ接続を受け付けているブラウザのポート。
fn discover() -> Vec<u16> {
    let read = |path: &std::path::Path| std::fs::read_to_string(path).ok();
    let mut ports: Vec<u16> = process_commands().iter().filter_map(|command| debugging_port(command, &read)).collect();
    ports.sort_unstable();
    ports.dedup();
    ports
}

const LOCALHOST: &str = "127.0.0.1";

/// 探す先のブラウザ。`endpoint` があればそれだけ。なければ、この端末で見つかったもの全部。
fn browsers(endpoint: Option<&str>) -> Result<Vec<(String, u16)>, ErrorCode> {
    match endpoint.filter(|e| !e.is_empty()) {
        Some(endpoint) => Ok(vec![local_endpoint(endpoint).ok_or(ErrorCode::BadRequest)?]),
        None => Ok(discover().into_iter().map(|port| (LOCALHOST.to_owned(), port)).collect()),
    }
}

/// ブラウザのページのうち、Web のページ（入力の対象になりうるもの）。どのブラウザのものかを付ける。
fn web_pages(browsers: &[(String, u16)]) -> Vec<(String, u16, AgentPage)> {
    let mut all = Vec::new();
    for (host, port) in browsers {
        for mut page in pages(host, *port).unwrap_or_default() {
            if web_origin(&page.url).is_some() {
                page.endpoint = Some(format!("http://{host}:{port}"));
                all.push((host.clone(), *port, page));
            }
        }
    }
    all
}

/// 候補が複数あって決められないときの答え。
/// 候補が 1 つのブラウザの中ならページの一覧。複数のブラウザにまたがるなら、ブラウザの接続先だけ
/// （エージェントが動かしていないブラウザで開いているページの場所を、エージェントに教えないため）。
fn choose(candidates: Vec<AgentPage>) -> OpenError {
    let mut endpoints: Vec<Option<String>> = candidates.iter().map(|page| page.endpoint.clone()).collect();
    endpoints.sort();
    endpoints.dedup();
    if endpoints.len() <= 1 {
        // 選ぶのに要るのは、ID と、どのページかが分かる場所まで。問い合わせ文字列や # 以降には、
        // リセット用のトークンや認可コードが載っていることがあるので、エージェントには返さない。
        let listed = candidates.into_iter().map(|page| AgentPage { url: without_query(&page.url), ..page }).collect();
        return OpenError::Choose(listed);
    }
    OpenError::Choose(endpoints.into_iter().map(|endpoint| AgentPage { id: String::new(), url: String::new(), endpoint }).collect())
}

/// URL から、問い合わせ文字列と # 以降を除く。
fn without_query(url: &str) -> String {
    url.split(['?', '#']).next().unwrap_or_default().to_owned()
}

/// 開いているページの一覧（`/json/list`）。
fn pages(host: &str, port: u16) -> Option<Vec<AgentPage>> {
    let mut stream = connect(host, port)?;
    write!(stream, "GET /json/list HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n\r\n").ok()?;
    // ブラウザは接続を閉じないことがあるので、長さ（Content-Length）の分だけ読む。
    let mut reader = BufReader::new(stream.take(4 * 1024 * 1024));
    let mut line = String::new();
    reader.read_line(&mut line).ok()?;
    if !line.starts_with("HTTP/1.1 200") {
        return None;
    }
    let mut length = None;
    loop {
        line.clear();
        reader.read_line(&mut line).ok()?;
        let header = line.trim_end();
        if header.is_empty() {
            break;
        }
        if let Some((name, value)) = header.split_once(':') {
            if name.eq_ignore_ascii_case("content-length") {
                length = value.trim().parse::<usize>().ok();
            }
        }
    }
    let mut body = vec![0; length?];
    reader.read_exact(&mut body).ok()?;
    let list: Vec<Value> = serde_json::from_slice(&body).ok()?;
    Some(
        list.iter()
            .filter(|t| t["type"] == "page")
            .filter_map(|t| Some(AgentPage { id: t["id"].as_str()?.to_owned(), url: t["url"].as_str()?.to_owned(), endpoint: None }))
            .collect(),
    )
}

/// 欄を見分けて入力する部品。拡張と同じファイルを使う（`nohackPage` を定義する）。
const PAGE_JS: &str = include_str!("../../../apps/browser-extension/extension/agent_page.js");
/// ページの世界で `navigator.credentials` の呼び出しを受ける部分。拡張と同じファイル。
const PASSKEY_MAIN_JS: &str = include_str!("../../../apps/browser-extension/extension/passkey_main.js");
/// パスキーの依頼を、ページの世界からアプリへ渡す中継。隔離された世界で動く。拡張の中継スクリプトと同じ役。
const PASSKEY_RELAY_JS: &str = r#"(() => {
  if (window.top !== window || globalThis.__nohackRelay) return;
  globalThis.__nohackRelay = true;
  window.addEventListener("message", (event) => {
    const data = event.data;
    if (event.source !== window || !data || data.nohackPasskey !== "request" || typeof data.id !== "string") return;
    try {
      nohackPasskey(JSON.stringify({ id: data.id, request: data.request }));
    } catch {
      window.postMessage({ nohackPasskey: "response", id: data.id, response: { type: "error", code: "unavailable" } }, location.origin);
    }
  });
})()"#;
const WORLD: &str = "nohack";
const BINDING: &str = "nohackPasskey";

/// `nohackPage` の関数を呼ぶ式。結果は JSON の文字列で返る。
fn page_call(call: &str) -> String {
    format!("(() => {{ {PAGE_JS}\nreturn JSON.stringify(nohackPage.{call}); }})()")
}

/// スクリプトに埋め込む文字列。
fn quoted(text: &str) -> Result<String, ErrorCode> {
    serde_json::to_string(text).map_err(|_| ErrorCode::BadRequest)
}

pub struct CdpPage {
    socket: WebSocket<TcpStream>,
    next: u64,
    /// どのブラウザのどのページか（重ねて見張らないための名前）。
    key: String,
    /// 応答を待つ間に届いた通知。
    events: VecDeque<Value>,
    /// 許可を待つ前に見た、一番上のフレーム（ID と、読み込みの ID）。
    frame: Option<(String, String)>,
    host: String,
    port: u16,
    /// ページ（タブ）の ID。
    id: String,
    /// ログインを進めている別のタブ。
    apart: Option<Box<CdpPage>>,
    /// 最後に入力した段階。
    asked: Option<Step>,
}

/// ある時点のページ: 一番上のフレーム（ID と、読み込みの ID）、場所、読み込みが済んだか、求めているもの。
#[derive(Clone, PartialEq, Eq)]
struct Look {
    frame: (String, String),
    origin: Option<String>,
    complete: bool,
    step: Option<Step>,
}

impl CdpPage {
    /// エージェントのページにつなぐ。`endpoint` を省くと、この端末のブラウザを探す。
    /// `target`（ID か、URL の先頭）を省くと、Web のページが 1 つならそれ。決められなければ、候補を返す。
    pub fn open(endpoint: Option<&str>, target: Option<&str>) -> Result<Self, OpenError> {
        let pages = web_pages(&browsers(endpoint)?);
        let page = match target.filter(|t| !t.is_empty()) {
            Some(t) => pages.iter().find(|(_, _, p)| p.id == t).or_else(|| {
                let mut by_url = pages.iter().filter(|(_, _, p)| p.url.starts_with(t));
                by_url.next().filter(|_| by_url.next().is_none())
            }),
            None if pages.len() == 1 => pages.first(),
            None => None,
        };
        match page {
            Some((host, port, page)) => Ok(Self::attach(host, *port, &page.id)?),
            None if pages.is_empty() => Err(ErrorCode::NoBrowser.into()),
            None => Err(choose(pages.into_iter().map(|(_, _, page)| page).collect())),
        }
    }

    /// ログイン画面を開いているページにつなぐ。ページの場所と、求めているものも返す。
    /// `target` を省くと、ログイン欄のあるページを探す。1 つならそれ。複数なら、候補を返す。
    pub fn open_login(endpoint: Option<&str>, target: Option<&str>) -> Result<(Self, String, Step), OpenError> {
        use super::Page;
        if target.is_some_and(|t| !t.is_empty()) {
            let mut page = Self::open(endpoint, target)?;
            let (origin, step) = page.locate()?;
            return Ok((page, origin, step));
        }
        let pages = web_pages(&browsers(endpoint)?);
        if pages.is_empty() {
            return Err(ErrorCode::NoBrowser.into());
        }
        let mut found = Vec::new();
        for (host, port, listed) in pages {
            let Ok(mut page) = Self::attach(&host, port, &listed.id) else { continue };
            if let Ok((origin, step)) = page.locate() {
                found.push((page, origin, step, listed));
            }
        }
        if found.len() > 1 {
            return Err(choose(found.into_iter().map(|(_, _, _, listed)| listed).collect()));
        }
        // 欄のあるページがない。利用者に許可を求めずに断る。
        let (page, origin, step, _) = found.pop().ok_or(ErrorCode::NoField)?;
        Ok((page, origin, step))
    }

    /// 登録フォームを開いているページにつなぐ。ページの場所と、パスワード欄の決まりも返す。
    /// `target` を省くと、登録フォームのあるページを探す。1 つならそれ。複数なら、候補を返す。
    pub fn open_sign_up(endpoint: Option<&str>, target: Option<&str>, username: &str) -> Result<(Self, String, PasswordHints), OpenError> {
        if target.is_some_and(|t| !t.is_empty()) {
            let mut page = Self::open(endpoint, target)?;
            let (origin, state, hints) = page.locate_new(username)?;
            crate::sign_up::readiness(&state)?;
            return Ok((page, origin, hints));
        }
        let pages = web_pages(&browsers(endpoint)?);
        if pages.is_empty() {
            return Err(ErrorCode::NoBrowser.into());
        }
        let mut found = Vec::new();
        for (host, port, listed) in pages {
            let Ok(mut page) = Self::attach(&host, port, &listed.id) else { continue };
            match page.locate_new(username) {
                Ok((origin, state, hints)) if state != "no_field" => found.push((page, origin, state, hints, listed)),
                _ => {}
            }
        }
        if found.len() > 1 {
            return Err(choose(found.into_iter().map(|(.., listed)| listed).collect()));
        }
        let (page, origin, state, hints, _) = found.pop().ok_or(ErrorCode::NoField)?;
        crate::sign_up::readiness(&state)?;
        Ok((page, origin, hints))
    }

    /// いまのページの登録フォーム: 場所、様子、パスワード欄の決まり。
    fn locate_new(&mut self, username: &str) -> Result<(String, String, PasswordHints), ErrorCode> {
        let (id, loader, origin, context) = self.top_frame()?;
        let seen = self.page(context, &format!("locateNew({})", quoted(username)?))?;
        self.frame = Some((id, loader));
        let hints = serde_json::from_value(seen["hints"].clone()).unwrap_or_default();
        Ok((origin, seen["state"].as_str().unwrap_or("no_field").to_owned(), hints))
    }

    /// 登録の送信のあと、ページが先へ進んだか。別のページになったか、フォームが消えたら真。
    /// 読み込み直したページにまだフォームがあるのは、サイトが受け付けなかったとき。
    fn moved_on(&mut self, username: &str, before: &(String, String), wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        let mut settled = 0;
        while Instant::now() < deadline {
            std::thread::sleep(POLL);
            let now = (|| {
                let (id, loader, url) = self.frame().ok()?;
                let same = (id.clone(), loader) == *before;
                if web_origin(&url).is_none() {
                    return Some((same, false));
                }
                let context = self.isolated_world(&id).ok()?;
                if self.evaluate(context, "document.readyState").ok()?.as_str() != Some("complete") {
                    return None;
                }
                let seen = self.page(context, &format!("locateNew({})", quoted(username).ok()?)).ok()?;
                Some((same, seen["state"] != "no_field"))
            })();
            match now {
                Some((same, form)) if !(same && form) => {
                    settled += 1;
                    if settled >= 3 {
                        return !form;
                    }
                }
                _ => settled = 0,
            }
        }
        false
    }

    /// 登録フォームにユーザー名と新しいパスワードを入れて、送信する。送信できたら真。
    fn type_new(&mut self, origin: &str, username: &str, password: &str) -> Result<bool, ErrorCode> {
        // 許可を待つ間に、ページが切り替わっていないか確かめる。
        let (id, loader, now, context) = self.top_frame()?;
        if self.frame.as_ref() != Some(&(id, loader)) || now != origin {
            return Err(ErrorCode::Navigated);
        }
        self.call("Page.bringToFront", json!({}))?;
        let name = quoted(username)?;
        let mut index = 0;
        loop {
            let state = self.page(context, &format!("prepareNew({name}, {index})"))?;
            if state["state"] != "typing" {
                return Err(crate::sign_up::readiness(state["state"].as_str().unwrap_or("")).err().unwrap_or(ErrorCode::NoField));
            }
            self.call("Input.insertText", json!({ "text": password }))?;
            if self.page(context, "check()")?.as_i64() != Some(password.encode_utf16().count() as i64) {
                return Err(ErrorCode::NoField);
            }
            index += 1;
            if index >= state["fields"].as_u64().unwrap_or(1) {
                break;
            }
        }
        self.page(context, "leave()")?;
        // サイトの検査が済んで、ボタンが押せるようになるのを待つ。
        for _ in 0..6 {
            std::thread::sleep(POLL);
            match self.page(context, "submitNew()") {
                Ok(sent) if sent == "submitted" => return Ok(true),
                Ok(_) => {}
                // 押した途端にページが移ると、答えが届かない。もう一度は送信しない。
                Err(_) => return Ok(true),
            }
        }
        Ok(false)
    }

    /// 2 段階認証の設定画面を開いているページにつなぐ。ページの場所と、読み取ったものも返す。
    /// `coded` なら、キーがなくても、確認コードの欄があるページでよい。
    pub fn open_two_factor(endpoint: Option<&str>, target: Option<&str>, coded: bool) -> Result<(Self, String, TwoFactorPage), OpenError> {
        let keyed = |seen: &TwoFactorPage| crate::two_factor::key_on(seen).is_some();
        if target.is_some_and(|t| !t.is_empty()) {
            let mut page = Self::open(endpoint, target)?;
            let (origin, seen) = page.locate_setup()?;
            return if keyed(&seen) || coded && seen.code { Ok((page, origin, seen)) } else { Err(ErrorCode::NoSetup.into()) };
        }
        let pages = web_pages(&browsers(endpoint)?);
        if pages.is_empty() {
            return Err(ErrorCode::NoBrowser.into());
        }
        let mut found = Vec::new();
        for (host, port, listed) in pages {
            let Ok(mut page) = Self::attach(&host, port, &listed.id) else { continue };
            if let Ok((origin, seen)) = page.locate_setup() {
                let key = keyed(&seen);
                if key || coded && seen.code {
                    found.push((key, page, origin, seen, listed));
                }
            }
        }
        // キーの出ているページがあれば、コードの欄だけのページは見ない。
        if found.iter().any(|f| f.0) {
            found.retain(|f| f.0);
        }
        if found.len() > 1 {
            return Err(choose(found.into_iter().map(|(.., listed)| listed).collect()));
        }
        let (_, page, origin, seen, _) = found.pop().ok_or(ErrorCode::NoSetup)?;
        Ok((page, origin, seen))
    }

    fn locate_setup(&mut self) -> Result<(String, TwoFactorPage), ErrorCode> {
        let (id, loader, origin, context) = self.top_frame()?;
        // 画像を描き直すので、答えは後から届く。
        let expression = format!("(async () => {{ {PAGE_JS}\nreturn JSON.stringify(await nohackPage.readSetup()); }})()");
        let result = self.call(
            "Runtime.evaluate",
            json!({ "expression": expression, "contextId": context, "returnByValue": true, "awaitPromise": true, "silent": true }),
        )?;
        let text = result["result"]["value"].as_str().ok_or(ErrorCode::Navigated)?;
        self.frame = Some((id, loader));
        Ok((origin, serde_json::from_str(text).map_err(|_| ErrorCode::NoSetup)?))
    }

    /// 確認コードを打ち込んで、送信する。送信できたら真。
    fn type_code(&mut self, origin: &str, code: &str) -> Result<bool, ErrorCode> {
        // 許可を待つ間に、ページが切り替わっていないか確かめる。
        let (id, loader, now, context) = self.top_frame()?;
        if self.frame.as_ref() != Some(&(id, loader)) || now != origin {
            return Err(ErrorCode::Navigated);
        }
        self.call("Page.bringToFront", json!({}))?;
        let first = self.page(context, "prepareCode(0)")?;
        if first["state"] != "ready" {
            return Err(ErrorCode::NoField);
        }
        match first["boxes"].as_u64().unwrap_or(0) as usize {
            0 => {
                self.call("Input.insertText", json!({ "text": code }))?;
            }
            boxes if boxes == code.len() => {
                for (index, digit) in code.chars().enumerate() {
                    if index > 0 && self.page(context, &format!("prepareCode({index})"))?["state"] != "ready" {
                        return Err(ErrorCode::NoField);
                    }
                    self.call("Input.insertText", json!({ "text": digit.to_string() }))?;
                }
            }
            _ => return Err(ErrorCode::NoField),
        }
        // ボタンが押せるようになるのを待つ。コードがそろうと自分で送信するサイトでは、欄が消える。
        for _ in 0..6 {
            std::thread::sleep(POLL);
            match self.page(context, "submitCode()") {
                Ok(sent) if sent == "submitted" => return Ok(true),
                Ok(_) => {}
                Err(_) => return Ok(true),
            }
        }
        Ok(false)
    }

    /// コードの送信のあと、欄が消えたか。読み込み直したページにまだ欄があるのは、受け付けられなかったとき。
    fn code_taken(&mut self, before: &(String, String), wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        let mut settled = 0;
        while Instant::now() < deadline {
            std::thread::sleep(POLL);
            let now = (|| {
                let (id, loader, url) = self.frame().ok()?;
                let same = (id.clone(), loader) == *before;
                if web_origin(&url).is_none() {
                    return Some((same, false));
                }
                let context = self.isolated_world(&id).ok()?;
                if self.evaluate(context, "document.readyState").ok()?.as_str() != Some("complete") {
                    return None;
                }
                Some((same, self.page(context, "asksCode()").ok()?.as_bool() == Some(true)))
            })();
            match now {
                Some((same, asks)) if !(same && asks) => {
                    settled += 1;
                    if settled >= 3 {
                        return !asks;
                    }
                }
                _ => settled = 0,
            }
        }
        false
    }

    /// 見えている欄から秘密を消す。移動の途中では読めないことがあるので、少しの間やり直す。
    /// 消す前に残っていたかと、消したページ（読めなければ None）を返す。
    fn clear(&mut self) -> Option<(bool, (String, String))> {
        for _ in 0..8 {
            if let Ok((id, loader, _)) = self.frame() {
                if let Ok(left) = self.isolated_world(&id).and_then(|context| self.page(context, "wipe()")) {
                    return Some((left.as_bool() == Some(true), (id, loader)));
                }
            }
            std::thread::sleep(POLL);
        }
        None
    }

    /// ID で指したページにつなぐ。
    fn attach(host: &str, port: u16, id: &str) -> Result<Self, ErrorCode> {
        // ID は英数字だけのはず。URL に混ぜるので確かめる。
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(ErrorCode::NoBrowser);
        }
        let stream = connect(host, port).ok_or(ErrorCode::NoBrowser)?;
        let url = format!("ws://{host}:{port}/devtools/page/{id}");
        let (socket, _) = tungstenite::client::client(url.as_str(), stream).map_err(|_| ErrorCode::NoBrowser)?;
        Ok(Self {
            socket,
            next: 0,
            key: format!("{port}/{id}"),
            events: VecDeque::new(),
            frame: None,
            host: host.to_owned(),
            port,
            id: id.to_owned(),
            apart: None,
            asked: None,
        })
    }

    /// いまのページの様子。移動の途中などで読めなければ None。
    fn look(&mut self) -> Option<Look> {
        let (id, loader, url) = self.frame().ok()?;
        let frame = (id.clone(), loader);
        let Some(origin) = web_origin(&url) else {
            return Some(Look { frame, origin: None, complete: true, step: None });
        };
        let context = self.isolated_world(&id).ok()?;
        if !self.is_really(context, &origin).ok()? {
            return Some(Look { frame, origin: None, complete: true, step: None });
        }
        let complete = self.evaluate(context, "document.readyState").ok()?.as_str() == Some("complete");
        let step = self.page(context, "locate()").ok()?.as_str().and_then(Step::parse);
        Some(Look { frame, origin: Some(origin), complete, step })
    }

    /// ページが落ち着くのを待って、その様子を返す。`changed` が真になる様子だけを「着いた」と見なす。
    /// 欄のないページは、あとから欄が出てくることがあるので、`quiet` が答える時間だけ変わらないのを見てから決める。
    fn arrive(&mut self, changed: &dyn Fn(&Look) -> bool, quiet: &dyn Fn(&Look) -> Duration) -> super::Seen {
        let deadline = Instant::now() + ARRIVE;
        let mut last: Option<Look> = None;
        let mut candidate: Option<(Look, Instant)> = None;
        while Instant::now() < deadline {
            let look = self.look();
            match &look {
                Some(now) if now.complete && changed(now) => match &candidate {
                    Some((seen, since)) if seen == now => {
                        let wait = if now.step.is_some() { SETTLED } else { quiet(now) };
                        if since.elapsed() >= wait {
                            break;
                        }
                    }
                    _ => candidate = Some((now.clone(), Instant::now())),
                },
                _ => candidate = None,
            }
            last = look;
            std::thread::sleep(POLL);
        }
        let Some(look) = candidate.map(|(look, _)| look).or(last) else { return (None, None) };
        // 続けて入力できるよう、見たフレームを覚えておく。
        self.frame = Some(look.frame);
        (look.origin, look.step)
    }

    fn call(&mut self, method: &str, params: Value) -> Result<Value, ErrorCode> {
        self.next += 1;
        let id = self.next;
        let message = json!({ "id": id, "method": method, "params": params }).to_string();
        self.socket.send(Message::text(message)).map_err(|_| ErrorCode::NoBrowser)?;
        loop {
            let text = match self.socket.read().map_err(|_| ErrorCode::NoBrowser)? {
                Message::Text(text) => text.to_string(),
                Message::Close(_) => return Err(ErrorCode::NoBrowser),
                _ => continue,
            };
            let value: Value = serde_json::from_str(&text).map_err(|_| ErrorCode::NoBrowser)?;
            if value["id"].as_u64() == Some(id) {
                return if value.get("error").is_some() { Err(ErrorCode::NoBrowser) } else { Ok(value["result"].clone()) };
            }
            // 通知（id のないもの）は取っておく。古いものから捨てる。
            if value.get("method").is_some() {
                if self.events.len() >= 256 {
                    self.events.pop_front();
                }
                self.events.push_back(value);
            }
        }
    }

    /// 一番上のフレームの（ID、読み込みの ID、URL）。ブラウザの報告。
    fn frame(&mut self) -> Result<(String, String, String), ErrorCode> {
        let tree = self.call("Page.getFrameTree", json!({}))?;
        let frame = &tree["frameTree"]["frame"];
        let text = |key: &str| frame[key].as_str().map(str::to_owned).ok_or(ErrorCode::NoBrowser);
        Ok((text("id")?, text("loaderId")?, text("url")?))
    }

    /// 一番上のフレームの（ID、読み込みの ID、オリジン、隔離された実行の場）。
    ///
    /// サイトは、利用者の投稿した HTML などを、自分の URL のまま隔離して（CSP の sandbox）出すことがある。
    /// URL はそのサイトでも、中身はそのサイトのものではない。ブラウザが報告する URL や securityOrigin では
    /// 見分けられないので、文書の本当のオリジン（`self.origin`。隔離されていれば "null"）と突き合わせる。
    fn top_frame(&mut self) -> Result<(String, String, String, u64), ErrorCode> {
        let (id, loader, url) = self.frame()?;
        let origin = web_origin(&url).ok_or(ErrorCode::UnsupportedPage)?;
        let context = self.isolated_world(&id)?;
        if !self.is_really(context, &origin)? {
            return Err(ErrorCode::UnsupportedPage);
        }
        Ok((id, loader, origin, context))
    }

    /// この実行の場の文書が、本当にそのオリジンのものか。
    fn is_really(&mut self, context: u64, origin: &str) -> Result<bool, ErrorCode> {
        Ok(self.evaluate(context, "self.origin")?.as_str().and_then(web_origin).as_deref() == Some(origin))
    }

    /// `nohackPage` の関数を、隔離された世界で呼ぶ。
    fn page(&mut self, context: u64, call: &str) -> Result<Value, ErrorCode> {
        let text = self.evaluate(context, &page_call(call))?;
        serde_json::from_str(text.as_str().ok_or(ErrorCode::Navigated)?).map_err(|_| ErrorCode::Navigated)
    }

    /// 次の通知。`deadline` まで待つ。接続が切れたら None。
    fn next_event(&mut self, deadline: Instant) -> Option<Value> {
        loop {
            if let Some(event) = self.events.pop_front() {
                return Some(event);
            }
            if Instant::now() >= deadline {
                return None;
            }
            match self.socket.read() {
                Ok(Message::Text(text)) => {
                    if let Some(event) = serde_json::from_str::<Value>(&text).ok().filter(|v| v.get("method").is_some()) {
                        return Some(event);
                    }
                }
                Ok(Message::Close(_)) => return None,
                Ok(_) => {}
                // 待ち時間切れ。まだ期限でなければ待ち直す。
                Err(tungstenite::Error::Io(e)) if matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut) => {}
                Err(_) => return None,
            }
        }
    }

    /// パスキーの依頼を受け付ける。期限か、接続が切れるまで。
    fn serve(&mut self, watches: &Watches) {
        // 中継スクリプトの世界（実行の場の ID → フレームの ID）。
        let mut worlds: HashMap<u64, String> = HashMap::new();
        let mut until = Instant::now();
        loop {
            let Some(event) = self.next_event(until) else {
                // 期限が来たか、接続が切れた。頼み直しで期限が延びていれば続ける（切れていれば、次もすぐここに来て終わる）。
                match watches.extended(&self.key, until) {
                    Some(later) => until = later,
                    None => return,
                }
                continue;
            };
            let params = &event["params"];
            match event["method"].as_str().unwrap_or("") {
                "Runtime.executionContextCreated" => {
                    let context = &params["context"];
                    if let (Some(id), WORLD, Some(frame)) = (context["id"].as_u64(), context["name"].as_str().unwrap_or(""), context["auxData"]["frameId"].as_str()) {
                        worlds.insert(id, frame.to_owned());
                    }
                }
                "Runtime.executionContextDestroyed" => {
                    worlds.remove(&params["executionContextId"].as_u64().unwrap_or(0));
                }
                "Runtime.executionContextsCleared" => worlds.clear(),
                "Runtime.bindingCalled" if params["name"] == BINDING => {
                    let Some(context) = params["executionContextId"].as_u64() else { continue };
                    let Ok(call) = serde_json::from_str::<Value>(params["payload"].as_str().unwrap_or("")) else { continue };
                    let Some(id) = call["id"].as_str().filter(|id| id.len() <= 64) else { continue };
                    let response = self.passkey_request(worlds.get(&context), &call["request"], watches).unwrap_or(Response::error(ErrorCode::Unavailable));
                    // 依頼を出したページ（実行の場）にだけ返す。その間に移動していれば、届かずに終わる。
                    let message = json!({ "nohackPasskey": "response", "id": id, "response": response });
                    let _ = self.evaluate(context, &format!("window.postMessage({message}, location.origin)"));
                }
                _ => {}
            }
        }
    }

    /// ページからのパスキーの依頼 1 件。オリジンは、ブラウザが報告する一番上のフレームから取る。
    fn passkey_request(&mut self, world: Option<&String>, request: &Value, watches: &Watches) -> Option<Response> {
        let (top, _, origin, _) = self.top_frame().ok()?;
        if world != Some(&top) {
            return None;
        }
        let mut request = request.clone();
        request.as_object_mut()?.insert("origin".into(), json!(origin));
        let request: Request = serde_json::from_value(request).ok()?;
        if !matches!(request, Request::PasskeyCreate { .. } | Request::PasskeyGet { .. }) {
            return None;
        }
        // 一番新しい依頼の説明で、利用者に聞く。
        let handler = watches.handler(&self.key)?;
        Some(handler(request))
    }

    fn evaluate(&mut self, context: u64, expression: &str) -> Result<Value, ErrorCode> {
        let result = self.call(
            "Runtime.evaluate",
            json!({ "expression": expression, "contextId": context, "returnByValue": true, "silent": true }),
        )?;
        if result.get("exceptionDetails").is_some() {
            return Err(ErrorCode::Navigated);
        }
        Ok(result["result"]["value"].clone())
    }

    /// ページのスクリプトから切り離した実行の場を作る。
    fn isolated_world(&mut self, frame: &str) -> Result<u64, ErrorCode> {
        let world = self.call("Page.createIsolatedWorld", json!({ "frameId": frame, "worldName": "nohack" }))?;
        world["executionContextId"].as_u64().ok_or(ErrorCode::NoBrowser)
    }

    fn key(&mut self, kind: &str) -> Result<(), ErrorCode> {
        let mut event = json!({ "type": kind, "key": "Enter", "code": "Enter", "windowsVirtualKeyCode": 13, "nativeVirtualKeyCode": 13 });
        if kind == "keyDown" {
            event["text"] = json!("\r");
        }
        self.call("Input.dispatchKeyEvent", event).map(|_| ())
    }
}

/// パスキーの依頼 1 件を処理する（利用者の許可と署名）。
pub type PasskeyHandler = Arc<dyn Fn(Request) -> Response + Send + Sync>;

struct Watching {
    handler: PasskeyHandler,
    until: Instant,
}

/// パスキーの依頼を受け付けているページ（ページの鍵 → 一番新しい依頼）。
#[derive(Clone, Default)]
pub struct Watches(Arc<Mutex<HashMap<String, Watching>>>);

impl Watches {
    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<String, Watching>> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// 受け付けを始める。すでに受け付けているページなら、説明と期限を新しい依頼のものに替えて false を返す。
    fn start(&self, key: &str, limit: usize, handler: PasskeyHandler, until: Instant) -> Result<bool, ErrorCode> {
        let mut pages = self.lock();
        let new = !pages.contains_key(key);
        if new && pages.len() >= limit {
            return Err(ErrorCode::Busy);
        }
        pages.insert(key.to_owned(), Watching { handler, until });
        Ok(new)
    }

    fn handler(&self, key: &str) -> Option<PasskeyHandler> {
        self.lock().get(key).map(|w| Arc::clone(&w.handler))
    }

    /// `until` より後まで延びていれば、その期限。延びていなければ、受け付けを終える。
    fn extended(&self, key: &str, until: Instant) -> Option<Instant> {
        let mut pages = self.lock();
        let later = pages.get(key).map(|w| w.until).filter(|later| *later > until);
        if later.is_none() {
            pages.remove(key);
        }
        later
    }

    fn stop(&self, key: &str) {
        self.lock().remove(key);
    }
}

/// エージェントのページで、パスキーの依頼を受け付け始める。いまのページの場所（対象外のページなら空）を返す。
///
/// ページの `navigator.credentials` を差し替えるスクリプトを入れ、接続を保ったまま依頼を待つ。
/// 署名はアプリが行い、ページに渡るのは署名だけ。秘密鍵をブラウザに入れる方法（仮想の認証器）は、
/// デバッグ接続から鍵を読めてしまうので使わない。
pub fn watch(
    endpoint: Option<&str>,
    target: Option<&str>,
    watches: &Watches,
    limit: usize,
    duration: Duration,
    handler: PasskeyHandler,
) -> Result<String, OpenError> {
    let mut page = CdpPage::open(endpoint, target)?;
    let (frame, _, url) = page.frame()?;
    let origin = web_origin(&url).unwrap_or_default();
    // すでに受け付けているページなら、いまの接続をそのまま使う。
    if !watches.start(&page.key, limit, handler, Instant::now() + duration)? {
        return Ok(origin);
    }
    let setup = (|| {
        page.call("Page.enable", json!({}))?;
        page.call("Runtime.enable", json!({}))?;
        // アプリを呼ぶ関数は、中継スクリプトの世界にだけ出す。ページのスクリプトからは見えない。
        page.call("Runtime.addBinding", json!({ "name": BINDING, "executionContextName": WORLD }))?;
        // これから開くページにも入れる。
        page.call("Page.addScriptToEvaluateOnNewDocument", json!({ "source": PASSKEY_RELAY_JS, "worldName": WORLD }))?;
        page.call("Page.addScriptToEvaluateOnNewDocument", json!({ "source": PASSKEY_MAIN_JS }))?;
        // いま開いているページにも入れる。
        let world = page.isolated_world(&frame)?;
        page.evaluate(world, PASSKEY_RELAY_JS)?;
        page.call("Runtime.evaluate", json!({ "expression": PASSKEY_MAIN_JS, "silent": true }))?;
        Ok::<(), ErrorCode>(())
    })();
    if let Err(code) = setup {
        watches.stop(&page.key);
        return Err(code.into());
    }
    let watches = watches.clone();
    std::thread::spawn(move || page.serve(&watches));
    Ok(origin)
}

impl CdpPage {
    /// 別のタブを閉じる。
    fn close_apart(&mut self) -> Option<String> {
        let mut apart = self.apart.take()?;
        let url = apart.frame().ok().map(|(_, _, url)| url).filter(|url| web_origin(url).is_some());
        let id = apart.id.clone();
        // まず、別のタブ自身の接続で閉じる（エージェントのページの接続が切れていても、開いたままにしない）。
        let _ = apart.call("Page.close", json!({}));
        drop(apart);
        let _ = self.call("Target.closeTarget", json!({ "targetId": id }));
        url
    }
}

impl super::Page for CdpPage {
    fn key(&self) -> String {
        self.key.clone()
    }

    fn isolate(&mut self, origin: &str) -> Result<super::Seen, ErrorCode> {
        let (_, _, url) = self.frame()?;
        if web_origin(&url).as_deref() != Some(origin) {
            return Err(ErrorCode::Navigated);
        }
        // 前面には出さない。エージェントのページの見た目は変えない。
        // エージェントのページと同じ入れ物（Cookie の置き場）に開く。Playwright の context やシークレットウィンドウは、
        // 既定の入れ物とは別なので、そろえないと、ログインしてもエージェントのページには効かない。
        let mut wanted = json!({ "url": url, "background": true });
        if let Ok(info) = self.call("Target.getTargetInfo", json!({ "targetId": self.id })) {
            if let Some(context) = info["targetInfo"]["browserContextId"].as_str().filter(|c| !c.is_empty()) {
                wanted["browserContextId"] = context.into();
            }
        }
        let created = match self.call("Target.createTarget", wanted.clone()) {
            Ok(created) => created,
            // 入れ物を指定できないブラウザでは、指定なしで開く。
            Err(_) if wanted.get("browserContextId").is_some() => self.call("Target.createTarget", json!({ "url": url, "background": true }))?,
            Err(code) => return Err(code),
        };
        let id = created["targetId"].as_str().ok_or(ErrorCode::NoBrowser)?.to_owned();
        let mut apart = match Self::attach(&self.host, self.port, &id) {
            Ok(apart) => apart,
            Err(code) => {
                let _ = self.call("Target.closeTarget", json!({ "targetId": id }));
                return Err(code);
            }
        };
        let seen = apart.arrive(&|_| true, &|_| NO_FIELD_SAME_PAGE);
        self.apart = Some(Box::new(apart));
        Ok(seen)
    }

    fn settle(&mut self) -> super::Seen {
        let Some(apart) = self.apart.as_mut() else { return (None, None) };
        // 入力の前に見たページと、求めていたもの。
        let Some(before) = apart.frame.clone() else { return (None, None) };
        let asked = apart.asked;
        let same = before.clone();
        apart.arrive(
            &move |now| now.frame != before || now.step != asked,
            // 同じ読み込みのまま欄が消えたときは、次の欄があとから出てくることがあるので、長めに待つ。
            &move |now| if now.frame == same { NO_FIELD_SAME_PAGE } else { NO_FIELD },
        )
    }

    fn finish(&mut self, carry: bool) -> super::Seen {
        let url = self.close_apart();
        if !carry {
            return (None, None);
        }
        let Ok((id, loader, here)) = self.frame() else { return (None, None) };
        let before = (id, loader);
        // 別のタブがいた場所へ進める。場所が同じなら、読み込み直す。
        let moved = match url {
            Some(url) if url != here => self.call("Page.navigate", json!({ "url": url })),
            _ => self.call("Page.reload", json!({})),
        };
        if moved.is_err() {
            return (None, None);
        }
        let _ = self.call("Page.bringToFront", json!({}));
        self.arrive(&move |now| now.frame != before, &|_| NO_FIELD)
    }

    fn locate(&mut self) -> Result<(String, Step), ErrorCode> {
        let (id, loader, origin, context) = self.top_frame()?;
        // 欄がないページで、利用者に許可を求めない。
        let step = self.page(context, "locate()")?.as_str().and_then(Step::parse).ok_or(ErrorCode::NoField)?;
        self.frame = Some((id, loader));
        Ok((origin, step))
    }

    fn fill(&mut self, origin: &str, step: Step, username: &str, secret: Option<&str>) -> Result<String, ErrorCode> {
        let page = match self.apart.as_mut() {
            Some(apart) => apart,
            None => self,
        };
        page.asked = Some(step);
        page.fill_here(origin, step, username, secret)
    }

    fn wipe(&mut self) -> bool {
        let Some(before) = self.frame.clone() else { return false };
        let deadline = Instant::now() + BEFORE_WIPE;
        while Instant::now() < deadline {
            std::thread::sleep(POLL);
            if self.look().is_some_and(|now| now.complete && (now.frame != before || now.step != self.asked)) {
                break;
            }
        }
        self.clear().is_some_and(|(left, page)| left && page == before)
    }

    fn fill_new(&mut self, origin: &str, username: &str, password: &str) -> Result<String, ErrorCode> {
        let before = self.frame.clone().ok_or(ErrorCode::NoBrowser)?;
        let sent = self.type_new(origin, username, password);
        let moved = matches!(sent, Ok(true)) && self.moved_on(username, &before, BEFORE_WIPE);
        // どう終わっても、エージェントのページに新しいパスワードを残さない。
        self.clear();
        if !sent? {
            return Ok("not_submitted".into());
        }
        let moved = moved || self.moved_on(username, &before, AFTER_WIPE);
        Ok(if moved { "submitted" } else { "still_here" }.into())
    }

    fn enter_code(&mut self, origin: &str, code: &str) -> Result<String, ErrorCode> {
        let before = self.frame.clone().ok_or(ErrorCode::NoBrowser)?;
        let sent = self.type_code(origin, code)?;
        if sent && self.code_taken(&before, AFTER_WIPE) {
            return Ok("submitted".into());
        }
        // やり直せるように、使ったコードを消しておく。
        if let Ok((id, _, _)) = self.frame() {
            let _ = self.isolated_world(&id).and_then(|context| self.page(context, "clearCode()"));
        }
        Ok(if sent { "still_here" } else { "not_submitted" }.into())
    }
}

impl CdpPage {
    fn fill_here(&mut self, origin: &str, step: Step, username: &str, secret: Option<&str>) -> Result<String, ErrorCode> {
        // 許可を待つ間に、ページが切り替わっていないか確かめる。
        let (id, loader, now, context) = self.top_frame()?;
        if self.frame.as_ref() != Some(&(id, loader)) || now != origin {
            return Err(ErrorCode::Navigated);
        }
        // キー入力は前面のページにだけ届く。
        self.call("Page.bringToFront", json!({}))?;
        let username = serde_json::to_string(username).map_err(|_| ErrorCode::BadRequest)?;
        let prepare = |page: &mut Self, index: usize| page.page(context, &format!("prepare({:?}, {username}, {index})", step.name()));
        let state = prepare(self, 0)?;
        match (state["state"].as_str().unwrap_or(""), secret) {
            // ユーザー名だけの画面。秘密はない。
            ("done", None) => {}
            ("ready", Some(secret)) => {
                let boxes = state["boxes"].as_u64().unwrap_or(0) as usize;
                if boxes == 0 {
                    self.call("Input.insertText", json!({ "text": secret }))?;
                    // 入った先の欄の長さが合っていることだけ確かめる。
                    if self.page(context, "check()")?.as_i64() != Some(secret.encode_utf16().count() as i64) {
                        return Err(ErrorCode::NoField);
                    }
                } else {
                    // 1 文字ずつの箱。
                    let digits: Vec<char> = secret.chars().collect();
                    if digits.len() != boxes {
                        return Err(ErrorCode::NoField);
                    }
                    for (index, digit) in digits.iter().enumerate() {
                        if index > 0 && prepare(self, index)?["state"] != "ready" {
                            return Err(ErrorCode::NoField);
                        }
                        self.call("Input.insertText", json!({ "text": digit.to_string() }))?;
                    }
                }
            }
            (other, _) => return super::outcome(other).and(Err(ErrorCode::NoField)),
        }
        self.key("keyDown")?;
        self.key("keyUp")?;
        Ok("submitted".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asking_again_for_a_page_replaces_the_explanation_and_the_deadline() {
        let watches = Watches::default();
        let saying = |code: ErrorCode| -> PasskeyHandler { Arc::new(move |_| Response::error(code)) };
        let now_says = |key: &str| watches.handler(key).map(|h| h(Request::Status));
        let first = Instant::now();
        let later = first + Duration::from_secs(60);
        assert_eq!(watches.start("a", 1, saying(ErrorCode::Denied), first), Ok(true));
        // 同じページなら、上限に達していても替えられる。別のページは増やせない。
        assert_eq!(watches.start("a", 1, saying(ErrorCode::NoAnswer), later), Ok(false));
        assert_eq!(watches.start("b", 1, saying(ErrorCode::Denied), later), Err(ErrorCode::Busy));
        assert_eq!(now_says("a"), Some(Response::error(ErrorCode::NoAnswer)));
        // 前の期限が来ても続き、延ばした期限が来たら終わる。
        assert_eq!(watches.extended("a", first), Some(later));
        assert_eq!(watches.extended("a", later), None);
        assert_eq!(now_says("a"), None);
        assert_eq!(watches.start("b", 1, saying(ErrorCode::Denied), later), Ok(true));
    }

    #[test]
    fn only_endpoints_on_this_machine_are_accepted() {
        assert_eq!(local_endpoint("http://127.0.0.1:9222"), Some(("127.0.0.1".into(), 9222)));
        assert_eq!(local_endpoint("ws://localhost:9333/devtools/browser/abc"), Some(("localhost".into(), 9333)));
        assert_eq!(local_endpoint("http://[::1]:9222/"), Some(("[::1]".into(), 9222)));
        for bad in [
            "http://192.168.1.5:9222",
            "http://example.com:9222",
            "http://127.0.0.1.evil.example:9222",
            "http://evil.example@127.0.0.1:9222",
            "https://127.0.0.1:9222",
            "http://127.0.0.1",
            "127.0.0.1:9222",
        ] {
            assert_eq!(local_endpoint(bad), None, "{bad}");
        }
    }

    #[test]
    fn the_debugging_port_is_read_from_the_browser_process_only() {
        let none = |_: &std::path::Path| None;
        assert_eq!(debugging_port("/x/Chrome --remote-debugging-port=9222 --no-first-run", &none), Some(9222));
        // 子プロセスや、デバッグ接続のないブラウザは対象外。
        assert_eq!(debugging_port("/x/Chrome Helper --type=renderer --remote-debugging-port=9222", &none), None);
        assert_eq!(debugging_port("/x/Chrome --user-data-dir=/tmp/p", &none), None);
        assert_eq!(debugging_port("/x/Chrome --remote-debugging-port=abc", &none), None);
        // ポート 0 は、プロファイルの置き場のファイルから読む。場所に空白があっても、引用符つきでも読める。
        let file = |expected: &'static str| {
            move |path: &std::path::Path| (path == std::path::Path::new(expected).join("DevToolsActivePort")).then(|| "62105\n/devtools/browser/abc\n".to_owned())
        };
        let spaced = "/x/Chrome --remote-debugging-port=0 --user-data-dir=/Users/me/Library/Application Support/p --headless=new";
        assert_eq!(debugging_port(spaced, &file("/Users/me/Library/Application Support/p")), Some(62105));
        let quoted = r#"C:\chrome.exe --remote-debugging-port=0 --user-data-dir="C:\Users\me\App Data\p" --x"#;
        assert_eq!(debugging_port(quoted, &file(r"C:\Users\me\App Data\p")), Some(62105));
        let last = "/x/Chrome --remote-debugging-port=0 --user-data-dir=/tmp/p";
        assert_eq!(debugging_port(last, &file("/tmp/p")), Some(62105));
        // ファイルがまだない（起動の途中）。
        assert_eq!(debugging_port(last, &none), None);
    }

    #[test]
    fn pages_of_other_browsers_are_not_listed() {
        let page = |id: &str, port: u16| AgentPage { id: id.into(), url: format!("https://{id}.example/"), endpoint: Some(format!("http://127.0.0.1:{port}")) };
        // 1 つのブラウザの中なら、ページを選んでもらう。
        let OpenError::Choose(one) = choose(vec![page("a", 9222), page("b", 9222)]) else { panic!() };
        assert_eq!(one, vec![page("a", 9222), page("b", 9222)]);
        // 複数のブラウザにまたがるなら、接続先だけ。ページの場所は出さない。
        let OpenError::Choose(many) = choose(vec![page("a", 9222), page("b", 9222), page("bank", 9333)]) else { panic!() };
        assert_eq!(many.len(), 2);
        assert!(many.iter().all(|entry| entry.id.is_empty() && entry.url.is_empty() && entry.endpoint.is_some()));
    }
}
