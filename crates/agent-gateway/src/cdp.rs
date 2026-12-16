//! 拡張のないブラウザへの入力。ブラウザのデバッグ接続（Chrome DevTools Protocol）を使う。
//!
//! - つなぐ先は、この端末の中（127.0.0.1 / localhost / ::1）だけ。
//! - ページの場所は、ブラウザが報告するフレームの URL から取る。ページの中のスクリプトには聞かない。
//! - 欄を探すスクリプトは、ページのスクリプトから切り離した世界（isolated world）で動かす。
//!   ページが組み込みの関数を書き換えていても、影響を受けない。
//! - パスワードと確認コードは `Input.insertText`（キー入力の代わり）でだけ渡す。スクリプトの文面には入れない。
//!   文面は、同じブラウザにつないでいる他の接続から見えることがあるため。

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use browser_protocol::{web_origin, AgentPage, ErrorCode, Request, Response};

use crate::Step;
use serde_json::{json, Value};
use tungstenite::{Message, WebSocket};

const TIMEOUT: Duration = Duration::from_secs(8);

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
            .filter_map(|t| Some(AgentPage { id: t["id"].as_str()?.to_owned(), url: t["url"].as_str()?.to_owned() }))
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

pub struct CdpPage {
    socket: WebSocket<TcpStream>,
    next: u64,
    /// どのブラウザのどのページか（重ねて見張らないための名前）。
    key: String,
    /// 応答を待つ間に届いた通知。
    events: VecDeque<Value>,
    /// 許可を待つ前に見た、一番上のフレーム（ID と、読み込みの ID）。
    frame: Option<(String, String)>,
}

impl CdpPage {
    pub fn open(endpoint: &str, target: Option<&str>) -> Result<Self, OpenError> {
        let (host, port) = local_endpoint(endpoint).ok_or(ErrorCode::BadRequest)?;
        let pages = pages(&host, port).ok_or(ErrorCode::NoBrowser)?;
        let page = match target {
            Some(t) if !t.is_empty() => pages.iter().find(|p| p.id == t).or_else(|| {
                let mut by_url = pages.iter().filter(|p| p.url.starts_with(t));
                by_url.next().filter(|_| by_url.next().is_none())
            }),
            _ if pages.len() == 1 => pages.first(),
            _ => None,
        };
        let Some(page) = page else {
            return Err(if pages.is_empty() { OpenError::Failed(ErrorCode::NoBrowser) } else { OpenError::Choose(pages) });
        };
        // ID は英数字だけのはず。URL に混ぜるので確かめる。
        if !page.id.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') {
            return Err(ErrorCode::NoBrowser.into());
        }
        let stream = connect(&host, port).ok_or(ErrorCode::NoBrowser)?;
        let url = format!("ws://{host}:{port}/devtools/page/{}", page.id);
        let (socket, _) = tungstenite::client::client(url.as_str(), stream).map_err(|_| ErrorCode::NoBrowser)?;
        Ok(Self { socket, next: 0, key: format!("{port}/{}", page.id), events: VecDeque::new(), frame: None })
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

    /// 一番上のフレームの（ID、読み込みの ID、オリジン）。
    fn top_frame(&mut self) -> Result<(String, String, String), ErrorCode> {
        let (id, loader, url) = self.frame()?;
        Ok((id, loader, web_origin(&url).ok_or(ErrorCode::UnsupportedPage)?))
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
    fn serve(&mut self, deadline: Instant, handler: &mut PasskeyHandler) {
        // 中継スクリプトの世界（実行の場の ID → フレームの ID）。
        let mut worlds: HashMap<u64, String> = HashMap::new();
        while let Some(event) = self.next_event(deadline) {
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
                    let response = self.passkey_request(worlds.get(&context), &call["request"], handler).unwrap_or(Response::error(ErrorCode::Unavailable));
                    // 依頼を出したページ（実行の場）にだけ返す。その間に移動していれば、届かずに終わる。
                    let message = json!({ "nohackPasskey": "response", "id": id, "response": response });
                    let _ = self.evaluate(context, &format!("window.postMessage({message}, location.origin)"));
                }
                _ => {}
            }
        }
    }

    /// ページからのパスキーの依頼 1 件。オリジンは、ブラウザが報告する一番上のフレームの URL から取る。
    fn passkey_request(&mut self, world: Option<&String>, request: &Value, handler: &mut PasskeyHandler) -> Option<Response> {
        let (top, _, url) = self.frame().ok()?;
        if world != Some(&top) {
            return None;
        }
        let mut request = request.clone();
        request.as_object_mut()?.insert("origin".into(), json!(web_origin(&url)?));
        let request: Request = serde_json::from_value(request).ok()?;
        matches!(request, Request::PasskeyCreate { .. } | Request::PasskeyGet { .. }).then(|| handler(request))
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
pub type PasskeyHandler = Box<dyn FnMut(Request) -> Response + Send>;

/// エージェントのページで、パスキーの依頼を受け付け始める。いまのページの場所（対象外のページなら空）を返す。
///
/// ページの `navigator.credentials` を差し替えるスクリプトを入れ、接続を保ったまま依頼を待つ。
/// 署名はアプリが行い、ページに渡るのは署名だけ。秘密鍵をブラウザに入れる方法（仮想の認証器）は、
/// デバッグ接続から鍵を読めてしまうので使わない。
pub fn watch(
    endpoint: &str,
    target: Option<&str>,
    watches: &Arc<Mutex<HashSet<String>>>,
    limit: usize,
    duration: Duration,
    mut handler: PasskeyHandler,
) -> Result<String, OpenError> {
    let mut page = CdpPage::open(endpoint, target)?;
    let (frame, _, url) = page.frame()?;
    let origin = web_origin(&url).unwrap_or_default();
    {
        let mut watching = watches.lock().unwrap_or_else(|e| e.into_inner());
        // すでに見張っているページなら、そのまま使う。
        if watching.contains(&page.key) {
            return Ok(origin);
        }
        if watching.len() >= limit {
            return Err(ErrorCode::NoBrowser.into());
        }
        watching.insert(page.key.clone());
    }
    let release = |key: &str| {
        watches.lock().unwrap_or_else(|e| e.into_inner()).remove(key);
    };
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
        release(&page.key);
        return Err(code.into());
    }
    let watches = Arc::clone(watches);
    std::thread::spawn(move || {
        page.serve(Instant::now() + duration, &mut handler);
        watches.lock().unwrap_or_else(|e| e.into_inner()).remove(&page.key);
    });
    Ok(origin)
}

impl super::Page for CdpPage {
    fn locate(&mut self) -> Result<(String, Step), ErrorCode> {
        let (id, loader, origin) = self.top_frame()?;
        // 欄がないページで、利用者に許可を求めない。
        let context = self.isolated_world(&id)?;
        let step = self.page(context, "locate()")?.as_str().and_then(Step::parse).ok_or(ErrorCode::NoField)?;
        self.frame = Some((id, loader));
        Ok((origin, step))
    }

    fn fill(&mut self, origin: &str, step: Step, username: &str, secret: Option<&str>, submit: bool) -> Result<String, ErrorCode> {
        // 許可を待つ間に、ページが切り替わっていないか確かめる。
        let (id, loader, now) = self.top_frame()?;
        if self.frame.as_ref() != Some(&(id.clone(), loader)) || now != origin {
            return Err(ErrorCode::Navigated);
        }
        // キー入力は前面のページにだけ届く。
        self.call("Page.bringToFront", json!({}))?;
        let context = self.isolated_world(&id)?;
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
        if !submit {
            return Ok("filled".into());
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
}
