//! 拡張のないブラウザへの入力。ブラウザのデバッグ接続（Chrome DevTools Protocol）を使う。
//!
//! - つなぐ先は、この端末の中（127.0.0.1 / localhost / ::1）だけ。
//! - ページの場所は、ブラウザが報告するフレームの URL から取る。ページの中のスクリプトには聞かない。
//! - 欄を探すスクリプトは、ページのスクリプトから切り離した世界（isolated world）で動かす。
//!   ページが組み込みの関数を書き換えていても、影響を受けない。
//! - パスワードは `Input.insertText`（キー入力の代わり）でだけ渡す。スクリプトの文面には入れない。
//!   文面は、同じブラウザにつないでいる他の接続から見えることがあるため。

use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

use browser_protocol::{web_origin, AgentPage, ErrorCode};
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

/// ページの上から順に: ユーザー名を入れ、パスワードの欄にカーソルを置く。パスワードには触れない。
/// `__USERNAME__` は JSON の文字列に置き換える。
const PREPARE: &str = r#"(() => {
  const visible = (el) => {
    const rect = el.getBoundingClientRect();
    const style = getComputedStyle(el);
    return rect.width > 0 && rect.height > 0 && style.visibility !== "hidden" && !el.disabled && !el.readOnly;
  };
  const set = (el, value) => {
    Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, "value").set.call(el, value);
    el.dispatchEvent(new Event("input", { bubbles: true }));
    el.dispatchEvent(new Event("change", { bubbles: true }));
  };
  const username = __USERNAME__;
  const passwordField = [...document.querySelectorAll('input[type="password"]')].find(visible);
  const candidates = [...(passwordField?.form ?? document).querySelectorAll("input")].filter(
    (el) => ["text", "email", "tel", ""].includes(el.getAttribute("type") ?? "") && visible(el),
  );
  const usernameField = passwordField
    ? candidates.filter((el) => el.compareDocumentPosition(passwordField) & Node.DOCUMENT_POSITION_FOLLOWING).pop()
    : candidates.find((el) => /user|email|login|id/i.test(`${el.autocomplete} ${el.name} ${el.id}`));
  if (usernameField && username) set(usernameField, username);
  if (!passwordField) return usernameField ? "username_only" : "no_field";
  passwordField.focus();
  passwordField.select();
  return document.activeElement === passwordField ? "ready" : "no_field";
})()"#;

/// 見えているパスワードの欄があるか。許可を求める前に確かめる。
const HAS_FIELD: &str = r#"[...document.querySelectorAll('input[type="password"]')].some((el) => {
  const rect = el.getBoundingClientRect();
  return rect.width > 0 && rect.height > 0 && getComputedStyle(el).visibility !== "hidden" && !el.disabled && !el.readOnly;
})"#;

/// 入力のあと、カーソルのある欄がパスワードの欄で、何文字入っているか。中身は返さない。
const CHECK: &str = r#"(() => {
  const el = document.activeElement;
  return el instanceof HTMLInputElement && el.type === "password" ? el.value.length : -1;
})()"#;

pub struct CdpPage {
    socket: WebSocket<TcpStream>,
    next: u64,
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
        Ok(Self { socket, next: 0, frame: None })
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
            // 通知（id のないもの）は読み飛ばす。
            if value["id"].as_u64() == Some(id) {
                return if value.get("error").is_some() { Err(ErrorCode::NoBrowser) } else { Ok(value["result"].clone()) };
            }
        }
    }

    /// 一番上のフレームの（ID、読み込みの ID、オリジン）。
    fn top_frame(&mut self) -> Result<(String, String, String), ErrorCode> {
        let tree = self.call("Page.getFrameTree", json!({}))?;
        let frame = &tree["frameTree"]["frame"];
        let text = |key: &str| frame[key].as_str().map(str::to_owned).ok_or(ErrorCode::NoBrowser);
        let origin = web_origin(&text("url")?).ok_or(ErrorCode::UnsupportedPage)?;
        Ok((text("id")?, text("loaderId")?, origin))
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

impl super::Page for CdpPage {
    fn origin(&mut self) -> Result<String, ErrorCode> {
        let (id, loader, origin) = self.top_frame()?;
        // 欄がないページで、利用者に許可を求めない。
        let context = self.isolated_world(&id)?;
        if self.evaluate(context, HAS_FIELD)? != true {
            return Err(ErrorCode::NoField);
        }
        self.frame = Some((id, loader));
        Ok(origin)
    }

    fn fill(&mut self, origin: &str, username: &str, password: &str, submit: bool) -> Result<String, ErrorCode> {
        // 許可を待つ間に、ページが切り替わっていないか確かめる。
        let (id, loader, now) = self.top_frame()?;
        if self.frame.as_ref() != Some(&(id.clone(), loader)) || now != origin {
            return Err(ErrorCode::Navigated);
        }
        // キー入力は前面のページにだけ届く。
        self.call("Page.bringToFront", json!({}))?;
        let context = self.isolated_world(&id)?;
        let prepare = PREPARE.replace("__USERNAME__", &serde_json::to_string(username).map_err(|_| ErrorCode::BadRequest)?);
        let state = self.evaluate(context, &prepare)?;
        if state != "ready" {
            return super::outcome(state.as_str().unwrap_or("no_field"));
        }
        self.call("Input.insertText", json!({ "text": password }))?;
        // 入った先がパスワードの欄で、長さが合っていることだけ確かめる。
        let length = self.evaluate(context, CHECK)?.as_i64().unwrap_or(-1);
        if length != password.encode_utf16().count() as i64 {
            return Err(ErrorCode::NoField);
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
