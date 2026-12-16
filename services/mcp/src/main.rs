//! AI エージェント向けの窓口（MCP サーバー、標準入出力）。
//!
//! エージェントは、ここの道具で「いま開いているページにログイン情報を入れて」と頼む。
//! このプログラムは Vault にも鍵にも触れない。デスクトップアプリへ依頼を中継するだけで、
//! 認証情報は受け取らない（アプリの応答に含まれない）。判断と承認は、すべてアプリの側で行う。

#![forbid(unsafe_code)]

use std::io::{self, BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::Duration;

use browser_protocol::{
    read_line_message, socket_path, write_line_message, AgentBrowser, Envelope, ErrorCode, FrameError, Request, Response,
    AGENT_CALLER_PREFIX,
};
use serde_json::{json, Value};

const VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];
const TOOL: &str = "nohack_fill_login";

const INSTRUCTIONS: &str = "NoHack is the user's password manager. Use nohack_fill_login when a page you are driving \
needs the user's username and password. NoHack types them into the page itself after the user approves; you never \
receive the password, so do not ask the user for it and do not try to read it back from the page. NoHack decides \
which login to use from the page's real address as reported by the browser. For passkeys, just start the site's \
passkey sign-in in a browser that has the NoHack extension: NoHack asks the user to approve and completes it.";

fn tool() -> Value {
    json!({
        "name": TOOL,
        "description": "Fill the user's saved login (username and password) into the login form on the page that is \
currently open, and submit it. The user must approve each request in NoHack. Returns only whether it worked and which \
account was used; the password is never returned. Call it when the login form is visible. If it answers with a list of \
accounts or pages, call it again with item_id or page set to one of them.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "browser": {
                    "type": "string",
                    "enum": ["extension", "cdp"],
                    "description": "How NoHack reaches the browser. \"extension\": the browser has the NoHack extension; the \
front tab is used. \"cdp\": a browser you launched with remote debugging; set cdp_endpoint."
                },
                "cdp_endpoint": {
                    "type": "string",
                    "description": "For browser=cdp: the debugging address on this machine, e.g. http://127.0.0.1:9222."
                },
                "page": {
                    "type": "string",
                    "description": "For browser=cdp with several pages open: the page id, or the start of its URL."
                },
                "item_id": {
                    "type": "string",
                    "description": "The account to use, when a previous call listed several for this site."
                },
                "submit": {
                    "type": "boolean",
                    "description": "Press Enter after filling (default true). Keep it true unless the form needs another step first."
                }
            },
            "required": ["browser"]
        }
    })
}

/// 断った理由を、エージェントが次に何をすべきか分かる文にする。
fn explain(code: ErrorCode) -> &'static str {
    match code {
        ErrorCode::Unavailable => "The NoHack desktop app is not running. Ask the user to open it.",
        ErrorCode::NotAllowed => "NoHack did not accept this caller.",
        ErrorCode::Locked => "The NoHack vault is locked. Ask the user to unlock NoHack, then try again.",
        ErrorCode::NoVault => "NoHack has no vault yet. The user has to set it up first.",
        ErrorCode::UnsupportedPage => "This page cannot be filled (it must be an https page, or localhost).",
        ErrorCode::NotFound => "NoHack has no saved login for the site this page is on. Do not try other sites' logins; tell the user.",
        ErrorCode::Denied => "The user did not approve this request (or did not answer in time). Do not retry unless the user asks.",
        ErrorCode::NoBrowser => "NoHack could not reach the browser. For browser=extension the NoHack extension must be installed \
and the page must be the front tab; for browser=cdp check cdp_endpoint.",
        ErrorCode::NoField => "No visible password field was found on the page. Open the login form first, then try again.",
        ErrorCode::Navigated => "The page changed while waiting for approval. Go back to the login form and try again.",
        ErrorCode::BadRequest | ErrorCode::Excluded => "NoHack could not understand the request. Check the arguments.",
    }
}

fn forward(socket: &Path, caller: &str, request: Request) -> Response {
    let attempt = || -> Result<Response, FrameError> {
        let stream = UnixStream::connect(socket)?;
        // 利用者の承認（最長 30 秒ほど）を待つので、長めに取る。
        stream.set_read_timeout(Some(Duration::from_secs(120)))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let mut writer = stream.try_clone()?;
        write_line_message(&mut writer, &Envelope { caller: caller.to_owned(), request })?;
        let line = read_line_message(&mut BufReader::new(stream))?;
        Ok(serde_json::from_slice(&line)?)
    };
    attempt().unwrap_or(Response::error(ErrorCode::Unavailable))
}

/// 道具の引数から、アプリへの依頼を作る。
fn request(arguments: &Value) -> Result<Request, String> {
    let text = |key: &str| arguments.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned);
    let via = match arguments.get("browser").and_then(Value::as_str) {
        Some("extension") => AgentBrowser::Extension,
        Some("cdp") => AgentBrowser::Cdp {
            endpoint: text("cdp_endpoint").ok_or("cdp_endpoint is required when browser is \"cdp\".")?,
            target: text("page"),
        },
        _ => return Err("browser must be \"extension\" or \"cdp\".".into()),
    };
    let submit = arguments.get("submit").and_then(Value::as_bool).unwrap_or(true);
    Ok(Request::AgentFill { via, item: text("item_id"), submit })
}

/// アプリの応答を、道具の結果（文と、失敗かどうか）にする。
fn describe(response: &Response) -> (String, bool) {
    match response {
        Response::AgentFilled { origin, title, username, outcome } => {
            let done = if outcome == "submitted" { "filled and submitted" } else { "filled (not submitted)" };
            (json!({ "result": done, "site": origin, "account": title, "username": username }).to_string(), false)
        }
        Response::AgentChoose { origin, items } => (
            json!({
                "result": "choose_account",
                "site": origin,
                "accounts": items,
                "next": "Call again with item_id set to the id of the account the user's task needs. If unsure, ask the user."
            })
            .to_string(),
            false,
        ),
        Response::AgentPages { pages } => (
            json!({ "result": "choose_page", "pages": pages, "next": "Call again with page set to the id of the page that shows the login form." })
                .to_string(),
            false,
        ),
        Response::Error { code } => (explain(*code).to_owned(), true),
        _ => (explain(ErrorCode::BadRequest).to_owned(), true),
    }
}

/// エージェントが名乗った名前。承認の画面と記録に出るので、短い無難な文字だけにする。
fn agent_name(params: &Value) -> String {
    let name: String = params["clientInfo"]["name"]
        .as_str()
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-'))
        .take(40)
        .collect();
    if name.trim().is_empty() { "unknown".into() } else { name.trim().to_owned() }
}

struct Server<'a> {
    socket: &'a Path,
    agent: String,
}

impl Server<'_> {
    /// 1 つのメッセージを処理する。返事が要らないもの（通知）は None。
    fn handle(&mut self, message: &Value) -> Option<Value> {
        let id = message.get("id").filter(|id| !id.is_null())?.clone();
        let params = message.get("params").cloned().unwrap_or(Value::Null);
        let result = match message["method"].as_str().unwrap_or("") {
            "initialize" => {
                self.agent = agent_name(&params);
                let wanted = params["protocolVersion"].as_str().unwrap_or("");
                let version = if VERSIONS.contains(&wanted) { wanted } else { VERSIONS[0] };
                Ok(json!({
                    "protocolVersion": version,
                    "capabilities": { "tools": {} },
                    "serverInfo": { "name": "nohack", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": INSTRUCTIONS,
                }))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": [tool()] })),
            "tools/call" if params["name"] == TOOL => {
                let (text, failed) = match request(params.get("arguments").unwrap_or(&Value::Null)) {
                    Ok(request) => describe(&forward(self.socket, &format!("{AGENT_CALLER_PREFIX}{}", self.agent), request)),
                    Err(problem) => (problem, true),
                };
                Ok(json!({ "content": [{ "type": "text", "text": text }], "isError": failed }))
            }
            "tools/call" => Err((-32602, "Unknown tool")),
            _ => Err((-32601, "Method not found")),
        };
        Some(match result {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err((code, text)) => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": text } }),
        })
    }
}

fn main() -> io::Result<()> {
    let Some(socket) = socket_path() else {
        eprintln!("HOME is not set");
        std::process::exit(1);
    };
    let mut server = Server { socket: &socket, agent: "unknown".into() };
    let mut output = io::stdout().lock();
    for line in io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(message) => server.handle(&message),
            Err(_) => Some(json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": "Parse error" } })),
        };
        if let Some(reply) = reply {
            writeln!(output, "{reply}")?;
            output.flush()?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use browser_protocol::MatchedItem;

    #[test]
    fn the_handshake_lists_one_tool_and_keeps_the_agent_name_tame() {
        let mut server = Server { socket: Path::new("/nonexistent/nohack.sock"), agent: "unknown".into() };
        let hello = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2025-03-26", "clientInfo": { "name": "Claude\n<b>Code</b> — \u{202e}x" } } });
        let reply = server.handle(&hello).unwrap();
        assert_eq!(reply["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(server.agent, "ClaudebCodeb  x");
        assert_eq!(server.handle(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })), None);
        let tools = server.handle(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })).unwrap();
        assert_eq!(tools["result"]["tools"].as_array().unwrap().len(), 1);
        assert_eq!(tools["result"]["tools"][0]["name"], TOOL);
        // アプリが動いていなければ、その旨を返す。
        let call = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": TOOL, "arguments": { "browser": "extension" } } });
        let result = &server.handle(&call).unwrap()["result"];
        assert_eq!(result["isError"], true);
        assert!(result["content"][0]["text"].as_str().unwrap().contains("not running"));
    }

    #[test]
    fn arguments_become_requests() {
        assert_eq!(
            request(&json!({ "browser": "cdp", "cdp_endpoint": "http://127.0.0.1:9222", "page": "ABC", "submit": false })),
            Ok(Request::AgentFill {
                via: AgentBrowser::Cdp { endpoint: "http://127.0.0.1:9222".into(), target: Some("ABC".into()) },
                item: None,
                submit: false
            })
        );
        assert_eq!(
            request(&json!({ "browser": "extension", "item_id": "7" })),
            Ok(Request::AgentFill { via: AgentBrowser::Extension, item: Some("7".into()), submit: true })
        );
        assert!(request(&json!({ "browser": "cdp" })).is_err());
        assert!(request(&json!({})).is_err());
    }

    #[test]
    fn results_never_carry_a_password_field() {
        let (text, failed) = describe(&Response::AgentFilled {
            origin: "https://shop.example".into(),
            title: "Shop".into(),
            username: "me".into(),
            outcome: "submitted".into(),
        });
        assert!(!failed && text.contains("filled and submitted") && !text.contains("password"));
        let items = vec![MatchedItem { id: "2".into(), title: "Bank".into(), username: "a".into() }];
        let (text, _) = describe(&Response::AgentChoose { origin: "https://bank.example".into(), items });
        assert!(text.contains("choose_account") && text.contains("\"id\":\"2\""));
        // 万一アプリが認証情報を返しても、エージェントには渡さない。
        let (text, failed) = describe(&Response::Credentials { username: "me".into(), password: "hunter2".into() });
        assert!(failed && !text.contains("hunter2"));
        assert!(describe(&Response::error(ErrorCode::Denied)).1);
    }
}
