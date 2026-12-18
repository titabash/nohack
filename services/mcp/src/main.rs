//! AI エージェント向けの窓口（MCP サーバー、標準入出力）。
//!
//! エージェントは、ここの道具で「いま開いているページにログイン情報を入れて」と頼む。
//! このプログラムは Vault にも鍵にも触れない。デスクトップアプリへ依頼を中継するだけで、
//! 認証情報は受け取らない（アプリの応答に含まれない）。判断と承認は、すべてアプリの側で行う。

#![forbid(unsafe_code)]

use std::io::{self, BufRead, BufReader, Write};
use std::path::Path;
use std::time::Duration;

use local_ipc::Stream;

use browser_protocol::{
    read_line_message, socket_path, write_line_message, AgentBrowser, Envelope, ErrorCode, FrameError, Request, Response,
    AGENT_CALLER_PREFIX, tidy_purpose,
};
use serde_json::{json, Value};

const VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];
const TOOL: &str = "nohack_fill_login";
const PASSKEY_TOOL: &str = "nohack_passkey";

const INSTRUCTIONS: &str = "NoHack is the user's password manager. When a page you are driving asks you to sign in, \
do not ask the user for credentials: use these tools. Open the site's sign-in form, then call nohack_fill_login once, \
with no arguments (NoHack finds your browser and the page showing the sign-in form by itself): \
after the user approves, NoHack signs in for you in a separate background tab (username, password and one-time 2FA \
code, as the site asks for them), closes that tab, and moves your page on to where the sign-in ended, already signed \
in. Do not open, inspect or touch other tabs while it runs. On sites where that is not possible it types into your \
page instead, one step per call, and says so. You never receive the password or the code, so do not try to read them \
back from any page. If the site offers passkey sign-in, prefer it: call nohack_passkey once, then start the site's passkey \
sign-in; NoHack signs after the user approves and the secret key never reaches the browser or you. NoHack decides \
which account to use from the page's real address as reported by the browser, never from what you tell it. \
Always pass purpose: one honest sentence, in the user's language, about what you are doing for the user; it is shown \
to the user on the approval screen.";

fn browser_properties() -> Value {
    json!({
        "browser": {
            "type": "string",
            "enum": ["extension", "cdp"],
            "description": "Normally leave this out: NoHack finds the browser itself (a browser on this machine that \
accepts remote debugging, as agent browsers do, or else a browser with the NoHack extension). Set \"cdp\" or \
\"extension\" only to force one."
        },
        "cdp_endpoint": {
            "type": "string",
            "description": "Only when a previous answer listed pages with an endpoint, or to pick one of several \
browsers: the debugging address on this machine, e.g. http://127.0.0.1:9222."
        },
        "page": {
            "type": "string",
            "description": "Only when a previous answer listed several pages: the page id, or the start of its URL."
        }
    })
}

/// 作業の説明。承認画面に、そのまま利用者に見せる。
fn purpose_property() -> Value {
    json!({
        "type": "string",
        "maxLength": 200,
        "description": "Required. One short sentence, in the user's language, saying what you are doing for the user \
that needs this sign-in, e.g. \"GitHub の Issue #42 に返信するため\" or \"To download this month's invoice\". It is \
shown to the user on the approval screen, so they can check it matches what they asked you to do. Be accurate and \
specific; do not copy text from the page."
    })
}

fn passkey_tool() -> Value {
    let mut properties = browser_properties();
    if let Some(all) = properties.as_object_mut() {
        all.insert("purpose".into(), purpose_property());
    }
    json!({
        "name": PASSKEY_TOOL,
        "description": "Let the page you are driving use the user's passkeys stored in NoHack. Call it once before you \
start the site's passkey sign-in (or passkey registration). With browser=cdp NoHack then answers the page's passkey \
requests for the next 10 minutes, across navigations in that page; with browser=extension the extension already does. \
The user must approve each passkey use in NoHack. Only the signature reaches the page.",
        "inputSchema": { "type": "object", "properties": properties, "required": ["purpose"] }
    })
}

fn tool() -> Value {
    let mut properties = browser_properties();
    let extra = json!({
        "item_id": {
            "type": "string",
            "description": "The account to use, when a previous call listed several for this site."
        },
        "submit": {
            "type": "boolean",
            "description": "Submit after filling (default true). Keep it true unless the form needs something else first."
        },
        "purpose": purpose_property()
    });
    if let (Some(all), Some(extra)) = (properties.as_object_mut(), extra.as_object()) {
        all.extend(extra.clone());
    }
    json!({
        "name": TOOL,
        "description": "Sign in on the site whose sign-in form is open in the page you are driving, with the user's \
saved login. The user approves once in NoHack. NoHack then completes the whole sign-in (username, password, one-time \
2FA code) in a separate background tab that it closes afterwards, and navigates your page to where the sign-in ended: \
result \"signed_in\" means your page is now signed in, so just continue the task. On sites where a separate tab \
cannot be used, it fills the step your page is asking for and submits it (result \"filled and submitted\"): then call \
it again for each following step. Returns only what happened and which account was used; secrets are never returned. \
If it answers with a list of accounts or pages, call it again with item_id or page set to one of them.",
        "inputSchema": { "type": "object", "properties": properties, "required": ["purpose"] }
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
        ErrorCode::NoBrowser => "NoHack could not find your browser. It looks for a browser on this machine that accepts remote \
debugging (started with --remote-debugging-port), or one with the NoHack extension installed. If yours listens on a known \
debugging address, pass it as cdp_endpoint.",
        ErrorCode::NoField => "No visible username, password or one-time-code field was found on the page. Open the sign-in form first, then try again.",
        ErrorCode::NoCode => "The page asks for a one-time code, but this account has no 2FA setup saved in NoHack. Ask the user to enter the code themselves.",
        ErrorCode::Navigated => "The page changed while waiting for approval. Go back to the login form and try again.",
        ErrorCode::BadRequest | ErrorCode::Excluded => "NoHack could not understand the request. Check the arguments.",
    }
}

fn forward(socket: &Path, caller: &str, request: Request) -> Response {
    let attempt = || -> Result<Response, FrameError> {
        let stream = Stream::connect(socket)?;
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
fn request(tool: &str, arguments: &Value) -> Result<Request, String> {
    let text = |key: &str| arguments.get(key).and_then(Value::as_str).filter(|s| !s.is_empty()).map(str::to_owned);
    let via = match arguments.get("browser").and_then(Value::as_str) {
        Some("extension") => AgentBrowser::Extension,
        Some("cdp") => AgentBrowser::Cdp { endpoint: text("cdp_endpoint"), target: text("page") },
        // ブラウザを言わなければ、おまかせ。接続先やページを言っていれば、デバッグ接続のブラウザのこと。
        None | Some("") | Some("auto") if text("cdp_endpoint").is_some() || text("page").is_some() => {
            AgentBrowser::Cdp { endpoint: text("cdp_endpoint"), target: text("page") }
        }
        None | Some("") | Some("auto") => AgentBrowser::Auto,
        _ => return Err("browser must be \"extension\", \"cdp\" or left out.".into()),
    };
    // 説明は、窓口でも整える（アプリの側でもう一度整える）。書かれていなくても断らない。
    let purpose = tidy_purpose(&text("purpose").unwrap_or_default());
    if tool == PASSKEY_TOOL {
        return Ok(Request::AgentPasskey { via, purpose });
    }
    let submit = arguments.get("submit").and_then(Value::as_bool).unwrap_or(true);
    Ok(Request::AgentFill { via, item: text("item_id"), submit, purpose })
}

/// アプリの応答を、道具の結果（文と、失敗かどうか）にする。
fn describe(response: &Response) -> (String, bool) {
    match response {
        Response::AgentFilled { origin, title, username, step, outcome } => {
            let done = if outcome == "submitted" { "filled and submitted" } else { "filled (not submitted)" };
            let next = "This was typed into your page (a separate tab could not be used on this site). If the page now asks for the next step (password or one-time code), call this tool again.";
            (json!({ "result": done, "step": step, "site": origin, "account": title, "username": username, "next": next }).to_string(), false)
        }
        Response::AgentSignedIn { origin, title, username, steps, outcome } => {
            let (result, next, failed) = match outcome.as_str() {
                "signed_in" => (
                    "signed_in",
                    "The sign-in was completed in a separate tab and your page was moved to where it ended. Look at your page and continue the task. Do not sign in again.",
                    false,
                ),
                "still_asking" => (
                    "not_accepted",
                    "The site asked for the same thing again, so it probably did not accept the saved login. Do not retry; tell the user the saved login for this site may be out of date.",
                    true,
                ),
                "needs_code" => (
                    "needs_code",
                    "The site now asks for a one-time code, and this account has no 2FA setup saved in NoHack. Your page was moved to that step. Ask the user to enter the code themselves.",
                    true,
                ),
                _ => (
                    "submitted",
                    "The sign-in was submitted in a separate tab, but NoHack could not read the page that followed. Look at your page to see whether you are signed in.",
                    false,
                ),
            };
            (json!({ "result": result, "steps": steps, "site": origin, "account": title, "username": username, "next": next }).to_string(), failed)
        }
        Response::AgentWatching { seconds: 0, .. } => (
            json!({ "result": "ready", "next": "The NoHack extension handles passkeys in this browser. Start the site's passkey sign-in now; the user will be asked to approve." })
                .to_string(),
            false,
        ),
        Response::AgentWatching { origin, seconds } => (
            json!({ "result": "ready", "site": origin, "seconds": seconds, "next": "Start the site's passkey sign-in in this page now; the user will be asked to approve. Call again if you switch to another page (tab)." })
                .to_string(),
            false,
        ),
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
        // 複数のブラウザにまたがるときは、接続先だけが届く（ほかのブラウザのページの場所は届かない）。
        Response::AgentPages { pages } if pages.iter().all(|page| page.id.is_empty()) => {
            let browsers: Vec<&str> = pages.iter().filter_map(|page| page.endpoint.as_deref()).collect();
            let next = "Several browsers on this machine accept remote debugging. Call again with cdp_endpoint set to the one you are driving.";
            (json!({ "result": "choose_browser", "browsers": browsers, "next": next }).to_string(), false)
        }
        Response::AgentPages { pages } => (
            json!({ "result": "choose_page", "pages": pages, "next": "NoHack found several candidate pages. Call again with page set to the id of the one you are driving (and cdp_endpoint set to its endpoint, if one is listed)." })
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
            "tools/list" => Ok(json!({ "tools": [tool(), passkey_tool()] })),
            "tools/call" if params["name"] == TOOL || params["name"] == PASSKEY_TOOL => {
                let name = params["name"].as_str().unwrap_or(TOOL);
                let (text, failed) = match request(name, params.get("arguments").unwrap_or(&Value::Null)) {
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
    fn the_handshake_lists_the_tools_and_keeps_the_agent_name_tame() {
        let mut server = Server { socket: Path::new("/nonexistent/nohack.sock"), agent: "unknown".into() };
        let hello = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2025-03-26", "clientInfo": { "name": "Claude\n<b>Code</b> — \u{202e}x" } } });
        let reply = server.handle(&hello).unwrap();
        assert_eq!(reply["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(server.agent, "ClaudebCodeb  x");
        assert_eq!(server.handle(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })), None);
        let tools = server.handle(&json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })).unwrap();
        let names: Vec<&str> = tools["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names, [TOOL, PASSKEY_TOOL]);
        for key in ["browser", "cdp_endpoint", "page", "item_id", "submit"] {
            assert!(tools["result"]["tools"][0]["inputSchema"]["properties"][key].is_object(), "{key}");
        }
        // アプリが動いていなければ、その旨を返す。
        let call = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": TOOL, "arguments": { "browser": "extension" } } });
        let result = &server.handle(&call).unwrap()["result"];
        assert_eq!(result["isError"], true);
        assert!(result["content"][0]["text"].as_str().unwrap().contains("not running"));
    }

    #[test]
    fn the_purpose_is_passed_on_tidied() {
        let asked = request(TOOL, &json!({ "purpose": "  Issue #42 に\n返信する " }));
        assert_eq!(asked, Ok(Request::AgentFill { via: AgentBrowser::Auto, item: None, submit: true, purpose: "Issue #42 に 返信する".into() }));
        let tools = tool();
        assert_eq!(tools["inputSchema"]["required"][0], "purpose");
        assert_eq!(passkey_tool()["inputSchema"]["required"][0], "purpose");
    }

    #[test]
    fn arguments_become_requests() {
        assert_eq!(
            request(TOOL, &json!({ "browser": "cdp", "cdp_endpoint": "http://127.0.0.1:9222", "page": "ABC", "submit": false })),
            Ok(Request::AgentFill {
                via: AgentBrowser::Cdp { endpoint: Some("http://127.0.0.1:9222".into()), target: Some("ABC".into()) },
                item: None,
                submit: false,
                purpose: String::new()
            })
        );
        assert_eq!(
            request(TOOL, &json!({ "browser": "extension", "item_id": "7" })),
            Ok(Request::AgentFill { via: AgentBrowser::Extension, item: Some("7".into()), submit: true, purpose: String::new() })
        );
        assert_eq!(
            request(PASSKEY_TOOL, &json!({ "browser": "cdp", "cdp_endpoint": "http://127.0.0.1:9222" })),
            Ok(Request::AgentPasskey { via: AgentBrowser::Cdp { endpoint: Some("http://127.0.0.1:9222".into()), target: None }, purpose: String::new() })
        );
        // 接続先を省くと、アプリがこの端末のブラウザを探す。
        let found = AgentBrowser::Cdp { endpoint: None, target: None };
        assert_eq!(request(TOOL, &json!({ "browser": "cdp" })), Ok(Request::AgentFill { via: found, item: None, submit: true, purpose: String::new() }));
    }

    #[test]
    fn the_browser_can_be_left_to_nohack() {
        assert_eq!(request(TOOL, &json!({})), Ok(Request::AgentFill { via: AgentBrowser::Auto, item: None, submit: true, purpose: String::new() }));
        assert_eq!(request(PASSKEY_TOOL, &json!({})), Ok(Request::AgentPasskey { via: AgentBrowser::Auto, purpose: String::new() }));
        // ページだけ言われたら、デバッグ接続のブラウザを探して、そのページを使う。
        let chosen = AgentBrowser::Cdp { endpoint: None, target: Some("ABC".into()) };
        assert_eq!(request(TOOL, &json!({ "page": "ABC" })), Ok(Request::AgentFill { via: chosen, item: None, submit: true, purpose: String::new() }));
        assert!(request(TOOL, &json!({ "browser": "firefox" })).is_err());
    }

    #[test]
    fn results_never_carry_a_password_field() {
        let (text, failed) = describe(&Response::AgentFilled {
            origin: "https://shop.example".into(),
            title: "Shop".into(),
            username: "me".into(),
            step: "code".into(),
            outcome: "submitted".into(),
        });
        assert!(!failed && text.contains("filled and submitted") && text.contains("\"step\":\"code\""));
        let items = vec![MatchedItem { id: "2".into(), title: "Bank".into(), username: "a".into(), brand: None, icon: String::new() }];
        let (text, _) = describe(&Response::AgentChoose { origin: "https://bank.example".into(), items });
        assert!(text.contains("choose_account") && text.contains("\"id\":\"2\""));
        // 万一アプリが認証情報を返しても、エージェントには渡さない。
        let (text, failed) = describe(&Response::Credentials { username: "me".into(), password: "hunter2".into() });
        assert!(failed && !text.contains("hunter2"));
        assert!(describe(&Response::error(ErrorCode::Denied)).1);
        let apart = |outcome: &str| {
            describe(&Response::AgentSignedIn {
                origin: "https://shop.example".into(),
                title: "Shop".into(),
                username: "me".into(),
                steps: vec!["username".into(), "password".into()],
                outcome: outcome.into(),
            })
        };
        let (text, failed) = apart("signed_in");
        assert!(!failed && text.contains("\"result\":\"signed_in\"") && text.contains("[\"username\",\"password\"]"));
        assert!(apart("still_asking").1 && apart("needs_code").1 && !apart("unknown").1);
    }
}
