//! AI エージェント向けの窓口（MCP サーバー、標準入出力）。
//!
//! エージェントは、ここの道具で「いま開いているページにログイン情報を入れて」と頼む。
//! このプログラムは Vault にも鍵にも触れない。デスクトップアプリへ依頼を中継するだけで、
//! 認証情報は受け取らない（アプリの応答に含まれない）。判断と承認は、すべてアプリの側で行う。

#![forbid(unsafe_code)]

use std::io::{self, BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::sync::mpsc::{self, RecvTimeoutError};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use local_ipc::Stream;

use browser_protocol::{
    read_line_message, socket_path, write_line_message, AgentBrowser, Envelope, ErrorCode, FrameError, Request, Response,
    checked_username, AGENT_CALLER_PREFIX, CLI_CALLER, tidy_purpose,
};
use serde_json::{json, Value};

const VERSIONS: [&str; 3] = ["2025-06-18", "2025-03-26", "2024-11-05"];
const TOOL: &str = "nohack_fill_login";
const SIGN_UP_TOOL: &str = "nohack_sign_up";
const TWO_FACTOR_TOOL: &str = "nohack_setup_2fa";
const PASSKEY_TOOL: &str = "nohack_passkey";
const STATUS_TOOL: &str = "nohack_status";

/// アプリの答えを待つ上限。利用者の解錠（最長 60 秒）と許可（90 秒）、確認コードの入力（120 秒）、別のタブでのログイン（数十秒）を足した長さより長くする。
const ANSWER_TIMEOUT: Duration = Duration::from_secs(360);
/// 待っている間、進み具合をエージェントに知らせる間隔。
const PROGRESS_EVERY: Duration = Duration::from_secs(10);

const INSTRUCTIONS: &str = "NoHack is the user's password manager. When a page you are driving asks you to sign in, \
do not ask the user for credentials: use these tools. Open the site's sign-in form, then call nohack_fill_login once, \
with only purpose set (NoHack finds your browser and the page showing the sign-in form by itself): \
after the user approves, NoHack signs in for you in a separate background tab (username, password and one-time 2FA \
code, as the site asks for them), closes that tab, and moves your page on to where the sign-in ended, already signed \
in. Do not open, inspect or touch other tabs while it runs. On sites where that is not possible it types into your \
page instead, one step per call, and says so. You never receive the password or the code, so do not try to read them \
back from any page. If the site offers passkey sign-in, prefer it: call nohack_passkey once, then start the site's passkey \
sign-in; NoHack signs after the user approves and the secret key never reaches the browser or you. NoHack decides \
which account to use from the page's real address as reported by the browser, never from what you tell it. \
When the user asks you to create an account on a site, never make up a password yourself: open the sign-up form, fill \
in everything except the password, then call nohack_sign_up; NoHack makes the password, saves it, types it and submits \
the form. \
When the user asks you to turn on two-factor authentication (an authenticator app), go to the site's setup page until it \
shows the QR code or the setup key, then call nohack_setup_2fa: NoHack reads the key from the page, saves it and types \
the code. Do not read, copy or repeat the setup key or QR code yourself. When the user asks you to add a passkey, open \
the site's passkey settings, call nohack_passkey once, then press the site's button to add a passkey. \
Always pass purpose: one honest sentence, in the user's language, about what you are doing for the user; it is shown \
to the user on the approval screen. A call can take a minute or two, because it waits for the user (to unlock NoHack \
if it is locked, then to approve): wait for it, do not call again in parallel. Every answer is one JSON object with a \
\"result\" and a \"next\" telling you what to do; on failure \"result\" is \"error\", with a stable \"error\" code and \
\"retry\" saying whether trying again can help. nohack_status tells you, without asking the user anything, whether \
NoHack is running and unlocked.";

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
        "minLength": 1,
        "maxLength": 200,
        "description": "Required. One short sentence, in the user's language, saying what you are doing for the user \
that needs this sign-in, e.g. \"GitHub の Issue #42 に返信するため\" or \"To download this month's invoice\". It is \
shown to the user on the approval screen, so they can check it matches what they asked you to do. Be accurate and \
specific; do not copy text from the page."
    })
}

/// 道具の性質。クライアントが、確認の出し方などを決めるのに使う。
fn annotations(title: &str, read_only: bool) -> Value {
    json!({ "title": title, "readOnlyHint": read_only, "destructiveHint": false, "idempotentHint": read_only, "openWorldHint": !read_only })
}

fn passkey_tool() -> Value {
    let mut properties = browser_properties();
    if let Some(all) = properties.as_object_mut() {
        all.insert("purpose".into(), purpose_property());
    }
    json!({
        "name": PASSKEY_TOOL,
        "title": "Use a passkey from NoHack",
        "description": "Let the page you are driving use the user's passkeys stored in NoHack, or create a new one there. Call it \
once before you start the site's passkey sign-in, or before you press the site's button that adds (registers) a passkey; \
add a passkey only when the user asked for one. A new passkey is saved in NoHack with the login of the same site and username. With browser=cdp NoHack then answers the page's passkey \
requests for the next 10 minutes, across navigations in that page; with browser=extension the extension already does. \
The user must approve each passkey use in NoHack. Only the signature reaches the page.",
        "inputSchema": { "type": "object", "properties": properties, "required": ["purpose"] },
        "annotations": annotations("Use a passkey from NoHack", false)
    })
}

fn tool() -> Value {
    let mut properties = browser_properties();
    let extra = json!({
        "item_id": {
            "type": "string",
            "description": "The account to use, by id, when a previous call listed several for this site."
        },
        "username": {
            "type": "string",
            "description": "The account to use, by its exact username or email, when the user has told you which account. Prefer this to item_id: it needs no listing."
        },
        "purpose": purpose_property()
    });
    if let (Some(all), Some(extra)) = (properties.as_object_mut(), extra.as_object()) {
        all.extend(extra.clone());
    }
    json!({
        "name": TOOL,
        "title": "Sign in with NoHack",
        "description": "Sign in on the site whose sign-in form is open in the page you are driving, with the user's \
saved login. The user approves once in NoHack (if NoHack is locked, it first asks the user to unlock it and waits up \
to a minute). NoHack then completes the whole sign-in (username, password, one-time \
2FA code) in a separate background tab that it closes afterwards, and navigates your page to where the sign-in ended: \
result \"signed_in\" means your page is now signed in, so just continue the task. On sites where a separate tab \
cannot be used, it fills the step your page is asking for and submits it (result \"filled and submitted\"): then call \
it again for each following step. Returns only what happened and which account was used; secrets are never returned. \
If it answers with a list of accounts or pages, call it again with item_id or page set to one of them. May take up \
to a couple of minutes while it waits for the user.",
        "inputSchema": { "type": "object", "properties": properties, "required": ["purpose"] },
        "annotations": annotations("Sign in with NoHack", false)
    })
}

fn sign_up_tool() -> Value {
    let mut properties = browser_properties();
    let extra = json!({
        "username": {
            "type": "string",
            "minLength": 1,
            "maxLength": 254,
            "description": "Required. The email address or username the new account signs in with. Use the one the user \
gave you; if they did not, ask them. NoHack shows it to the user, saves it, and types it if the form's field is empty."
        },
        "max_length": {
            "type": "integer",
            "minimum": 12,
            "description": "Only if the page says passwords have a maximum length. NoHack already follows limits set on the field itself."
        },
        "symbols": {
            "type": "string",
            "description": "Only if the page says which symbols a password may contain: those symbols, e.g. \"-_!\". An empty string means letters and digits only."
        },
        "purpose": purpose_property()
    });
    if let (Some(all), Some(extra)) = (properties.as_object_mut(), extra.as_object()) {
        all.extend(extra.clone());
    }
    json!({
        "name": SIGN_UP_TOOL,
        "title": "Sign up with NoHack",
        "description": "Create a new account on the site whose sign-up form is open in the page you are driving, with a \
strong password that NoHack makes and saves in the user's vault. Use it only when the user asked for a new account. \
First fill in everything on the form except the password fields (name, email, checkboxes); do not accept terms the user \
has not agreed to. Do not submit the form yourself. If the site asks for the email first and the password on a later \
page, go on to the page with the password field, then call this. After the user approves, NoHack saves the login, types \
the password (and its confirmation) and submits the form. The password is never returned; do not try to read it from the \
page, and do not touch the page while this runs. Afterwards sign in with nohack_fill_login when needed.",
        "inputSchema": { "type": "object", "properties": properties, "required": ["username", "purpose"] },
        "annotations": annotations("Sign up with NoHack", false)
    })
}

fn two_factor_tool() -> Value {
    let mut properties = browser_properties();
    let extra = json!({
        "item_id": {
            "type": "string",
            "description": "The account to set up, by id, when a previous call listed several for this site."
        },
        "username": {
            "type": "string",
            "description": "The account to set up, by its exact username or email. Pass it when you know which account the page is signed in to."
        },
        "purpose": purpose_property()
    });
    if let (Some(all), Some(extra)) = (properties.as_object_mut(), extra.as_object()) {
        all.extend(extra.clone());
    }
    json!({
        "name": TWO_FACTOR_TOOL,
        "title": "Set up 2FA with NoHack",
        "description": "Turn on two-factor authentication with an authenticator app (one-time codes) for an account whose \
login is already saved in NoHack. Use it only when the user asked for it. First open the site's 2FA setup page and choose \
\"authenticator app\", until the page shows the QR code or the setup key; then call this. After the user approves, NoHack \
reads the key from the page, saves it with the login, types the current code into the page's code field and submits it. If \
the code field only appears on the next page (result \"saved\"), go on to it without typing anything and call this again: \
the user is not asked twice. Do not read, copy or repeat the key or the QR code, and do not scan it yourself. Never returns \
the key or a code. Sign-ins with nohack_fill_login then enter the code by themselves.",
        "inputSchema": { "type": "object", "properties": properties, "required": ["purpose"] },
        "annotations": annotations("Set up 2FA with NoHack", false)
    })
}

fn status_tool() -> Value {
    json!({
        "name": STATUS_TOOL,
        "title": "NoHack status",
        "description": "Check, without asking the user anything, whether the NoHack app is running and whether its \
vault is unlocked. Use it to tell the user what to do before a task that will need a sign-in, or to find out why a \
sign-in failed. It does not say which sites have saved logins.",
        "inputSchema": { "type": "object", "properties": {} },
        "annotations": annotations("NoHack status", true)
    })
}

/// 断った理由を、エージェントが次に何をすべきか分かる文と、やり直してよいかにする。
/// やり直し: "no"（やり直さない）| "ask_user_first"（利用者に頼んでから）| "fix_and_retry"（直してから）| "wait_and_retry"（少し待ってから）。
fn explain(code: ErrorCode) -> (&'static str, &'static str) {
    match code {
        ErrorCode::Unavailable => ("The NoHack desktop app is not running. Ask the user to open it.", "ask_user_first"),
        ErrorCode::NotAllowed => ("NoHack did not accept this caller.", "no"),
        ErrorCode::Locked => (
            "The NoHack vault is locked. NoHack showed the user its unlock screen, but it was not unlocked in time. Ask the user to unlock NoHack, then call again.",
            "ask_user_first",
        ),
        ErrorCode::NoVault => ("NoHack has no vault yet. The user has to set it up first.", "ask_user_first"),
        ErrorCode::UnsupportedPage => ("This page cannot be filled (it must be an https page, or localhost).", "no"),
        ErrorCode::NotFound => ("NoHack has no saved login for the site this page is on. Do not try other sites' logins; tell the user.", "no"),
        ErrorCode::Denied => ("The user did not approve this request. Do not retry unless the user asks.", "no"),
        ErrorCode::NoAnswer => (
            "NoHack asked the user to approve, but they did not answer in time (they may be away). Nothing was filled. Tell the user, and call again only when they say they are ready.",
            "ask_user_first",
        ),
        ErrorCode::Busy => (
            "NoHack is already showing the user another approval request, so it did not show this one. Wait about a minute, then call again once.",
            "wait_and_retry",
        ),
        ErrorCode::NoBrowser => (
            "NoHack could not find your browser. It looks for a browser on this machine that accepts remote \
debugging (started with --remote-debugging-port=<port>; a browser driven only through --remote-debugging-pipe, as some \
automation libraries start it by default, cannot be reached), or one with the NoHack extension installed. If yours listens on a known \
debugging address, pass it as cdp_endpoint.",
            "fix_and_retry",
        ),
        ErrorCode::NoField => (
            "NoHack found no form it can fill on the page. To sign in, open the sign-in form (a username, password or one-time-code field must be visible); to sign up, open the form with the new-password field. Then call again.",
            "fix_and_retry",
        ),
        ErrorCode::NoCode => (
            "The page asks for a one-time code. NoHack has no 2FA setup for this account, and the user did not enter the code in the NoHack window. Ask the user to enter the code in the browser, or to enter it in the NoHack window and then call again.",
            "ask_user_first",
        ),
        ErrorCode::Navigated => ("The page changed while waiting for approval. Nothing was typed. Go back to the form and call again.", "fix_and_retry"),
        ErrorCode::AccountExists => (
            "NoHack already has a login for this username on this site, so it did not make a new one. Sign in with nohack_fill_login instead. If that does not work, ask the user what to do.",
            "no",
        ),
        ErrorCode::FormIncomplete => (
            "The sign-up form still has required fields that are empty or not valid (for example a name, a date or a checkbox). Fill them in, leave the password fields empty, then call again. The user was not asked yet.",
            "fix_and_retry",
        ),
        ErrorCode::OtherUsername => (
            "The email or username typed on the sign-up form is not the username you passed. Make them the same, then call again. The user was not asked yet.",
            "fix_and_retry",
        ),
        ErrorCode::NoSetup => (
            "NoHack found no authenticator-app setup on the page: no QR code or setup key it can read (or several different ones). Open the site's two-factor setup, choose the authenticator app, and wait until the QR code is visible; if it still fails, press the page's \"can't scan the code\" or \"enter the key manually\" link so the key is shown as text. Then call again.",
            "fix_and_retry",
        ),
        ErrorCode::BadRequest | ErrorCode::Excluded => ("NoHack could not understand the request. Check the arguments.", "fix_and_retry"),
    }
}

fn failure(error: &str, message: &str, retry: &str) -> (Value, bool) {
    (json!({ "result": "error", "error": error, "retry": retry, "next": message }), true)
}

fn refused(code: ErrorCode) -> (Value, bool) {
    let name = serde_json::to_value(code).ok().and_then(|v| v.as_str().map(str::to_owned)).unwrap_or_default();
    let (message, retry) = explain(code);
    failure(&name, message, retry)
}

/// アプリに届かなかった、または答えが返らなかった理由。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trouble {
    /// つながらない。アプリが動いていない。
    NotRunning,
    /// つながったが、時間内に答えが返らなかった。利用者がまだ確認の画面を見ているかもしれない。
    NoReply,
    /// 途中で切れた、または読めない答えだった。
    Broken,
}

fn forward(socket: &Path, caller: &str, request: Request, wait: Duration) -> Result<Response, Trouble> {
    let stream = Stream::connect(socket).map_err(|_| Trouble::NotRunning)?;
    let exchange = || -> Result<Response, FrameError> {
        stream.set_read_timeout(Some(wait))?;
        stream.set_write_timeout(Some(Duration::from_secs(10)))?;
        let mut writer = stream.try_clone()?;
        write_line_message(&mut writer, &Envelope { caller: caller.to_owned(), request })?;
        let line = read_line_message(&mut BufReader::new(stream.try_clone()?))?;
        Ok(serde_json::from_slice(&line)?)
    };
    exchange().map_err(|e| match e {
        FrameError::Io(e) if matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut) => Trouble::NoReply,
        _ => Trouble::Broken,
    })
}

fn troubled(trouble: Trouble) -> (Value, bool) {
    match trouble {
        Trouble::NotRunning => refused(ErrorCode::Unavailable),
        Trouble::NoReply => failure(
            "no_reply",
            "NoHack did not finish in time. The user may still be looking at its approval screen, and the sign-in may or may not have happened. Look at your page before doing anything; do not call again right away.",
            "ask_user_first",
        ),
        Trouble::Broken => failure(
            "interrupted",
            "The connection to the NoHack app broke before it answered (it may have been closed or updated). Look at your page to see whether the sign-in happened, then call again if it did not.",
            "wait_and_retry",
        ),
    }
}

/// 道具の引数から、アプリへの依頼を作る。
fn request(tool: &str, arguments: &Value) -> Result<Request, String> {
    if tool == STATUS_TOOL {
        return Ok(Request::Status);
    }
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
    // 説明は、窓口でも整える（アプリの側でもう一度整える）。利用者が承認画面で判断する手がかりなので、空では頼まない。
    let purpose = tidy_purpose(&text("purpose").unwrap_or_default());
    if purpose.is_empty() {
        return Err("purpose is required: one short sentence, in the user's language, saying what you are doing for the user that needs this. It is shown to the user on the approval screen.".into());
    }
    if tool == SIGN_UP_TOOL {
        let username = text("username").and_then(|name| checked_username(&name)).ok_or(
            "username is required: the email address or username for the new account, as the user gave it (up to 254 characters, no control characters).",
        )?;
        let max_length = match arguments.get("max_length") {
            None | Some(Value::Null) => None,
            Some(n) => Some(n.as_u64().and_then(|n| u32::try_from(n).ok()).ok_or("max_length must be a whole number.")?),
        };
        // 空の文字列は「記号を使わない」という指定なので、省いたときと区別する。
        let symbols = arguments.get("symbols").and_then(Value::as_str).map(str::to_owned);
        return Ok(Request::AgentSignUp { via, username, max_length, symbols, purpose });
    }
    if tool == TWO_FACTOR_TOOL {
        return Ok(Request::AgentTwoFactor { via, item: text("item_id"), username: text("username"), purpose });
    }
    if tool == PASSKEY_TOOL {
        return Ok(Request::AgentPasskey { via, purpose });
    }
    Ok(Request::AgentFill { via, item: text("item_id"), username: text("username"), submit: true, purpose })
}

/// アプリの応答を、道具の結果（JSON と、失敗かどうか）にする。
fn describe(response: &Response) -> (Value, bool) {
    match response {
        Response::Status { exists, unlocked } => {
            let (vault, next) = match (exists, unlocked) {
                (false, _) => ("none", "NoHack has no vault yet. The user has to set it up in the NoHack app before you can sign in with it."),
                (true, false) => (
                    "locked",
                    "The vault is locked. You can still call nohack_fill_login: NoHack will ask the user to unlock it, then to approve. If the user is not at this computer, ask them to unlock NoHack first.",
                ),
                (true, true) => ("unlocked", "Ready. Open the site's sign-in form, then call nohack_fill_login."),
            };
            (json!({ "result": "status", "app": "running", "vault": vault, "next": next }), false)
        }
        Response::AgentFilled { origin, title, username, step, outcome } => {
            let (done, next, failed) = match outcome.as_str() {
                "submitted" => (
                    "filled and submitted",
                    "This was typed into your page (a separate tab could not be used on this site). NoHack removes any password or code left in the page. If the page now asks for the next step (password or one-time code), call this tool again.",
                    false,
                ),
                "not_submitted" => (
                    "not_submitted",
                    "NoHack typed it into your page, but the page did not take the submit, so NoHack removed it again. Do not retry; ask the user to sign in on this site themselves.",
                    true,
                ),
                _ => (
                    "filled (not submitted)",
                    "The username was typed into your page but the form could not be submitted. Press the page's next button, then call this tool again.",
                    false,
                ),
            };
            (json!({ "result": done, "step": step, "site": origin, "account": title, "username": username, "next": next }), failed)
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
                "moved_site" => (
                    "continues_on_another_site",
                    "The sign-in went on to another site, which now asks for more (your page was moved there). Nothing was typed on that site. Call nohack_fill_login again; the user will be asked to approve for that site.",
                    false,
                ),
                "interrupted" => (
                    "interrupted",
                    "NoHack entered the listed steps in a separate tab but could not enter the next one; your page was moved to where it stopped. Look at your page: if it still asks to sign in, call nohack_fill_login again.",
                    true,
                ),
                "needs_code" => (
                    "needs_code",
                    "The site now asks for a one-time code. NoHack has no 2FA setup for this account, and the user did not enter the code in the NoHack window. Your page was moved to that step. Ask the user to enter the code in the browser, or to enter it in the NoHack window and then call again.",
                    true,
                ),
                _ => (
                    "submitted",
                    "The sign-in was submitted in a separate tab, but NoHack could not read the page that followed. Look at your page to see whether you are signed in.",
                    false,
                ),
            };
            (json!({ "result": result, "steps": steps, "site": origin, "account": title, "username": username, "next": next }), failed)
        }
        Response::AgentSignedUp { origin, title, username, outcome } => {
            let (result, next, failed) = match outcome.as_str() {
                "submitted" => (
                    "submitted",
                    "NoHack saved the new login and submitted the sign-up form, and the form is gone. Look at your page: the site may already have signed you in, may ask to confirm the email address (ask the user), or may show an error. If it asks to sign in, call nohack_fill_login. Do not sign up again.",
                    false,
                ),
                "not_submitted" => (
                    "not_submitted",
                    "NoHack saved the login and typed the password, but the form could not be submitted (a field is not valid, or the button stays disabled), so NoHack removed the password from the page again. Look at your page, fix what it asks for (pass max_length or symbols if it states a password rule), then call this tool once more: it reuses the saved login.",
                    true,
                ),
                _ => (
                    "still_on_form",
                    "NoHack saved the login and submitted the form, but your page still shows a sign-up form. NoHack removed the password from it. Look at your page. If the account was created, continue. If it shows an error you can fix, fix it (pass max_length or symbols if it states a password rule) and call this tool once more: it reuses the saved login. If it says the account already exists, stop and tell the user.",
                    true,
                ),
            };
            (json!({ "result": result, "saved": true, "site": origin, "account": title, "username": username, "next": next }), failed)
        }
        Response::AgentTwoFactor { origin, title, username, outcome } => {
            let (result, next, failed) = match outcome.as_str() {
                "submitted" => (
                    "submitted",
                    "NoHack saved the 2FA key, typed the code and submitted it, and the code field is gone. Look at your page to check that two-factor authentication is on. If the site now shows recovery (backup) codes, do not copy or repeat them: leave that page open and ask the user to save them.",
                    false,
                ),
                "saved" => (
                    "saved",
                    "NoHack saved the 2FA key, but could not type a code because no code field was ready on the page. Two-factor authentication is not on yet. Go on to the step that asks for the code (do not start over: that would make a new key), then call this tool again; the user will not be asked again for the next 10 minutes.",
                    false,
                ),
                "not_submitted" => (
                    "not_submitted",
                    "NoHack saved the 2FA key and typed the code, but the page did not take the submit, so NoHack removed the code again. Look at your page, fix what it asks for, then call this tool once more; the user will not be asked again.",
                    true,
                ),
                _ => (
                    "still_asking",
                    "NoHack saved the 2FA key and submitted the code, but the page still shows a code field. Look at your page. If two-factor authentication is on, continue. If it says the code is wrong, call this tool once more. If that fails too, tell the user that the setup was not finished on the site.",
                    true,
                ),
            };
            (json!({ "result": result, "saved": true, "site": origin, "account": title, "username": username, "next": next }), failed)
        }
        Response::AgentWatching { seconds: 0, .. } => (
            json!({ "result": "ready", "next": "The NoHack extension handles passkeys in this browser. Now start the site's passkey sign-in, or press its button that adds a passkey; the user will be asked to approve." }),
            false,
        ),
        Response::AgentWatching { origin, seconds } => (
            json!({ "result": "ready", "site": origin, "seconds": seconds, "next": "Now start the site's passkey sign-in in this page, or press its button that adds a passkey; the user will be asked to approve and has 90 seconds to answer, so give the page time. If the site then reports a failure such as NotAllowedError, the user declined or did not answer in time: ask the user before trying again. Call again if you switch to another page (tab)." }),
            false,
        ),
        Response::AgentChoose { origin, items } => {
            // エージェントに要るのは、選ぶための名前だけ。アイコンは渡さない。
            let accounts: Vec<Value> = items.iter().map(|i| json!({ "id": i.id, "title": i.title, "username": i.username })).collect();
            (
                json!({
                    "result": "choose_account",
                    "site": origin,
                    "accounts": accounts,
                    "next": "Several accounts are saved for this site. Usernames are partly hidden until the user approves. If the user already told you which account, call again with username set to its exact username or email. Otherwise ask the user which one (show them these titles and hints), then call again with item_id."
                }),
                false,
            )
        }
        // 複数のブラウザにまたがるときは、接続先だけが届く（ほかのブラウザのページの場所は届かない）。
        Response::AgentPages { pages } if pages.iter().all(|page| page.id.is_empty()) => {
            let browsers: Vec<&str> = pages.iter().filter_map(|page| page.endpoint.as_deref()).collect();
            let next = "Several browsers on this machine accept remote debugging. Call again with cdp_endpoint set to the one you are driving.";
            (json!({ "result": "choose_browser", "browsers": browsers, "next": next }), false)
        }
        Response::AgentPages { pages } => (
            json!({ "result": "choose_page", "pages": pages, "next": "NoHack found several candidate pages. Call again with page set to the id of the one you are driving (and cdp_endpoint set to its endpoint, if one is listed)." }),
            false,
        ),
        Response::Error { code } => refused(*code),
        _ => refused(ErrorCode::BadRequest),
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

/// 道具を 1 回呼ぶ。アプリの答えを待つので、時間がかかる。
fn call(socket: &Path, agent: &str, name: &str, arguments: &Value) -> Value {
    let (value, failed) = match request(name, arguments) {
        Ok(request) => {
            // 状態を聞くだけなら、すぐ返る。
            let wait = if name == STATUS_TOOL { Duration::from_secs(10) } else { ANSWER_TIMEOUT };
            match forward(socket, &format!("{AGENT_CALLER_PREFIX}{agent}"), request, wait) {
                Ok(response) => describe(&response),
                // アプリが動いていないことは、状態としては失敗ではない。
                Err(Trouble::NotRunning) if name == STATUS_TOOL => (
                    json!({ "result": "status", "app": "not_running", "vault": "unknown", "next": "The NoHack desktop app is not running. Ask the user to open it." }),
                    false,
                ),
                Err(trouble) => troubled(trouble),
            }
        }
        Err(problem) => failure("bad_request", &problem, "fix_and_retry"),
    };
    json!({ "content": [{ "type": "text", "text": value.to_string() }], "structuredContent": value, "isError": failed })
}

/// 標準出力。道具の呼び出しは別のスレッドで待つので、1 行ずつ、混ざらないように書く。
type Output = Arc<Mutex<Box<dyn Write + Send>>>;

fn send(output: &Output, message: &Value) {
    let mut output = output.lock().unwrap_or_else(|e| e.into_inner());
    let _ = writeln!(output, "{message}");
    let _ = output.flush();
}

struct Server {
    socket: PathBuf,
    agent: String,
}

/// すぐ返せる返事と、あとで返す返事（道具の呼び出し。アプリの答えを待つ）。
enum Reply {
    Now(Value),
    Later(std::thread::JoinHandle<()>),
}

impl Server {
    /// 1 つのメッセージを処理する。返事が要らないもの（通知）は None。
    /// 道具の呼び出しは別のスレッドで待ち、終わったら `output` に書く。待つ間も、ほかのメッセージ（ping など）に答えられる。
    fn handle(&mut self, message: &Value, output: &Output) -> Option<Reply> {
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
                    "serverInfo": { "name": "nohack", "title": "NoHack", "version": env!("CARGO_PKG_VERSION") },
                    "instructions": INSTRUCTIONS,
                }))
            }
            "ping" => Ok(json!({})),
            "tools/list" => Ok(json!({ "tools": [tool(), sign_up_tool(), two_factor_tool(), passkey_tool(), status_tool()] })),
            "tools/call" if [TOOL, SIGN_UP_TOOL, TWO_FACTOR_TOOL, PASSKEY_TOOL, STATUS_TOOL].iter().any(|known| params["name"] == *known) => {
                let name = params["name"].as_str().unwrap_or(TOOL).to_owned();
                let arguments = params.get("arguments").cloned().unwrap_or(Value::Null);
                let progress = params["_meta"].get("progressToken").filter(|token| !token.is_null()).cloned();
                let (socket, agent, output) = (self.socket.clone(), self.agent.clone(), Arc::clone(output));
                return Some(Reply::Later(std::thread::spawn(move || {
                    // 待っている間、利用者の答えを待っていることを知らせる（知らせを受けて待ち時間を延ばすクライアントがある）。
                    let (done, finished) = mpsc::channel::<()>();
                    let ticker = progress.map(|token| {
                        let output = Arc::clone(&output);
                        std::thread::spawn(move || {
                            let mut ticks = 0u64;
                            while finished.recv_timeout(PROGRESS_EVERY) == Err(RecvTimeoutError::Timeout) {
                                ticks += 1;
                                send(&output, &json!({ "jsonrpc": "2.0", "method": "notifications/progress", "params": {
                                    "progressToken": token, "progress": ticks, "message": "Waiting for the user in NoHack (unlock or approval)…"
                                } }));
                            }
                        })
                    });
                    let result = call(&socket, &agent, &name, &arguments);
                    drop(done);
                    if let Some(ticker) = ticker {
                        let _ = ticker.join();
                    }
                    send(&output, &json!({ "jsonrpc": "2.0", "id": id, "result": result }));
                })));
            }
            "tools/call" => Err((-32602, "Unknown tool")),
            _ => Err((-32601, "Method not found")),
        };
        Some(Reply::Now(match result {
            Ok(result) => json!({ "jsonrpc": "2.0", "id": id, "result": result }),
            Err((code, text)) => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": text } }),
        }))
    }
}

/// `nohack-mcp create-vault`: 動いているアプリに、Vault がなければ作らせる。結果の JSON と、終了コード。
/// MCP の道具にはしない（エージェントが道具として呼ぶものではないので）。
fn create_vault(socket: &Path) -> (Value, i32) {
    match forward(socket, CLI_CALLER, Request::CreateVault, Duration::from_secs(180)) {
        Ok(Response::VaultCreated { created, stored_in, recovery }) => {
            let next = if created {
                "The vault was created. Add logins in the NoHack app. Unlocking it needs Touch ID or the Mac login password."
            } else {
                "A vault already exists. Nothing was changed."
            };
            (json!({ "result": if created { "created" } else { "exists" }, "stored_in": stored_in, "recovery": recovery, "next": next }), 0)
        }
        // 古いアプリは、この依頼を読めない。
        Ok(Response::Error { code: ErrorCode::BadRequest }) => {
            (failure("unsupported", "The running NoHack app is too old for this command. Update it and try again.", "no").0, 1)
        }
        // アプリには届いている。「動いていない」と言わない。
        Ok(Response::Error { code: ErrorCode::Unavailable }) => (
            failure(
                "create_failed",
                "NoHack is running but could not create the vault. If the Mac's screen is locked, unlock it and run the command again. The reason is in the app's log.",
                "ask_user_first",
            )
            .0,
            1,
        ),
        Ok(Response::Error { code }) => (refused(code).0, 1),
        Ok(_) => (troubled(Trouble::Broken).0, 1),
        Err(Trouble::NotRunning) => (refused(ErrorCode::Unavailable).0, 1),
        Err(_) => (failure("no_reply", "NoHack did not answer. Run the command again: it never overwrites a vault.", "wait_and_retry").0, 1),
    }
}

fn main() -> io::Result<()> {
    let Some(socket) = socket_path() else {
        eprintln!("HOME is not set");
        std::process::exit(1);
    };
    if std::env::args().nth(1).as_deref() == Some("create-vault") {
        let (answer, code) = create_vault(&socket);
        println!("{answer}");
        std::process::exit(code);
    }
    let mut server = Server { socket, agent: "unknown".into() };
    let output: Output = Arc::new(Mutex::new(Box::new(io::stdout())));
    let mut waiting = Vec::new();
    for line in io::stdin().lock().lines() {
        let line = line?;
        if line.trim().is_empty() {
            continue;
        }
        match serde_json::from_str::<Value>(&line) {
            Ok(message) => match server.handle(&message, &output) {
                Some(Reply::Now(reply)) => send(&output, &reply),
                Some(Reply::Later(call)) => waiting.push(call),
                None => {}
            },
            Err(_) => send(&output, &json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": "Parse error" } })),
        }
        waiting.retain(|call| !call.is_finished());
    }
    // 入力が閉じても、頼まれた分の答えは返してから終わる。
    for call in waiting {
        let _ = call.join();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use browser_protocol::MatchedItem;

    fn server() -> Server {
        Server { socket: PathBuf::from("/nonexistent/nohack.sock"), agent: "unknown".into() }
    }

    /// 書かれた行を集める出力。
    fn sink() -> (Output, Arc<Mutex<Vec<u8>>>) {
        struct Sink(Arc<Mutex<Vec<u8>>>);
        impl Write for Sink {
            fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
                self.0.lock().unwrap().extend_from_slice(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let written = Arc::new(Mutex::new(Vec::new()));
        (Arc::new(Mutex::new(Box::new(Sink(Arc::clone(&written))))), written)
    }

    /// すぐ返る返事。
    fn now(server: &mut Server, message: Value) -> Option<Value> {
        match server.handle(&message, &sink().0)? {
            Reply::Now(reply) => Some(reply),
            Reply::Later(_) => panic!("expected an immediate reply"),
        }
    }

    /// 道具の呼び出しの返事（別のスレッドで待って、出力に書かれる）。
    fn called(server: &mut Server, message: Value) -> Vec<Value> {
        let (output, written) = sink();
        match server.handle(&message, &output) {
            Some(Reply::Later(call)) => call.join().unwrap(),
            _ => panic!("expected a tool call"),
        }
        let text = String::from_utf8(written.lock().unwrap().clone()).unwrap();
        text.lines().map(|line| serde_json::from_str(line).unwrap()).collect()
    }

    #[test]
    fn the_handshake_lists_the_tools_and_keeps_the_agent_name_tame() {
        let mut server = server();
        let hello = json!({ "jsonrpc": "2.0", "id": 1, "method": "initialize",
            "params": { "protocolVersion": "2025-03-26", "clientInfo": { "name": "Claude\n<b>Code</b> — \u{202e}x" } } });
        let reply = now(&mut server, hello).unwrap();
        assert_eq!(reply["result"]["protocolVersion"], "2025-03-26");
        assert_eq!(server.agent, "ClaudebCodeb  x");
        assert_eq!(now(&mut server, json!({ "jsonrpc": "2.0", "method": "notifications/initialized" })), None);
        let tools = now(&mut server, json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list" })).unwrap();
        let names: Vec<&str> = tools["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
        assert_eq!(names, [TOOL, SIGN_UP_TOOL, TWO_FACTOR_TOOL, PASSKEY_TOOL, STATUS_TOOL]);
        for key in ["browser", "cdp_endpoint", "page", "item_id", "username"] {
            assert!(tools["result"]["tools"][0]["inputSchema"]["properties"][key].is_object(), "{key}");
        }
        // 状態を聞く道具だけが「読むだけ」。
        assert_eq!(tools["result"]["tools"][4]["annotations"]["readOnlyHint"], true);
        assert_eq!(tools["result"]["tools"][0]["annotations"]["readOnlyHint"], false);
        assert_eq!(now(&mut server, json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/call", "params": { "name": "dump_all" } })).unwrap()["error"]["code"], -32602);
    }

    #[test]
    fn a_call_answers_with_one_json_object_that_says_what_to_do_next() {
        let mut server = server();
        // アプリが動いていなければ、その旨を、機械で読める形で返す。
        let call = json!({ "jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": { "name": TOOL, "arguments": { "browser": "extension", "purpose": "テスト" } } });
        let replies = called(&mut server, call);
        assert_eq!(replies.len(), 1);
        let result = &replies[0]["result"];
        assert_eq!((replies[0]["id"].as_i64(), result["isError"].as_bool()), (Some(3), Some(true)));
        let body: Value = serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap();
        assert_eq!(body, result["structuredContent"]);
        assert_eq!((body["result"].as_str(), body["error"].as_str(), body["retry"].as_str()), (Some("error"), Some("unavailable"), Some("ask_user_first")));
        assert!(body["next"].as_str().unwrap().contains("not running"));
        // 状態を聞いただけなら、動いていないことは失敗ではない。
        let status = json!({ "jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": { "name": STATUS_TOOL } });
        let result = &called(&mut server, status)[0]["result"];
        assert_eq!((result["isError"].as_bool(), result["structuredContent"]["app"].as_str()), (Some(false), Some("not_running")));
        // 説明のない依頼は、アプリに送らずに、直し方を返す。
        let bare = json!({ "jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": { "name": TOOL, "arguments": {} } });
        let result = &called(&mut server, bare)[0]["result"];
        assert_eq!((result["structuredContent"]["error"].as_str(), result["structuredContent"]["retry"].as_str()), (Some("bad_request"), Some("fix_and_retry")));
        assert!(result["structuredContent"]["next"].as_str().unwrap().contains("purpose is required"));
    }

    #[test]
    fn the_server_keeps_answering_while_a_call_waits_and_reports_progress() {
        use local_ipc::Listener;
        let dir = std::env::temp_dir().join(format!("nh-mcp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("b.sock");
        let listener = Listener::bind(&socket).unwrap();
        let (release, held) = mpsc::channel::<()>();
        // アプリの役: 依頼を受け取り、合図があるまで（利用者の答えを待つように）黙っている。
        let app = std::thread::spawn(move || {
            let stream = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            let line = read_line_message(&mut BufReader::new(stream)).unwrap();
            let envelope: Envelope = serde_json::from_slice(&line).unwrap();
            held.recv().unwrap();
            write_line_message(&mut writer, &Response::error(ErrorCode::NoAnswer)).unwrap();
            envelope
        });
        let mut server = Server { socket, agent: "tester".into() };
        let (output, written) = sink();
        let call = json!({ "jsonrpc": "2.0", "id": 7, "method": "tools/call",
            "params": { "name": TOOL, "arguments": { "purpose": "請求書を取るため" }, "_meta": { "progressToken": "p1" } } });
        let Some(Reply::Later(waiting)) = server.handle(&call, &output) else { panic!("expected a tool call") };
        // 待っている間も、ほかのメッセージには答える。
        assert_eq!(now(&mut server, json!({ "jsonrpc": "2.0", "id": 8, "method": "ping" })).unwrap()["result"], json!({}));
        release.send(()).unwrap();
        waiting.join().unwrap();
        let envelope = app.join().unwrap();
        assert_eq!(envelope.caller, "agent:tester");
        assert!(matches!(envelope.request, Request::AgentFill { purpose, .. } if purpose == "請求書を取るため"));
        let text = String::from_utf8(written.lock().unwrap().clone()).unwrap();
        let last: Value = serde_json::from_str(text.lines().last().unwrap()).unwrap();
        // 答えがなかったことは、断られたこととは別の理由として届く。
        assert_eq!((last["id"].as_i64(), last["result"]["structuredContent"]["error"].as_str()), (Some(7), Some("no_answer")));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_vault_that_could_not_be_created_is_not_reported_as_a_stopped_app() {
        use local_ipc::Listener;
        let dir = std::env::temp_dir().join(format!("nh-mcp-create-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let socket = dir.join("b.sock");
        let listener = Listener::bind(&socket).unwrap();
        let app = std::thread::spawn(move || {
            let stream = listener.accept().unwrap();
            let mut writer = stream.try_clone().unwrap();
            read_line_message(&mut BufReader::new(stream)).unwrap();
            write_line_message(&mut writer, &Response::error(ErrorCode::Unavailable)).unwrap();
        });
        let (answer, code) = create_vault(&socket);
        app.join().unwrap();
        assert_eq!((answer["error"].as_str(), code), (Some("create_failed"), 1));
        // つながらないときは、これまでどおり「動いていない」。
        let (answer, _) = create_vault(Path::new("/nonexistent/nohack.sock"));
        assert_eq!(answer["error"], "unavailable");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_purpose_is_passed_on_tidied() {
        let asked = request(TOOL, &json!({ "purpose": "  Issue #42 に\n返信する " }));
        assert_eq!(asked, Ok(Request::AgentFill { via: AgentBrowser::Auto, item: None, username: None, submit: true, purpose: "Issue #42 に 返信する".into() }));
        let tools = tool();
        assert_eq!(tools["inputSchema"]["required"][0], "purpose");
        assert_eq!(passkey_tool()["inputSchema"]["required"][0], "purpose");
        // 空白や制御文字だけの説明は、説明がないのと同じ。
        assert!(request(TOOL, &json!({ "purpose": " \n\u{200b} " })).is_err());
        assert!(request(PASSKEY_TOOL, &json!({})).is_err());
        assert_eq!(request(STATUS_TOOL, &Value::Null), Ok(Request::Status));
    }

    #[test]
    fn arguments_become_requests() {
        let why = || "p".to_owned();
        assert_eq!(
            request(TOOL, &json!({ "browser": "cdp", "cdp_endpoint": "http://127.0.0.1:9222", "page": "ABC", "submit": false, "purpose": "p" })),
            Ok(Request::AgentFill {
                via: AgentBrowser::Cdp { endpoint: Some("http://127.0.0.1:9222".into()), target: Some("ABC".into()) },
                item: None,
                username: None,
                submit: true,
                purpose: why()
            })
        );
        assert_eq!(
            request(TOOL, &json!({ "browser": "extension", "item_id": "7", "purpose": "p" })),
            Ok(Request::AgentFill { via: AgentBrowser::Extension, item: Some("7".into()), username: None, submit: true, purpose: why() })
        );
        assert_eq!(
            request(PASSKEY_TOOL, &json!({ "browser": "cdp", "cdp_endpoint": "http://127.0.0.1:9222", "purpose": "p" })),
            Ok(Request::AgentPasskey { via: AgentBrowser::Cdp { endpoint: Some("http://127.0.0.1:9222".into()), target: None }, purpose: why() })
        );
        // 接続先を省くと、アプリがこの端末のブラウザを探す。
        let found = AgentBrowser::Cdp { endpoint: None, target: None };
        assert_eq!(request(TOOL, &json!({ "browser": "cdp", "purpose": "p" })), Ok(Request::AgentFill { via: found, item: None, username: None, submit: true, purpose: why() }));
    }

    #[test]
    fn a_sign_up_needs_a_username_and_passes_on_the_password_rules() {
        let asked = |more: Value| {
            let mut arguments = json!({ "purpose": "p", "username": " me@example.com " });
            arguments.as_object_mut().unwrap().extend(more.as_object().unwrap().clone());
            request(SIGN_UP_TOOL, &arguments)
        };
        let expected = |max_length, symbols: Option<&str>| {
            Ok(Request::AgentSignUp { via: AgentBrowser::Auto, username: "me@example.com".into(), max_length, symbols: symbols.map(str::to_owned), purpose: "p".into() })
        };
        assert_eq!(asked(json!({})), expected(None, None));
        assert_eq!(asked(json!({ "max_length": 16, "symbols": "" })), expected(Some(16), Some("")));
        assert!(asked(json!({ "max_length": "x" })).is_err());
        assert!(asked(json!({ "username": "" })).is_err());
        assert!(request(SIGN_UP_TOOL, &json!({ "username": "me" })).is_err());
        let ended = |outcome: &str| {
            describe(&Response::AgentSignedUp { origin: "https://shop.example".into(), title: "shop.example".into(), username: "me".into(), outcome: outcome.into() })
        };
        assert!(!ended("submitted").1 && ended("not_submitted").1 && ended("still_here").1);
        assert_eq!(ended("still_here").0["result"], "still_on_form");
    }

    #[test]
    fn the_browser_can_be_left_to_nohack() {
        let why = || "p".to_owned();
        assert_eq!(request(TOOL, &json!({ "purpose": "p" })), Ok(Request::AgentFill { via: AgentBrowser::Auto, item: None, username: None, submit: true, purpose: why() }));
        assert_eq!(request(PASSKEY_TOOL, &json!({ "purpose": "p" })), Ok(Request::AgentPasskey { via: AgentBrowser::Auto, purpose: why() }));
        // ページだけ言われたら、デバッグ接続のブラウザを探して、そのページを使う。
        let chosen = AgentBrowser::Cdp { endpoint: None, target: Some("ABC".into()) };
        assert_eq!(request(TOOL, &json!({ "page": "ABC", "purpose": "p" })), Ok(Request::AgentFill { via: chosen, item: None, username: None, submit: true, purpose: why() }));
        assert!(request(TOOL, &json!({ "browser": "firefox", "purpose": "p" })).is_err());
    }

    #[test]
    fn results_never_carry_a_password_field() {
        let (body, failed) = describe(&Response::AgentFilled {
            origin: "https://shop.example".into(),
            title: "Shop".into(),
            username: "me".into(),
            step: "code".into(),
            outcome: "submitted".into(),
        });
        assert!(!failed && body["result"] == "filled and submitted" && body["step"] == "code");
        let items = vec![MatchedItem { id: "2".into(), title: "Bank".into(), username: "a".into(), brand: None, icon: "data:image/png;base64,AAAA".into() }];
        let (body, _) = describe(&Response::AgentChoose { origin: "https://bank.example".into(), items });
        assert_eq!(body["accounts"], json!([{ "id": "2", "title": "Bank", "username": "a" }]));
        // 万一アプリが認証情報を返しても、エージェントには渡さない。
        let (body, failed) = describe(&Response::Credentials { username: "me".into(), password: "hunter2".into() });
        assert!(failed && !body.to_string().contains("hunter2"));
        let apart = |outcome: &str| {
            describe(&Response::AgentSignedIn {
                origin: "https://shop.example".into(),
                title: "Shop".into(),
                username: "me".into(),
                steps: vec!["username".into(), "password".into()],
                outcome: outcome.into(),
            })
        };
        let (body, failed) = apart("signed_in");
        assert!(!failed && body["result"] == "signed_in" && body["steps"] == json!(["username", "password"]));
        assert!(apart("still_asking").1 && apart("needs_code").1 && !apart("unknown").1);
        assert!(apart("interrupted").1 && !apart("moved_site").1);
        assert_eq!(apart("moved_site").0["result"], "continues_on_another_site");
    }

    #[test]
    fn setting_up_2fa_needs_a_purpose_and_reports_what_to_do_next() {
        assert!(request(TWO_FACTOR_TOOL, &json!({})).is_err());
        let asked = request(TWO_FACTOR_TOOL, &json!({ "purpose": "p", "username": "me" }));
        assert_eq!(asked, Ok(Request::AgentTwoFactor { via: AgentBrowser::Auto, item: None, username: Some("me".into()), purpose: "p".into() }));
        let answer = |outcome: &str| {
            describe(&Response::AgentTwoFactor { origin: "https://shop.example".into(), title: "Shop".into(), username: "me".into(), outcome: outcome.into() })
        };
        for (outcome, result, failed) in [("submitted", "submitted", false), ("saved", "saved", false), ("still_here", "still_asking", true), ("not_submitted", "not_submitted", true)] {
            let (body, bad) = answer(outcome);
            assert_eq!((body["result"].as_str(), body["saved"].as_bool(), bad), (Some(result), Some(true), failed));
        }
    }

    #[test]
    fn every_refusal_has_a_code_a_next_step_and_a_retry_hint() {
        let all = [
            ErrorCode::Unavailable, ErrorCode::NotAllowed, ErrorCode::Locked, ErrorCode::NoVault, ErrorCode::UnsupportedPage,
            ErrorCode::NotFound, ErrorCode::Denied, ErrorCode::NoAnswer, ErrorCode::Busy, ErrorCode::BadRequest, ErrorCode::Excluded,
            ErrorCode::NoBrowser, ErrorCode::NoField, ErrorCode::NoCode, ErrorCode::Navigated,
            ErrorCode::AccountExists, ErrorCode::FormIncomplete, ErrorCode::OtherUsername, ErrorCode::NoSetup,
        ];
        for code in all {
            let (body, failed) = describe(&Response::error(code));
            assert!(failed && body["result"] == "error", "{code:?}");
            assert!(!body["error"].as_str().unwrap().is_empty() && !body["next"].as_str().unwrap().is_empty(), "{code:?}");
            assert!(["no", "ask_user_first", "fix_and_retry", "wait_and_retry"].contains(&body["retry"].as_str().unwrap()), "{code:?}");
        }
        // 断られた・答えがなかった・別の確認中は、エージェントのすることが違う。
        let retry = |code| describe(&Response::error(code)).0["retry"].as_str().unwrap().to_owned();
        assert_eq!((retry(ErrorCode::Denied), retry(ErrorCode::NoAnswer), retry(ErrorCode::Busy)), ("no".into(), "ask_user_first".into(), "wait_and_retry".into()));
        let (body, _) = describe(&Response::Status { exists: true, unlocked: false });
        assert_eq!((body["app"].as_str(), body["vault"].as_str()), (Some("running"), Some("locked")));
        assert_eq!(troubled(Trouble::NoReply).0["error"], "no_reply");
    }
}
