//! 復旧断片を預かるクラウドの Web 画面。
//!
//! できるのは、パスキーの登録、復旧の要求と取り消し、預けたものの削除だけ。Vault を開く機能も、
//! 鍵・断片・パスワードを入れる欄も**作らない**。Web の画面は配る側がいつでも差し替えられるので、
//! 乗っ取られても漏れるものがないようにする（`docs/sync-and-custody.md`）。

use i18n::tr;
use leptos::ev::SubmitEvent;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::de::DeserializeOwned;
use serde::Deserialize;
use serde_json::{json, Value};
use wasm_bindgen::prelude::*;

#[wasm_bindgen(module = "/passkey.js")]
extern "C" {
    #[wasm_bindgen(catch)]
    async fn create(options: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    async fn get(options: &str) -> Result<JsValue, JsValue>;
    #[wasm_bindgen(catch)]
    async fn send(method: &str, path: &str, body: &str, session: &str) -> Result<JsValue, JsValue>;
    fn when(seconds: f64) -> String;
}

const MARK: &str = include_str!("../mark.svg");

/// 失敗。401 は、続け方が違うので分けて扱う。
#[derive(Clone, PartialEq)]
enum Failed {
    Unauthorized,
    Text(String),
}

type Answer<T> = Result<T, Failed>;

fn text(message: &str) -> Failed {
    Failed::Text(message.to_owned())
}

async fn call<T: DeserializeOwned>(method: &str, path: &str, body: Option<Value>, session: &str) -> Answer<T> {
    let offline = || text(tr!("つながりませんでした。通信を確かめて、もう一度お試しください。", "Couldn't connect. Check your connection and try again."));
    let body = body.map(|b| b.to_string()).unwrap_or_default();
    let answer = send(method, path, &body, session).await.map_err(|_| offline())?.as_string().ok_or_else(offline)?;
    let (status, body) = answer.split_once('\n').ok_or_else(offline)?;
    match status {
        "200" => serde_json::from_str(body).map_err(|_| offline()),
        "204" => serde_json::from_str("null").map_err(|_| offline()),
        "401" => Err(Failed::Unauthorized),
        "400" => Err(text(tr!("内容が正しくありません。6 桁をもう一度確かめてください。", "That isn't right. Check the 6 digits again."))),
        "404" => Err(text(tr!("預けられたものが見つかりません。", "Nothing is stored for this account."))),
        "429" => Err(text(tr!("要求が多すぎます。進行中の要求を取り消してからお試しください。", "Too many requests. Cancel a pending one first."))),
        _ => Err(text(tr!("処理に失敗しました。もう一度お試しください。", "Something went wrong. Please try again."))),
    }
}

#[derive(Deserialize)]
struct Ceremony {
    ceremony: String,
    options: Value,
}

fn stopped() -> Failed {
    text(tr!("パスキーの操作が完了しませんでした。もう一度お試しください。", "The passkey step wasn't completed. Please try again."))
}

async fn finish<T: DeserializeOwned>(path: &str, ceremony: String, made: Result<JsValue, JsValue>) -> Answer<T> {
    let made = made.ok().and_then(|v| v.as_string()).ok_or_else(stopped)?;
    let credential: Value = serde_json::from_str(&made).map_err(|_| stopped())?;
    call("POST", path, Some(json!({ "ceremony": ceremony, "credential": credential })), "").await
}

async fn sign_in() -> Answer<String> {
    #[derive(Deserialize)]
    struct Session {
        session: String,
    }
    let begun: Ceremony = call("POST", "/web/sign-in/start", None, "").await?;
    let made = get(&begun.options.to_string()).await;
    finish::<Session>("/web/sign-in/finish", begun.ceremony, made).await.map(|s| s.session)
}

/// 登録する。結果は、そのパスキーが別の端末へ同期されるか。
async fn register(link: &str, session: &str) -> Answer<bool> {
    #[derive(Deserialize)]
    struct Synced {
        synced: bool,
    }
    let begun: Ceremony = call("POST", "/web/register/start", Some(json!({ "link": link })), session).await?;
    let made = create(&begun.options.to_string()).await;
    finish::<Synced>("/web/register/finish", begun.ceremony, made).await.map(|s| s.synced)
}

#[derive(Clone, PartialEq, Deserialize)]
struct Pending {
    id: String,
    requested_at: u64,
    release_at: u64,
}

#[derive(Clone, PartialEq, Deserialize)]
struct Status {
    deposited: bool,
    passkeys: usize,
    synced_passkey: bool,
    pending: Vec<Pending>,
}

/// 画面の共通の状態。本人確認の結果（`session`）は、この画面を閉じると消える。
#[derive(Clone, Copy)]
struct Ctx {
    busy: RwSignal<bool>,
    error: RwSignal<Option<String>>,
}

impl Ctx {
    fn run<T: 'static>(self, work: impl std::future::Future<Output = Answer<T>> + 'static, then: impl FnOnce(T) + 'static, unauthorized: impl FnOnce() + 'static) {
        if self.busy.get_untracked() {
            return;
        }
        self.busy.set(true);
        self.error.set(None);
        spawn_local(async move {
            let result = work.await;
            self.busy.set(false);
            match result {
                Ok(value) => then(value),
                Err(Failed::Text(message)) => self.error.set(Some(message)),
                Err(Failed::Unauthorized) => unauthorized(),
            }
        });
    }

    fn expired(self) -> impl FnOnce() {
        move || self.error.set(Some(tr!("本人確認ができませんでした。このパスキーは登録されていないか、時間が切れています。", "We couldn't verify you. This passkey isn't registered, or the session has expired.").into()))
    }
}

/// パスキーを登録する（アプリから開く）。
#[component]
fn Register(link: String) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let link = StoredValue::new(link);
    let synced = RwSignal::new(None::<bool>);
    // 既にパスキーがあるときは、先に今のパスキーで本人確認をする。
    let known = RwSignal::new(false);
    let add = move |session: String| {
        ctx.run(
            async move { register(&link.get_value(), &session).await },
            move |ok| synced.set(Some(ok)),
            move || {
                if known.get_untracked() {
                    ctx.error.set(Some(tr!("このリンクは使えなくなりました。アプリから開き直してください。", "This link has expired. Open it again from the app.").into()));
                }
                known.set(true);
            },
        )
    };
    let start = move |_| {
        if known.get_untracked() {
            ctx.run(sign_in(), add, ctx.expired());
        } else {
            add(String::new());
        }
    };
    view! {
        <h1>{tr!("復旧用のパスキーを登録", "Add a recovery passkey")}</h1>
        {move || match synced.get() {
            Some(true) => view! {
                <p class="done">{tr!("登録できました。", "Passkey added.")}</p>
                <p>{tr!("NoHack のアプリに戻り、「登録が済んだので預ける」を押してください。この画面は閉じてかまいません。", "Go back to the NoHack app and choose “I've added it — continue”. You can close this page.")}</p>
            }.into_any(),
            Some(false) => view! {
                <p class="warn">{tr!(
                    "登録しましたが、このパスキーはこの端末の中だけにあります。端末を失うと使えないので、アプリから開き直して、スマートフォンか、同期されるパスキーでも登録してください。",
                    "Added, but this passkey exists only on this device. If you lose the device you lose the passkey, so open this page again from the app and add one on your phone or one that syncs."
                )}</p>
            }.into_any(),
            None => view! {
                <p>{tr!(
                    "端末を全て失ったとき、このパスキーであなた本人だと確かめます。iCloud キーチェーンや Google パスワード マネージャーなど、別の端末でも使える場所に保存してください。",
                    "If you ever lose your devices, this passkey proves it's you. Save it somewhere that works on your other devices, such as iCloud Keychain or Google Password Manager."
                )}</p>
                {move || known.get().then(|| view! { <p class="warn">{tr!("既にパスキーが登録されています。追加するには、先に今のパスキーで本人確認をしてください。", "A passkey is already registered. Verify with it first to add another.")}</p> })}
                <button class="primary" disabled=move || ctx.busy.get() on:click=start>
                    {move || if known.get() { tr!("今のパスキーで確認して追加", "Verify and add another") } else { tr!("パスキーを登録", "Add a passkey") }}
                </button>
            }.into_any(),
        }}
    }
}

/// 復旧を要求する（新しい端末のアプリから開く）。
#[component]
fn Recover(key: String) -> impl IntoView {
    #[derive(Deserialize)]
    struct Made {
        request: Pending,
    }
    let ctx = expect_context::<Ctx>();
    let key = StoredValue::new(key);
    let code = RwSignal::new(String::new());
    let made = RwSignal::new(None::<Pending>);
    let submit = move |ev: SubmitEvent| {
        ev.prevent_default();
        let digits: String = code.get_untracked().chars().filter(char::is_ascii_digit).collect();
        ctx.run(
            async move {
                let session = sign_in().await?;
                call::<Made>("POST", "/web/recover", Some(json!({ "key": key.get_value(), "code": digits })), &session).await
            },
            move |m| made.set(Some(m.request)),
            ctx.expired(),
        )
    };
    view! {
        <h1>{tr!("新しい端末に復旧する", "Recover on a new device")}</h1>
        {move || match made.get() {
            Some(request) => view! {
                <p class="done">{tr!("受け付けました。", "Request received.")}</p>
                <p>{tr!("{at}から、NoHack のアプリで復旧できます。それまで、アプリもこの画面も閉じてかまいません。", "You can finish in the NoHack app from {at}. Until then you can close both the app and this page.", at = when(request.release_at as f64))}</p>
                <p class="hint">{tr!("この待ち時間は、他人が勝手に復旧しようとしたときに、あなたが気付いて取り消すためのものです。短くはできません。", "The wait gives you time to notice and cancel if someone else is trying to get in. It can't be shortened.")}</p>
            }.into_any(),
            None => view! {
                <form on:submit=submit>
                    <label for="code">{tr!("新しい端末の NoHack に出ている 6 桁", "The 6 digits shown in NoHack on your new device")}</label>
                    <input id="code" inputmode="numeric" autocomplete="off" maxlength="7" placeholder="000000" prop:value=move || code.get() on:input:target=move |ev| code.set(ev.target().value()) />
                    <button class="primary" type="submit" disabled=move || ctx.busy.get() || code.get().chars().filter(char::is_ascii_digit).count() != 6>{tr!("パスキーで確認して要求する", "Verify with passkey and request")}</button>
                </form>
                <p class="hint">{tr!("NoHack が、パスワードや復旧用の文字列をこの画面で尋ねることはありません。", "NoHack never asks for passwords or recovery text on this page.")}</p>
            }.into_any(),
        }}
    }
}

/// 預けたものの様子。要求の取り消しと、全ての削除。
#[component]
fn Home() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let session = RwSignal::new(String::new());
    let status = RwSignal::new(None::<Status>);
    let sure = RwSignal::new(false);
    let erased = RwSignal::new(false);
    let load = move || ctx.run(async move { call::<Status>("GET", "/web/status", None, &session.get_untracked()).await }, move |s| status.set(Some(s)), ctx.expired());
    let enter = move |_| {
        ctx.run(sign_in(), move |s| { session.set(s); load() }, ctx.expired())
    };
    let cancel = move |id: String| {
        ctx.run(async move { call::<()>("POST", "/web/cancel", Some(json!({ "request": id })), &session.get_untracked()).await }, move |()| load(), ctx.expired())
    };
    let erase = move |_| {
        if !sure.get_untracked() {
            sure.set(true);
            return;
        }
        ctx.run(
            async move { call::<()>("POST", "/web/erase", None, &session.get_untracked()).await },
            move |()| { status.set(None); erased.set(true) },
            ctx.expired(),
        )
    };
    view! {
        <h1>{tr!("NoHack の復旧", "NoHack recovery")}</h1>
        {move || match status.get() {
            _ if erased.get() => view! { <p class="done">{tr!("全て消しました。", "Everything has been deleted.")}</p> }.into_any(),
            None => view! {
                <p>{tr!("預けてある復旧断片の様子を見たり、身に覚えのない復旧の要求を取り消したりできます。", "See your stored recovery share, or cancel a recovery request you didn't make.")}</p>
                <button class="primary" disabled=move || ctx.busy.get() on:click=enter>{tr!("パスキーで確認", "Verify with passkey")}</button>
            }.into_any(),
            Some(found) => {
                let none = found.pending.is_empty();
                let requests = found.pending.iter().cloned().map(|p| {
                    let id = p.id.clone();
                    view! {
                        <div class="card alert">
                            <strong>{tr!("復旧の要求が出ています", "A recovery request is pending")}</strong>
                            <p>{tr!("{asked}に要求され、{at}から復旧できるようになります。身に覚えがなければ取り消してください。", "Requested {asked}. It can go ahead from {at}. If this wasn't you, cancel it.", asked = when(p.requested_at as f64), at = when(p.release_at as f64))}</p>
                            <button class="danger" disabled=move || ctx.busy.get() on:click=move |_| cancel(id.clone())>{tr!("取り消す", "Cancel request")}</button>
                        </div>
                    }
                }).collect_view();
                view! {
                    {requests}
                    <div class="card">
                        <p>{if found.deposited { tr!("復旧断片を 1 個預かっています。これだけでは何も開けません。", "One recovery share is stored. It can't open anything on its own.") } else { tr!("まだ何も預かっていません。", "Nothing is stored yet.") }}</p>
                        <p class="hint">{tr!("登録したパスキー: {n} 個", "Passkeys: {n}", n = found.passkeys)}</p>
                        {(!found.synced_passkey).then(|| view! { <p class="warn">{tr!("別の端末でも使えるパスキーがありません。アプリから追加してください。", "None of your passkeys work on other devices. Add one from the app.")}</p> })}
                        {none.then(|| view! { <p class="hint">{tr!("復旧の要求は出ていません。", "No recovery requests.")}</p> })}
                    </div>
                    <button class="danger" disabled=move || ctx.busy.get() on:click=erase>
                        {move || if sure.get() { tr!("もう一度押すと全て消えます（元に戻せません）", "Press again to delete everything (can't be undone)") } else { tr!("預けたものを全て消す", "Delete everything stored") }}
                    </button>
                }.into_any()
            }
        }}
    }
}

#[component]
fn App(hash: String) -> impl IntoView {
    let ctx = Ctx { busy: RwSignal::new(false), error: RwSignal::new(None) };
    provide_context(ctx);
    let hex = |k: &str| k.len() == 64 && k.bytes().all(|b| b.is_ascii_hexdigit());
    let page = if let Some(link) = hash.strip_prefix("#register=") {
        view! { <Register link=link.to_owned() /> }.into_any()
    } else if let Some(key) = hash.strip_prefix("#recover=").filter(|k| hex(k)) {
        view! { <Recover key=key.to_owned() /> }.into_any()
    } else {
        view! { <Home /> }.into_any()
    };
    view! {
        <main>
            <span class="mark" inner_html=MARK></span>
            {page}
            {move || ctx.error.get().map(|e| view! { <p class="error" role="alert">{e}</p> })}
            <footer>{tr!("開発版・未監査", "Development build, not audited")}</footer>
        </main>
    }
}

fn main() {
    console_error_panic_hook::set_once();
    let window = web_sys::window().expect("a browser window");
    i18n::set_language(&window.navigator().language().unwrap_or_default());
    if let Some(root) = document().document_element() {
        let _ = root.set_attribute("lang", i18n::tag());
    }
    let hash = window.location().hash().unwrap_or_default();
    // 合い言葉を、住所の欄と履歴に残さない。
    if hash.starts_with("#register=") {
        if let Ok(history) = window.history() {
            let _ = history.replace_state_with_url(&JsValue::NULL, "", Some("/"));
        }
    }
    mount_to_body(move || view! { <App hash=hash.clone() /> });
}
