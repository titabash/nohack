//! デスクトップアプリの画面（Leptos / WASM）。
//!
//! 画面は鍵も Vault も持たない。すべての操作は Rust 側（src-tauri）のコマンドを呼ぶ。
//! パスワードを受け取るのは、利用者が項目の編集画面を開いたときだけ。

use std::time::Duration;

use leptos::ev::SubmitEvent;
use leptos::prelude::*;
use leptos::task::spawn_local;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use i18n::tr;
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = ["window", "__TAURI__", "core"], js_name = invoke, catch)]
    async fn tauri_invoke(cmd: &str, args: JsValue) -> Result<JsValue, JsValue>;
}

async fn invoke<T: DeserializeOwned>(cmd: &str, args: &impl Serialize) -> Result<T, String> {
    let fallback = || tr!("操作に失敗しました。", "Something went wrong.").to_string();
    let args = serde_wasm_bindgen::to_value(args).map_err(|_| fallback())?;
    match tauri_invoke(cmd, args).await {
        Ok(value) => serde_wasm_bindgen::from_value(value).map_err(|_| fallback()),
        Err(e) => Err(e.as_string().unwrap_or_else(fallback)),
    }
}

#[derive(Serialize)]
struct NoArgs {}

/// NoHack の印（輪の中の鍵穴）。
const MARK: &str = include_str!("../mark.svg");

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(thread_local_v2, js_namespace = navigator, js_name = userAgent)]
    static USER_AGENT: String;
    #[wasm_bindgen(thread_local_v2, js_namespace = navigator, js_name = language)]
    static NAVIGATOR_LANGUAGE: String;
    #[wasm_bindgen(thread_local_v2, js_namespace = location, js_name = search)]
    static LOCATION_SEARCH: String;
    #[wasm_bindgen(js_namespace = localStorage, js_name = getItem, catch)]
    fn local_storage_get(key: &str) -> Result<Option<String>, JsValue>;
}

/// 表示言語のタグ。検証やプレビューのために URL の `?lang=` と localStorage の `nohack_lang` で
/// 上書きでき、なければ OS（WebView）の言語に従う。日本語以外は英語で表示する。
fn chosen_language() -> String {
    let from_url = LOCATION_SEARCH.with(|search| {
        search.trim_start_matches('?').split('&').find_map(|pair| pair.strip_prefix("lang=").map(str::to_owned))
    });
    let stored = || local_storage_get("nohack_lang").ok().flatten();
    from_url
        .or_else(stored)
        .filter(|tag| !tag.trim().is_empty())
        .unwrap_or_else(|| NAVIGATOR_LANGUAGE.with(String::clone))
}

/// 表示言語を決め、`<html lang>` と Rust 側（エラー、メニュー、端末に出す説明）にも伝える。
fn apply_language() {
    i18n::set_language(&chosen_language());
    if let Some(root) = document().document_element() {
        let _ = root.set_attribute("lang", i18n::tag());
    }
    #[derive(Serialize)]
    struct Args {
        tag: &'static str,
    }
    // 画面を組む前（Leptos の実行器の準備前）に呼ぶので、wasm-bindgen の側で走らせる。
    wasm_bindgen_futures::spawn_local(async {
        let _ = invoke::<()>("set_language", &Args { tag: i18n::tag() }).await;
    });
}

/// この端末の呼び名と、本人確認の呼び名。Mac 以外でも文言が合うようにする。
fn platform() -> (&'static str, &'static str) {
    let ua = USER_AGENT.with(String::clone);
    if ua.contains("Mac") {
        ("Mac", "Touch ID")
    } else if ua.contains("Windows") {
        ("PC", "Windows Hello")
    } else {
        ("PC", tr!("生体認証", "biometrics"))
    }
}

/// 文の途中に入れる語。日本語の文では、英数字の語だけ前後に空白を入れる（英語の文は文言の側で空ける）。
fn pad(word: &str) -> String {
    if i18n::is_ja() && word.is_ascii() { format!(" {word} ") } else { word.to_string() }
}

/// 線画のアイコン。色は文字色に従う。
fn icon(name: &'static str) -> impl IntoView {
    let body = match name {
        "search" => r#"<circle cx="11" cy="11" r="7"/><path d="m20 20-3.5-3.5"/>"#,
        "plus" => r#"<path d="M12 5v14M5 12h14"/>"#,
        "seal" => r#"<path d="M18.04 8.23A7.1 7.1 0 1 1 15.77 5.96" stroke-width="2.2"/><path d="M12 8.2a2.3 2.3 0 0 1 1.24 4.28l.78 3a.45.45 0 0 1-.43.56h-3.18a.45.45 0 0 1-.43-.56l.78-3A2.3 2.3 0 0 1 12 8.2z" fill="currentColor" stroke="none"/>"#,
        "bot" => r#"<rect x="4" y="8" width="16" height="11" rx="3"/><path d="M12 4v4M9 13v1.5M15 13v1.500"/><circle cx="12" cy="3.500" r="1"/>"#,
        "clock" => r#"<circle cx="12" cy="12" r="8.500"/><path d="M12 7.500V12l3 2"/>"#,
        "info" => r#"<circle cx="12" cy="12" r="8.500"/><path d="M12 11v5M12 7.800v.2"/>"#,
        "lock" => r#"<rect x="5" y="11" width="14" height="10" rx="2.5"/><path d="M8 11V8a4 4 0 0 1 8 0v3"/>"#,
        "settings" => r#"<path d="M4 7h9M19 7h1M4 17h1M11 17h9"/><circle cx="16" cy="7" r="2.5"/><circle cx="8" cy="17" r="2.5"/>"#,
        "user" => r#"<circle cx="12" cy="8" r="3.5"/><path d="M5 20a7 7 0 0 1 14 0"/>"#,
        "key" => r#"<circle cx="8" cy="15.5" r="4"/><path d="m11 12.5 8.5-8.500M16.500 7l2.500 2.500M13.500 10l2 2"/>"#,
        "chev-right" => r#"<path d="m9 6 6 6-6 6"/>"#,
        "chev-left" => r#"<path d="m15 6-6 6 6 6"/>"#,
        "eye" => r#"<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/><circle cx="12" cy="12" r="3"/>"#,
        "eye-off" => r#"<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/><circle cx="12" cy="12" r="3"/><path d="m4 4 16 16"/>"#,
        "download" => r#"<path d="M12 4v11M7 10.500l5 5 5-5M5 20h14"/>"#,
        "refresh" => r#"<path d="M20 11a8 8 0 0 0-14.5-4.5L4 8M4 4v4h4M4 13a8 8 0 0 0 14.5 4.5L20 16M20 20v-4h-4"/>"#,
        "shield" => r#"<path d="M12 3 5 6v5.5c0 4.400 2.900 8 7 9.500 4.100-1.500 7-5.100 7-9.500V6l-7-3Z"/><path d="m9 12 2.200 2.200L15 10.400"/>"#,
        "phone" => r#"<rect x="7" y="2.5" width="10" height="19" rx="2.5"/><path d="M11 18.5h2"/>"#,
        "laptop" => r#"<rect x="4.5" y="5" width="15" height="10.5" rx="1.5"/><path d="M2.5 19h19"/>"#,
        "devices" => r#"<rect x="2.5" y="5" width="13" height="9.5" rx="1.5"/><path d="M2 18h9.500"/><rect x="15" y="9" width="6.500" height="11" rx="1.500"/>"#,
        "cloud" => r#"<path d="M7 18.5a4.5 4.5 0 0 1-.6-8.960A6 6 0 0 1 18 10.500a4 4 0 0 1-.5 8H7Z"/>"#,
        "archive" => r#"<path d="M5 8.500V19h14V8.500M3.500 4.500h17v4h-17zM10 12.500h4"/>"#,
        "restore" => r#"<path d="M12 4v11m0 0-4-4m4 4 4-4M5 19.500h14"/>"#,
        "x" => r#"<path d="M6 6l12 12M18 6 6 18"/>"#,
        "check" => r#"<path d="m5 12.500 4.500 4.500L19 7.500"/>"#,
        "alert" => r#"<path d="M12 4 2.500 20h19L12 4Z"/><path d="M12 10v4.500M12 17.200v.100"/>"#,
        "globe" => r#"<circle cx="12" cy="12" r="9"/><path d="M3 12h18M12 3c2.800 3 2.800 15 0 18M12 3c-2.800 3-2.800 15 0 18"/>"#,
        "touch" => r#"<path d="M6.500 18.500c-.700-1.800-1-3.700-1-6a6.500 6.500 0 0 1 13 0c0 1.600.200 3.100.600 4.500M9.500 20.500c-.900-2.600-1.300-5-1.300-8a3.800 3.800 0 0 1 7.600 0c0 3 .400 5.500 1.200 7.500M12 12.500c0 3.200.500 6 1.400 8.500"/>"#,
        "passkey" => r#"<circle cx="9" cy="8" r="3.500"/><path d="M3 20a6 6 0 0 1 9.500-4.900"/><circle cx="17.500" cy="13.500" r="2.500"/><path d="M17.500 16v5l1.500-1.500"/>"#,
        _ => "",
    };
    let svg = format!(
        r#"<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.75" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">{body}</svg>"#
    );
    view! { <span class="ic" inner_html=svg></span> }
}

#[derive(Deserialize)]
struct Status {
    unlocked: bool,
    approval: Option<Approval>,
    /// AI エージェントのログインで、確認コードの入力を待っている。
    #[serde(default)]
    code_request: Option<CodeRequest>,
    /// "none" | "standard" | "pairing" | "shared"
    mode: String,
    pairing: Option<Pairing>,
    /// バックアップの状態: "off" | "ok" | "failed"
    backup: String,
    /// まだ Vault がなく、復元できるバックアップが見つかっているか。
    backup_found: bool,
    /// 施錠中に AI エージェントがログインを頼んできて、解錠を待っている。エージェントが名乗った名前。
    #[serde(default)]
    unlock_wanted: Option<String>,
    /// ほかのパソコンから届いて、このパソコンでの答えを待っている要求。
    #[serde(default)]
    remote: Vec<RemoteRequest>,
    /// 項目が変わった回数。増えたら一覧を読み直す（他の端末で変えた項目を、すぐ見せる）。
    #[serde(default)]
    items_rev: u64,
    /// ほかのパスワードマネージャーから直接受け取ったものが、確かめ待ち。
    #[serde(default)]
    import_waiting: bool,
}

/// 複数端末の構成を組んでいる途中の状態。
#[derive(Clone, PartialEq, Deserialize)]
struct Pairing {
    /// 他の端末に渡す、この端末のコード。
    code: String,
    /// この端末が承認済みの構成（鍵の作成待ち）。
    approved: Option<Roster>,
    /// 他の端末から届いて、確認を待っている構成。
    proposal: Option<Roster>,
}

#[derive(Clone, PartialEq, Deserialize)]
struct Roster {
    fingerprint: String,
    devices: usize,
    threshold: u16,
    /// この端末が構成を作った（鍵の作成を始める役）か。
    can_create: bool,
}

/// 復旧断片を預け直した結果。断片そのものは、画面には届かない。
#[derive(Clone, PartialEq, Deserialize)]
struct RecoveryInfo {
    /// "ready" | "waiting_for_phone" | "incomplete"
    #[serde(default)]
    state: String,
}

/// AI エージェントのログインで、届いている確認コードの入力を頼む内容。
#[derive(Clone, PartialEq, Deserialize)]
struct CodeRequest {
    id: u64,
    origin: String,
    #[serde(default)]
    site: String,
    title: String,
    username: String,
    #[serde(default)]
    agent: String,
    #[serde(default)]
    purpose: String,
}

/// 確認コードの形式を確かめる（窓口と同じ規則: 空白とハイフンを除き、英数字 4〜10 文字）。
fn clean_code(input: &str) -> Option<String> {
    let code: String = input.chars().filter(|c| !c.is_whitespace() && *c != '-').collect();
    let ok = (4..=10).contains(&code.len()) && code.chars().all(|c| c.is_ascii_alphanumeric());
    ok.then_some(code)
}

/// ブラウザ拡張への入力の確認待ち。
#[derive(Clone, PartialEq, Deserialize)]
struct Approval {
    id: u64,
    origin: String,
    /// 見出しに出すサイト名（登録ドメイン）。ホスト名の全体はカードに出す。
    #[serde(default)]
    site: String,
    title: String,
    username: String,
    /// "fill" | "passkey_create" | "passkey_get" | "agent_fill" | "agent_signup" | "agent_2fa" | "agent_2fa_replace"
    #[serde(default)]
    kind: String,
    /// AI エージェントの依頼のとき、エージェントが名乗った名前。
    #[serde(default)]
    agent: String,
    /// AI エージェントが申告した作業の説明。確かめる手段はない。
    #[serde(default)]
    purpose: String,
    /// 自動で拒否される時刻（UNIX 時刻、ミリ秒）。
    #[serde(default)]
    deadline: u64,
}

/// ほかのパソコンから届いた要求（このパソコンを承認する側として使っているとき）。
#[derive(Clone, PartialEq, Deserialize)]
struct RemoteRequest {
    /// "sign" | "share"
    way: String,
    id: String,
    hash: String,
    kind: String,
    summary: String,
    title: String,
    username: String,
    origin: String,
    agent: String,
    purpose: String,
    seconds_left: u32,
}

impl RemoteRequest {
    /// 残り時間のほかは同じ要求か（毎秒の更新で、確認の画面を作り直さないため）。
    fn same(&self, other: &Self) -> bool {
        Self { seconds_left: 0, ..self.clone() } == Self { seconds_left: 0, ..other.clone() }
    }
}

#[derive(Clone, PartialEq, Deserialize)]
struct Item {
    id: String,
    title: String,
    username: String,
    url: String,
    /// 同梱しているサービスのロゴ。
    #[serde(default)]
    brand: Option<Brand>,
    /// サイトから取ったアイコン（data: の URL）。
    #[serde(default)]
    icon: String,
    /// 確認コード（2FA）を設定してあるか。
    #[serde(default)]
    has_totp: bool,
}

/// サービスのロゴ（24×24 の SVG の path と、暗い画面向けの色）。
#[derive(Deserialize, Clone, PartialEq)]
struct Brand {
    path: String,
    fg: String,
    bg: String,
}

#[derive(Clone, PartialEq)]
enum Screen {
    Loading,
    Setup,
    /// 複数端末の構成を組む。
    Pairing,
    /// バックアップから復元する。
    Restore,
    /// スマートフォンから、このパソコンに復旧する。
    RestorePhone,
    /// スマートフォンの登録（最初の設定の続き。一覧の知らせからも開く）。
    PhoneSetup,
    Locked,
    Recover,
    List,
    /// 復旧の守りやバックアップの状態。
    Settings,
    Edit(Option<Item>),
    /// 他のパスワードマネージャーからの移行。
    Import,
    /// このパソコンを、ほかのパソコンの操作を承認する側として使う。
    Approver,
    /// 別の端末の Vault を、このパソコンでも使えるようにする。
    Join,
    /// NoHack のクラウドに預けた断片で、新しい端末に復旧する。
    CloudRecover,
}

#[derive(Clone, Copy)]
struct Ctx {
    screen: RwSignal<Screen>,
    error: RwSignal<Option<String>>,
    notice: RwSignal<Option<String>>,
    busy: RwSignal<bool>,
    approval: RwSignal<Option<Approval>>,
    code_request: RwSignal<Option<CodeRequest>>,
    remote: RwSignal<Option<RemoteRequest>>,
    pairing: RwSignal<Option<Pairing>>,
    /// 複数端末で共有する Vault を使っているか。
    shared: RwSignal<bool>,
    backup: RwSignal<String>,
    backup_found: RwSignal<bool>,
    /// クラウドのアカウントの接続状況。
    cloud: RwSignal<Option<CloudStatus>>,
    /// 解錠を待っている AI エージェントの名前。
    unlock_wanted: RwSignal<Option<String>>,
    /// 項目が変わった回数（バックエンドの数え方のまま）。
    items_rev: RwSignal<u64>,
    /// 直接受け取ったものが確かめ待ち（移行の画面が読みに行く）。
    import_waiting: RwSignal<bool>,
}

impl Ctx {
    fn refresh_cloud(self) {
        spawn_local(async move {
            if let Ok(found) = invoke::<CloudStatus>("cloud_status", &NoArgs {}).await {
                self.cloud.set(Some(found));
            }
        })
    }

    fn go(self, screen: Screen) {
        self.error.set(None);
        self.notice.set(None);
        self.screen.set(screen);
    }

    /// 復旧断片を預け直した後。一覧へ進み、復旧の備えの状態を知らせる。断片は画面に出さない
    /// （足りないものがあれば、一覧の知らせが案内する）。
    fn show_recovery(self, info: RecoveryInfo) {
        self.go(Screen::List);
        self.refresh_cloud();
        match info.state.as_str() {
            "ready" => self.notice.set(Some(tr!("復旧の準備ができました。保存するものはありません。", "Recovery is set up. There's nothing for you to save.").to_string())),
            "waiting_for_phone" => self.notice.set(Some(
                tr!(
                    "登録した端末で NoHack を開いてください。復旧の準備を仕上げます。",
                    "Open NoHack on your registered device to finish setting up recovery."
                )
                .to_string(),
            )),
            _ => {}
        }
    }

    /// 失敗を表示する。施錠されていたなら解錠画面へ戻す。
    fn fail(self, e: String) {
        if e == "locked" {
            self.go(Screen::Locked);
        } else {
            self.error.set(Some(e));
        }
    }

    /// コマンドを呼び、成功したら `then` を実行する。実行中はボタンを止める。
    fn run<T: DeserializeOwned + 'static>(
        self,
        cmd: &'static str,
        args: impl Serialize + 'static,
        then: impl FnOnce(T) + 'static,
    ) {
        if self.busy.get_untracked() {
            return;
        }
        self.busy.set(true);
        self.error.set(None);
        spawn_local(async move {
            let result = invoke::<T>(cmd, &args).await;
            self.busy.set(false);
            match result {
                Ok(value) => then(value),
                Err(e) => self.fail(e),
            }
        });
    }
}

#[component]
fn Field(
    label: &'static str,
    value: RwSignal<String>,
    #[prop(default = "text")] kind: &'static str,
    #[prop(default = "")] placeholder: &'static str,
    #[prop(default = false)] focus: bool,
) -> impl IntoView {
    let input = NodeRef::<leptos::html::Input>::new();
    if focus {
        input.on_load(|el| {
            let _ = el.focus();
        });
    }
    view! {
        <label class="field">
            <span>{label}</span>
            <input
                node_ref=input
                type=kind
                placeholder=placeholder
                autocomplete="off"
                spellcheck="false"
                prop:value=move || value.get()
                on:input:target=move |ev| value.set(ev.target().value())
            />
        </label>
    }
}

/// 「取りやめる」を押すと、複数端末の準備をやめて最初の画面へ戻す見出し。
#[component]
fn PageHeadAction(title: &'static str, label: &'static str) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let cancel = move |_| ctx.run("shared_cancel", NoArgs {}, move |_: ()| ctx.go(Screen::Setup));
    view! {
        <div class="page-head">
            <h1>{title}</h1>
            <button class="link end" type="button" on:click=cancel>{label}</button>
        </div>
    }
}

/// 戻るボタンつきの見出し。
#[component]
fn PageHead(title: &'static str, back: Screen) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    view! {
        <div class="page-head">
            <button class="ghost" type="button" aria-label=tr!("戻る", "Back") title=tr!("戻る", "Back") on:click=move |_| ctx.go(back.clone())>
                {icon("chev-left")}
            </button>
            <h1>{title}</h1>
        </div>
    }
}

#[component]
fn Setup() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    // クラウドが設定されているビルドだけで出す。
    let cloud_recovery = RwSignal::new(false);
    spawn_local(async move {
        if let Ok(found) = invoke::<CustodyStatus>("custody_status", &NoArgs {}).await {
            let _ = cloud_recovery.try_set(found.state != "unavailable");
        }
    });
    // 作成したら、続けてスマートフォンを登録する（復旧断片の置き場所になる）。
    let create = move |_| ctx.run("create_vault", NoArgs {}, move |_: RecoveryInfo| ctx.go(Screen::PhoneSetup));
    let share = move |_| ctx.run("shared_start", NoArgs {}, move |_: ()| ctx.go(Screen::Pairing));
    // 前に人がいなくても動く端末として始める。秘密を開くには、毎回スマートフォンの確認が要る。
    let remote = move |_| {
        #[derive(Serialize)]
        struct Args {
            unattended: bool,
        }
        ctx.run("shared_start", Args { unattended: true }, move |_: ()| ctx.go(Screen::Pairing))
    };
    view! {
        <div class="panel">
            <div class="hero">
                <span class="mark lg" inner_html=MARK></span>
                <h1>{tr!("鍵は、あなたの端末だけに。", "Your keys stay on your devices.")}</h1>
                <p class="lead">
                    {tr!("パスワードもパスキーも{auth}で守ります。", "Passwords and passkeys, protected by {auth}.", auth = pad(platform().1))}
                    <br />
                    {tr!("運営元にも、AI にも預けません。", "Never handed to us, or to AI.")}
                </p>
            </div>
            <div class="stack">
                <Show when=move || ctx.backup_found.get()>
                    <div class="callout">
                        {icon("archive")}
                        <span>
                            {tr!(
                                "以前の端末のバックアップが見つかりました。項目をこの{device}に戻せます。",
                                "We found a backup from your previous device. You can restore your items to this {device}.",
                                device = pad(platform().0)
                            )}
                        </span>
                    </div>
                    <button class="big primary" on:click=move |_| ctx.go(Screen::Restore)>{tr!("バックアップから復元", "Restore from backup")}</button>
                </Show>
                <button
                    class="big"
                    class:primary=move || !ctx.backup_found.get()
                    disabled=move || ctx.busy.get()
                    on:click=create
                >
                    {move || {
                        if ctx.backup_found.get() {
                            tr!("新しく始める", "Start fresh").to_string()
                        } else {
                            tr!("この{device}で始める", "Get started on this {device}", device = pad(platform().0))
                        }
                    }}
                </button>
                <button class="option" disabled=move || ctx.busy.get() on:click=move |_| ctx.go(Screen::RestorePhone)>
                    {icon("phone")}
                    <span class="option-text">
                        <strong>{tr!("登録した端末から復旧", "Restore from a registered device")}</strong>
                        <span>{tr!("前のパソコンで登録したスマートフォンや別のパソコンから、項目を戻します。", "Bring your items back from the phone or computer you registered before.")}</span>
                    </span>
                    {icon("chev-right")}
                </button>
                <Show when=move || cloud_recovery.get()>
                    <button class="option" disabled=move || ctx.busy.get() on:click=move |_| ctx.go(Screen::CloudRecover)>
                        {icon("cloud")}
                        <span class="option-text">
                            <strong>{tr!("NoHack のクラウドを使って復旧", "Recover using the NoHack cloud")}</strong>
                            <span>{tr!("パスキーで本人確認をして、72 時間後に項目を戻します。", "Verify with your passkey, then get your items back after 72 hours.")}</span>
                        </span>
                        {icon("chev-right")}
                    </button>
                </Show>
                <button class="option" disabled=move || ctx.busy.get() on:click=move |_| ctx.go(Screen::Join)>
                    {icon("devices")}
                    <span class="option-text">
                        <strong>{tr!("使っている端末とつなぐ", "Connect to a device you already use")}</strong>
                        <span>{tr!("別の端末の項目を、この{device}でも使えるようにします。どちらも単独で開けます。", "Use the same items on this {device}. Each device opens on its own.", device = pad(platform().0))}</span>
                    </span>
                    {icon("chev-right")}
                </button>
                <button class="option" disabled=move || ctx.busy.get() on:click=share>
                    {icon("key")}
                    <span class="option-text">
                        <strong>{tr!("鍵を分けて持つ", "Split the key across devices")}</strong>
                        <span>{tr!("開くたびに 2 台が必要です。1 台を盗まれても開けません。", "Opening needs two devices each time, so one stolen device can't open it.")}</span>
                    </span>
                    {icon("chev-right")}
                </button>
                <button class="option" disabled=move || ctx.busy.get() on:click=remote>
                    {icon("phone")}
                    <span class="option-text">
                        <strong>{tr!("別の端末の確認で使う", "Approve from another device")}</strong>
                        <span>{tr!("離れていても、AI のログインを手元のスマートフォンやパソコンで許可できます。", "Allow AI sign-ins from your phone or another computer, even when you're away.")}</span>
                    </span>
                    {icon("chev-right")}
                </button>
                <button class="option" disabled=move || ctx.busy.get() on:click=move |_| ctx.go(Screen::Approver)>
                    {icon("shield")}
                    <span class="option-text">
                        <strong>{tr!("ほかのパソコンを承認する", "Approve for another computer")}</strong>
                        <span>{tr!("別のパソコンの操作を、この{device}で許可します。", "Allow actions on another computer from this {device}.", device = pad(platform().0))}</span>
                    </span>
                    {icon("chev-right")}
                </button>
            </div>
        </div>
    }
}

/// 複数端末の構成を組む。端末コードを交換し、全員で同じ確認コードを確かめてから鍵を作る。
#[component]
fn PairingScreen() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let codes = RwSignal::new(String::new());
    let pairing = move || ctx.pairing.get();
    let copy = move |_| {
        #[derive(Serialize)]
        struct Args {
            text: String,
        }
        let Some(p) = ctx.pairing.get_untracked() else { return };
        ctx.run("copy_text", Args { text: p.code }, move |_: ()| {
            ctx.notice.set(Some(
                tr!(
                    "この端末のコードをコピーしました。他の端末の NoHack に貼り付けてください。",
                    "Copied this device's code. Paste it into NoHack on your other device."
                )
                .into(),
            ))
        });
    };
    let propose = move |_| {
        #[derive(Serialize)]
        struct Args {
            codes: Vec<String>,
        }
        let list: Vec<String> =
            codes.get_untracked().split_whitespace().map(str::to_owned).filter(|c| !c.is_empty()).collect();
        ctx.run("shared_propose", Args { codes: list }, move |_: String| {
            ctx.notice.set(Some(
                tr!(
                    "他の端末に構成を送りました。各端末で確認コードを確かめて「承認」を押してください。",
                    "Sent the setup to your other devices. Check the code on each one and click Approve."
                )
                .into(),
            ))
        });
    };
    let accept = move |_| ctx.run("shared_accept", NoArgs {}, move |_: ()| ctx.notice.set(None));
    let reject = move |_| ctx.run("shared_reject", NoArgs {}, move |_: ()| ctx.notice.set(None));
    let create = move |_| ctx.run("shared_create", NoArgs {}, move |info: RecoveryInfo| ctx.show_recovery(info));

    let roster = |title: &'static str, r: Roster| {
        view! {
            <div class="share">
                <span>{title}</span>
                <code class="fingerprint">{r.fingerprint}</code>
                <span>
                    {tr!(
                        "端末 {devices} 台 / パスワードを開くのに必要な端末 {threshold} 台",
                        "{devices} devices · {threshold} needed to open a password",
                        devices = r.devices,
                        threshold = r.threshold
                    )}
                </span>
            </div>
        }
    };

    view! {
        <div class="panel">
            <PageHeadAction title=tr!("端末をつなぐ", "Connect devices") label=tr!("取りやめる", "Cancel") />
            {move || match pairing() {
                None => view! { <div class="spinner"></div> }.into_any(),
                // 他の端末から構成が届いている: 確認コードを確かめて承認する
                Some(Pairing { proposal: Some(r), .. }) => view! {
                    <p class="hint">
                        {tr!(
                            "他の端末から構成が届きました。下の確認コードが、全員の端末で同じであることを確かめてください。違っていたら拒否してください。",
                            "A setup arrived from another device. Make sure the code below is the same on every device. If it isn't, deny it."
                        )}
                    </p>
                    {roster(tr!("確認コード", "Verification code"), r)}
                    <div class="grow"></div>
                    <div class="inline">
                        <button class="big" disabled=move || ctx.busy.get() on:click=reject>{tr!("拒否", "Deny")}</button>
                        <button class="big primary" disabled=move || ctx.busy.get() on:click=accept>{tr!("承認", "Approve")}</button>
                    </div>
                }
                .into_any(),
                // この端末は承認済み: 取りまとめ役なら鍵を作る。そうでなければ待つ。
                Some(Pairing { approved: Some(r), .. }) => {
                    let r_can_create = r.can_create;
                    view! {
                    <p class="hint">
                        {tr!(
                            "この端末は承認済みです。全員の端末で同じ確認コードが表示され、承認されたことを確かめてください。",
                            "This device has approved. Make sure every device shows the same code and has approved it."
                        )}
                    </p>
                    {roster(tr!("確認コード", "Verification code"), r)}
                    <Show
                        when=move || r_can_create
                        fallback=|| view! { <div class="callout">{icon("check")}<span>{tr!("構成を作った端末で鍵が作成されるのを待っています…", "Waiting for the device that made the setup to create the keys…")}</span></div> }
                    >
                        <div class="grow"></div>
                        <button class="big primary" disabled=move || ctx.busy.get() on:click=create>
                            {move || if ctx.busy.get() { tr!("鍵を作成しています…", "Creating keys…") } else { tr!("鍵を作成", "Create keys") }}
                        </button>
                    </Show>
                }
                .into_any()
                }
                // まだ何も決まっていない: コードを交換する
                Some(p) => view! {
                    <section class="card">
                        <h2><span class="num">"1"</span>{tr!("この端末のコードを渡す", "Share this device's code")}</h2>
                        <p class="hint small">
                            {tr!(
                                "各端末でこの画面を開き、それぞれのコードをコピーして、構成を作る 1 台に送ります。",
                                "Open this screen on each device, copy its code, and send it to the one device that will make the setup."
                            )}
                        </p>
                        <code class="box">{p.code}</code>
                        <button disabled=move || ctx.busy.get() on:click=copy>{tr!("この端末のコードをコピー", "Copy this device's code")}</button>
                    </section>
                    <section class="card">
                    <h2><span class="num">"2"</span>{tr!("構成を作る（1 台だけで行う）", "Make the setup (on one device only)")}</h2>
                    <label class="field">
                        <span>{tr!("他の端末のコード（1 行に 1 つ）", "Codes from your other devices (one per line)")}</span>
                        <textarea
                            rows="3"
                            placeholder="nhp1-…"
                            spellcheck="false"
                            prop:value=move || codes.get()
                            on:input:target=move |ev| codes.set(ev.target().value())
                        ></textarea>
                    </label>
                    <button class="primary" disabled=move || ctx.busy.get() on:click=propose>{tr!("この構成を他の端末に送る", "Send the setup to other devices")}</button>
                    </section>
                }
                .into_any(),
            }}
        </div>
    }
}

/// つなぐ相手に渡すもの。スマートフォンなら QR、パソコンや QR を読めない端末ならコード。
#[component]
fn OfferView(offer: RwSignal<Option<PairingOffer>>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let copy = move |_| {
        #[derive(Serialize)]
        struct Args {
            text: String,
        }
        let Some(offer) = offer.get_untracked() else { return };
        ctx.run("copy_text", Args { text: offer.code }, move |_: ()| {
            ctx.notice.set(Some(tr!("コードをコピーしました。使えるのは 5 分以内に 1 回だけです。", "Code copied. It works once, within 5 minutes.").into()))
        });
    };
    view! {
        {move || offer.get().and_then(|o| o.qr_svg).map(|svg| view! { <div class="qr" inner_html=svg></div> })}
        <p class="caption">{tr!("スマートフォンやタブレットの NoHack で読み取ってください。", "Scan this with NoHack on your phone or tablet.")}</p>
        <button type="button" disabled=move || ctx.busy.get() || offer.get().is_none() on:click=copy>{tr!("QR の代わりにコードをコピー", "Copy a code instead")}</button>
        <p class="caption">{tr!(
            "別のパソコンでは「ほかのパソコンを承認する」に貼り付けます。",
            "On another computer, paste it under \u{201c}Approve for another computer\u{201d}."
        )}</p>
    }
}

/// スマートフォンの登録。最初の設定の続きとして出す（一覧の知らせからも開く）。
///
/// 登録したスマートフォンは、復旧断片の置き場所の 1 つになる。利用者に断片を控えさせない代わりに、
/// ここで登録を勧める。後回しにもできる（その間は、一覧に「復旧の備えがまだです」が出る）。
#[component]
fn PhoneSetup() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let link = RwSignal::new(None::<LinkStatus>);
    let offer = RwSignal::new(None::<PairingOffer>);
    let refresh = move || {
        spawn_local(async move {
            if let Ok(s) = invoke::<LinkStatus>("link_status", &NoArgs {}).await {
                link.set(Some(s));
            }
        })
    };
    let start = move || {
        ctx.run("link_start_pairing", NoArgs {}, move |o: PairingOffer| {
            offer.set(Some(o));
            refresh();
        })
    };
    start();
    if let Ok(handle) = set_interval_with_handle(refresh, Duration::from_secs(1)) {
        on_cleanup(move || handle.clear());
    }
    let later = move |_| {
        spawn_local(async move {
            let _ = invoke::<()>("link_reject", &NoArgs {}).await;
        });
        ctx.go(Screen::List);
    };
    let mismatch = move |_| ctx.run("link_reject", NoArgs {}, move |_: ()| start());
    let confirm = move |_| {
        ctx.notice.set(Some(tr!("登録済みの端末がある場合は、その端末で承認してください。", "If you already have a registered device, approve on it.").into()));
        ctx.run("link_confirm", NoArgs {}, move |_: ()| {
            ctx.go(Screen::List);
            ctx.refresh_cloud();
            ctx.notice.set(Some(
                tr!(
                    "端末を登録しました。その端末で NoHack を開いたままにすると、復旧の準備が仕上がります。",
                    "Device added. Keep NoHack open on it to finish setting up recovery."
                )
                .into(),
            ));
        })
    };
    view! {
        <div class="panel">
            <div class="page-head"><h1>{tr!("別の端末を登録", "Add another device")}</h1></div>
            <p class="hint">
                {tr!(
                    "この端末を失ったときに、スマートフォンや別のパソコンから元に戻せるようにします。",
                    "If you lose this device, you can get everything back from your phone or another computer."
                )}
            </p>
            {move || match link.get().and_then(|st| st.pairing) {
                Some(PairingProgress { sas: Some(sas), phone_name }) => view! {
                    <p class="small">
                        {tr!(
                            "「{name}」が参加しました。その端末の画面の 6 桁と同じか確かめてください。",
                            "\u{201c}{name}\u{201d} joined. Check that these 6 digits match that device.",
                            name = phone_name.unwrap_or_default()
                        )}
                    </p>
                    <p class="sas">{sas}</p>
                    <div class="inline">
                        <button disabled=move || ctx.busy.get() on:click=mismatch>{tr!("違う", "Don't match")}</button>
                        <button class="primary" disabled=move || ctx.busy.get() on:click=confirm>{tr!("同じ。登録する", "They match — add")}</button>
                    </div>
                }
                .into_any(),
                Some(_) => view! {
                    <OfferView offer />
                }
                .into_any(),
                // 期限切れなどで、QR が無効になった。
                None => view! {
                    <button disabled=move || ctx.busy.get() on:click=move |_| start()>{tr!("QR とコードを表示", "Show the QR and code")}</button>
                }
                .into_any(),
            }}
            <div class="actions">
                <button class="link" type="button" on:click=later>{tr!("あとで", "Later")}</button>
            </div>
        </div>
    }
}

#[derive(Clone, PartialEq, Deserialize)]
struct RestoreProgress {
    phone_name: Option<String>,
    sas: Option<String>,
    received: bool,
}

/// スマートフォンから、このパソコンに復旧する。QR を出し、スマートフォンが読み取って、6 桁の一致を
/// 確かめた利用者がスマートフォンで送信すると、復旧断片とバックアップが届く。
#[component]
fn RestorePhone() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    ctx.refresh_cloud();
    let offer = RwSignal::new(None::<PairingOffer>);
    let progress = RwSignal::new(None::<RestoreProgress>);
    let refresh = move || {
        spawn_local(async move {
            if let Ok(found) = invoke::<Option<RestoreProgress>>("restore_phone_status", &NoArgs {}).await {
                if progress.get_untracked() != found {
                    progress.set(found);
                }
            }
        })
    };
    let start = move || {
        ctx.run("restore_phone_start", NoArgs {}, move |o: PairingOffer| {
            offer.set(Some(o));
            refresh();
        })
    };
    start();
    if let Ok(handle) = set_interval_with_handle(refresh, Duration::from_secs(1)) {
        on_cleanup(move || handle.clear());
    }
    let cancel = move |_| {
        spawn_local(async move {
            let _ = invoke::<()>("restore_phone_cancel", &NoArgs {}).await;
        });
        ctx.go(Screen::Setup);
    };
    let restore = move |_| ctx.run("restore_from_phone", NoArgs {}, move |info: RecoveryInfo| ctx.show_recovery(info));
    let connect = move |account: AccountStatus| {
        ctx.notice.set(Some(tr!(
            "ブラウザが開きます。{name}でサインインし、アクセスを許可してください。",
            "Your browser will open. Sign in to your {name} and allow access.",
            name = account.name
        )));
        ctx.run("cloud_connect_for_restore", AccountArgs { account: account.id }, move |_: ()| ctx.refresh_cloud());
    };
    view! {
        <div class="panel">
            <div class="page-head">
                <button class="ghost" type="button" aria-label=tr!("戻る", "Back") title=tr!("戻る", "Back") on:click=cancel>{icon("chev-left")}</button>
                <h1>{tr!("登録した端末から復旧", "Restore from a registered device")}</h1>
            </div>
            <p class="hint">
                {tr!(
                    "前のパソコンで登録したスマートフォンや別のパソコンから、項目をこの{device}に戻します。",
                    "Bring your items back to this {device} from the phone or computer you registered before.",
                    device = pad(platform().0)
                )}
            </p>
            {move || match progress.get() {
                Some(RestoreProgress { sas: Some(sas), phone_name, received }) => view! {
                    <p class="small">
                        {tr!(
                            "「{name}」が参加しました。その端末の画面の 6 桁と同じなら、その端末で送信してください。",
                            "\u{201c}{name}\u{201d} joined. If these 6 digits match that device, send from it.",
                            name = phone_name.unwrap_or_default()
                        )}
                    </p>
                    <p class="sas">{sas}</p>
                    <p class="caption">{if received {
                        tr!("受け取りました。", "Received.")
                    } else {
                        tr!("端末からの送信を待っています…", "Waiting for the device to send…")
                    }}</p>
                    <button class="primary big" disabled=move || ctx.busy.get() || !received on:click=restore>
                        {tr!("同じ番号でした。復元する", "The digits matched — restore")}
                    </button>
                }
                .into_any(),
                Some(_) => view! {
                    <OfferView offer />
                }
                .into_any(),
                None => view! {
                    <button disabled=move || ctx.busy.get() on:click=move |_| start()>{tr!("QR とコードを表示", "Show the QR and code")}</button>
                }
                .into_any(),
            }}
            {move || {
                let offered = ctx.cloud.get().map(|found| cloud_summary(&found).1).unwrap_or_default();
                (!offered.is_empty()).then(|| view! {
                    <p class="hint">
                        {tr!(
                            "復旧断片をクラウドのアカウントにも預けていた場合は、先に接続してください。",
                            "If you also kept a recovery share in a cloud account, connect it first."
                        )}
                    </p>
                    {offered.into_iter().map(|account| {
                        let label = tr!("{name}を接続", "Connect {name}", name = account.name);
                        view! { <button disabled=move || ctx.busy.get() on:click=move |_| connect(account.clone())>{label}</button> }
                    }).collect_view()}
                })
            }}
        </div>
    }
}

#[component]
fn Locked() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let unlock = move |_| ctx.run("unlock", NoArgs {}, move |_: ()| ctx.go(Screen::List));
    let button = NodeRef::<leptos::html::Button>::new();
    button.on_load(|el| {
        let _ = el.focus();
    });
    view! {
        <div class="panel center">
            <div class="badge">{icon("lock")}</div>
            <h1>{tr!("ロックされています", "Locked")}</h1>
            {move || ctx.unlock_wanted.get().map(|agent| view! {
                <div class="callout">{icon("bot")}<span>{tr!(
                    "AI エージェント「{agent}」がログインを求めています。解除すると、許可するかどうかの確認に進みます。",
                    "The AI agent \"{agent}\" is asking to sign in. Unlock to review the request.",
                    agent = agent
                )}</span></div>
            })}
            <p class="hint">{tr!("{auth}で解除します。", "Unlock with {auth}.", auth = pad(platform().1).trim_start())}</p>
            <button node_ref=button class="primary big" disabled=move || ctx.busy.get() on:click=unlock>
                {icon("touch")}
                <span>{move || if ctx.busy.get() { tr!("本人確認を待っています…", "Waiting for verification…") } else { tr!("ロックを解除", "Unlock") }}</span>
            </button>
            <Show when=move || !ctx.shared.get()>
                <button class="link" type="button" on:click=move |_| ctx.go(Screen::Recover)>
                    {tr!("解除できないときは復旧", "Can't unlock? Recover")}
                </button>
            </Show>
        </div>
    }
}

#[derive(Serialize)]
struct SharesArgs {
    /// 以前の版で保存した復旧キットを渡すための引数。いまの画面は何も尋ねないので、いつも空。
    shares: Vec<String>,
}

#[component]
fn Recover() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let submit = move |ev: SubmitEvent| {
        ev.prevent_default();
        ctx.run("recover", SharesArgs { shares: Vec::new() }, move |info: RecoveryInfo| ctx.show_recovery(info));
    };
    view! {
        <form class="panel" on:submit=submit>
            <PageHead title=tr!("復旧", "Recover") back=Screen::Locked />
            <p class="hint">
                {tr!(
                    "この{device}とクラウドに預けてある復旧断片で Vault を開き直し、この{device}の新しい鍵に結び付けます。完了すると、復旧断片は作り直されます。入力するものはありません。",
                    "Reopen your vault with the recovery shares kept on this {device} and in your cloud, and tie it to a new key on this {device}. New recovery shares are made afterwards. There's nothing to type.",
                    device = pad(platform().0)
                )}
            </p>
            <div class="actions"><button class="primary big" type="submit" disabled=move || ctx.busy.get()>{tr!("復旧する", "Recover")}</button></div>
        </form>
    }
}

/// バックアップから復元する。復旧断片は、預け先（クラウド）にあるものを自動で使う。
#[component]
fn Restore() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let submit = move |ev: SubmitEvent| {
        ev.prevent_default();
        ctx.run("restore_backup", SharesArgs { shares: Vec::new() }, move |info: RecoveryInfo| ctx.show_recovery(info));
    };
    view! {
        <form class="panel" on:submit=submit>
            <PageHead title=tr!("バックアップから復元", "Restore from backup") back=Screen::Setup />
            <p class="hint">
                {tr!(
                    "バックアップと、クラウドに預けてある復旧断片で、項目をこの{device}に復元します。入力するものはありません。別の端末を登録していた場合は、前の画面の「登録した端末から復旧」を使ってください。",
                    "Restore your items to this {device} from the backup and the recovery shares kept in your cloud. There's nothing to type. If you registered another device, use Restore from a registered device on the previous screen.",
                    device = pad(platform().0)
                )}
            </p>
            <div class="actions"><button class="primary big" type="submit" disabled=move || ctx.busy.get()>{tr!("復元する", "Restore")}</button></div>
        </form>
    }
}

#[derive(Clone, PartialEq, Deserialize)]
struct AccountStatus {
    id: String,
    name: String,
    configured: bool,
    connected: bool,
}

#[derive(Clone, PartialEq, Deserialize)]
struct CloudStatus {
    apple: bool,
    accounts: Vec<AccountStatus>,
    /// 1 社のアカウントに復旧断片が 2 個ある（以前の預け方）。
    #[serde(default)]
    overexposed: bool,
    /// 読めない項目の数。
    #[serde(default)]
    damaged: usize,
    /// 復旧の備えの状態と、置き場所ごとの様子。
    #[serde(default)]
    recovery: RecoveryStatus,
}

/// 復旧断片の置き場所 1 つ。
#[derive(Clone, PartialEq, Deserialize)]
struct Place {
    /// "device" | "phone" | "cloud"
    kind: String,
    name: String,
    /// "ok" | "waiting" | "missing" | "unused"
    state: String,
}

#[derive(Clone, PartialEq, Deserialize, Default)]
struct RecoveryStatus {
    /// "ready" | "waiting_for_phone" | "incomplete"
    state: String,
    /// "incomplete" のとき、足りないもの: "phone" | "cloud" | "retry"
    #[serde(default)]
    missing: String,
    #[serde(default)]
    missing_name: String,
    #[serde(default)]
    places: Vec<Place>,
}

/// 復旧の備えの状態（まだ分からなければ空）。
fn recovery_state(ctx: Ctx) -> String {
    ctx.cloud.get().map(|c| c.recovery.state).unwrap_or_default()
}

#[derive(Serialize)]
struct AccountArgs {
    account: String,
}

/// 接続済みのアカウントと、まだ接続できるアカウント。
fn cloud_summary(found: &CloudStatus) -> (Vec<AccountStatus>, Vec<AccountStatus>, usize) {
    let connected: Vec<AccountStatus> = found.accounts.iter().filter(|a| a.connected).cloned().collect();
    let offered: Vec<AccountStatus> = found.accounts.iter().filter(|a| a.configured && !a.connected).cloned().collect();
    let clouds = usize::from(found.apple) + connected.len();
    (connected, offered, clouds)
}

/// 復旧の守りを強くできる状態か（単独の Vault で、端末の外の置き場所が 2 つ未満で、接続できる先がある）。
fn can_strengthen(ctx: Ctx) -> bool {
    !ctx.shared.get()
        && ctx.cloud.get().is_some_and(|found| {
            let (_, offered, clouds) = cloud_summary(&found);
            // 登録したスマートフォンも、端末の外の置き場所 1 つに数える。
            let phone = found.recovery.places.iter().any(|p| p.kind == "phone" && p.state != "missing");
            clouds + usize::from(phone) < 2 && !offered.is_empty()
        })
}

/// 復旧断片をどこに預けているかと、接続するアカウントの操作。単独の Vault のときだけ出す。
#[component]
fn RecoveryStrength() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let connect = move |account: AccountStatus| {
        ctx.notice.set(Some(tr!(
            "ブラウザが開きます。{name}でサインインし、アクセスを許可してください。",
            "Your browser will open. Sign in to your {name} and allow access.",
            name = account.name
        )));
        ctx.run("cloud_connect", AccountArgs { account: account.id }, move |info: RecoveryInfo| {
            ctx.show_recovery(info);
            ctx.refresh_cloud();
        });
    };
    // 解除は 2 回押して行う（復旧断片が作り直されるので、押し間違いで進めない）。
    let confirm_disconnect = RwSignal::new(None::<String>);
    let disconnect = move |account: AccountStatus| {
        if confirm_disconnect.get_untracked().as_deref() != Some(account.id.as_str()) {
            confirm_disconnect.set(Some(account.id.clone()));
            return;
        }
        confirm_disconnect.set(None);
        ctx.run("cloud_disconnect", AccountArgs { account: account.id }, move |info: RecoveryInfo| {
            ctx.show_recovery(info);
            ctx.refresh_cloud();
        });
    };
    view! {
        {move || {
            let Some(found) = ctx.cloud.get() else { return ().into_any() };
            if ctx.shared.get() {
                return view! {
                    <section class="card">
                        <div class="card-head"><span class="chip">{icon("shield")}</span><h2>{tr!("復旧の守り", "Recovery protection")}</h2><span class="pill ok">{tr!("端末で分散", "Split across devices")}</span></div>
                        <p class="hint">
                            {tr!(
                                "複数の端末で使っているため、鍵は端末に分かれています。クラウドのアカウントは使いません。",
                                "Because you use multiple devices, your key is split across them. No cloud accounts are used."
                            )}
                        </p>
                    </section>
                }
                .into_any();
            }
            let (connected, offered, _) = cloud_summary(&found);
            let recovery = found.recovery.clone();
            let has_phone = recovery.places.iter().any(|p| p.kind == "phone" && p.state != "missing");
            let (pill_class, pill, level) = match recovery.state.as_str() {
                "ready" => (
                    "pill ok",
                    tr!("準備済み", "Ready"),
                    tr!(
                        "復旧断片を、下の置き場所に分けて置いています。保存するものはありません。",
                        "Your recovery shares are kept in the places below. There's nothing for you to save."
                    ),
                ),
                "waiting_for_phone" => (
                    "pill warn",
                    tr!("端末の受け取り待ち", "Waiting for device"),
                    tr!(
                        "登録した端末で NoHack を開いてください。その端末が復旧断片を受け取ると、準備が仕上がります。",
                        "Open NoHack on your registered device. Recovery is ready once it has picked up its share."
                    ),
                ),
                _ => (
                    "pill bad",
                    tr!("まだです", "Not ready"),
                    tr!(
                        "置き場所が足りません。いま端末を失うと、パスワードを取り戻せません。別の端末を登録するか、クラウドのアカウントに接続してください。",
                        "There aren't enough places yet. If you lose this device now, you can't get your passwords back. Add another device or connect a cloud account."
                    ),
                ),
            };
            let places = recovery.places.into_iter().map(|place| {
                let glyph = match place.kind.as_str() {
                    "device" => "laptop",
                    "phone" => "phone",
                    _ => "cloud",
                };
                let (class, text) = match place.state.as_str() {
                    "ok" => ("pill ok", tr!("保存済み", "Saved")),
                    "waiting" => ("pill warn", tr!("アプリを開いてください", "Open the app")),
                    "unused" => ("pill", tr!("予備", "Spare")),
                    _ => ("pill", tr!("まだありません", "Not set up")),
                };
                // 接続したアカウントの行には、接続の解除も置く。
                let account = connected.iter().find(|a| place.kind == "cloud" && a.name == place.name).cloned();
                let unlink = account.map(|account| {
                    let asked = account.id.clone();
                    view! {
                        <button class="link" type="button" on:click=move |_| disconnect(account.clone())>
                            {move || if confirm_disconnect.get().as_deref() == Some(asked.as_str()) {
                                tr!("もう一度押すと解除", "Click again to disconnect")
                            } else {
                                tr!("接続を解除", "Disconnect")
                            }}
                        </button>
                    }
                });
                view! { <div class="status-line">{icon(glyph)}<span>{place.name}</span><span class=class>{text}</span>{unlink}</div> }
            }).collect_view();
            view! {
                <section class="card">
                    <div class="card-head"><span class="chip">{icon("shield")}</span><h2>{tr!("復旧の守り", "Recovery protection")}</h2><span class=pill_class>{pill}</span></div>
                    <p class="hint">{level}</p>
                    {places}
                    {(!has_phone).then(|| view! {
                        <button disabled=move || ctx.busy.get() on:click=move |_| ctx.go(Screen::PhoneSetup)>
                            {icon("plus")}<span>{tr!("別の端末を登録", "Add another device")}</span>
                        </button>
                    })}
                    {offered.into_iter().map(|account| {
                        let label = tr!("{name}を接続", "Connect {name}", name = account.name);
                        view! {
                            <button disabled=move || ctx.busy.get() on:click=move |_| connect(account.clone())>{label}</button>
                        }
                    }).collect_view()}
                    <p class="hint">{tr!(
                        "端末の登録・失効や、アカウントの接続・解除をすると、復旧鍵は作り直され、復旧断片は置き直されます。",
                        "Adding or revoking a phone, or connecting or disconnecting an account, makes a new recovery key and places the shares again."
                    )}</p>
                </section>
            }
            .into_any()
        }}
    }
}

#[derive(Clone, PartialEq, Deserialize)]
struct DeviceView {
    id: String,
    name: String,
}

#[derive(Clone, PartialEq, Deserialize)]
struct PairingProgress {
    phone_name: Option<String>,
    sas: Option<String>,
}

#[derive(Clone, PartialEq, Deserialize)]
struct LinkStatus {
    devices: Vec<DeviceView>,
    fill_needs_device: bool,
    pairing: Option<PairingProgress>,
}

#[derive(Clone, PartialEq, Deserialize)]
struct PairingOffer {
    code: String,
    qr_svg: Option<String>,
}

#[derive(Serialize)]
struct FillModeArgs {
    needs_device: bool,
}

/// iPhone による承認。端末を登録すると、ブラウザ拡張への入力は端末の署名がなければ許可されない。
#[component]
fn DevicesSection() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let link = RwSignal::new(None::<LinkStatus>);
    let offer = RwSignal::new(None::<PairingOffer>);
    let refresh = move || {
        spawn_local(async move {
            if let Ok(s) = invoke::<LinkStatus>("link_status", &NoArgs {}).await {
                link.set(Some(s));
            }
        })
    };
    refresh();
    if let Ok(handle) = set_interval_with_handle(refresh, Duration::from_secs(1)) {
        on_cleanup(move || handle.clear());
    }
    let start = move |_| {
        ctx.run("link_start_pairing", NoArgs {}, move |o: PairingOffer| {
            offer.set(Some(o));
            refresh();
        })
    };
    let stop = move |_| {
        offer.set(None);
        ctx.run("link_reject", NoArgs {}, move |_: ()| refresh());
    };
    let confirm = move |_| {
        ctx.notice.set(Some(tr!("登録済みの端末がある場合は、その端末で承認してください。", "If you already have a registered device, approve on it.").into()));
        ctx.run("link_confirm", NoArgs {}, move |_: ()| {
            offer.set(None);
            ctx.notice.set(Some(tr!("端末を登録しました。", "Device added.").into()));
            refresh();
            ctx.refresh_cloud();
        })
    };
    view! {
        <section class="card">
            {move || {
                let Some(st) = link.get() else {
                    return view! {
                        <div class="card-head"><span class="chip">{icon("phone")}</span><h2>{tr!("別の端末による承認", "Approval on another device")}</h2></div>
                    }
                    .into_any();
                };
                let registered = !st.devices.is_empty();
                let head = view! {
                    <div class="card-head">
                        <span class="chip">{icon("phone")}</span>
                        <h2>{tr!("別の端末による承認", "Approval on another device")}</h2>
                        {registered.then(|| view! { <span class="pill ok">{tr!("登録済み", "Registered")}</span> })}
                    </div>
                };
                let intro = if registered {
                    tr!(
                        "ブラウザ拡張への入力は、登録した端末の署名がないと許可されません。最後に登録した端末は、復旧断片も預かります。",
                        "The browser extension can fill only with approval from your registered device. The device you added last also keeps a recovery share."
                    )
                } else {
                    tr!(
                        "スマートフォンや別のパソコンを登録すると、ログインの許可を、その端末での本人確認に限れます。",
                        "Add your phone or another computer to require approval and verification there for every sign-in."
                    )
                };
                let pairing = match st.pairing.clone() {
                    Some(PairingProgress { sas: Some(sas), phone_name }) => view! {
                        <p class="small">
                            {tr!(
                                "「{name}」が参加しました。その端末の画面の 6 桁と同じか確かめてください。",
                                "\u{201c}{name}\u{201d} joined. Check that these 6 digits match that device.",
                                name = phone_name.unwrap_or_default()
                            )}
                        </p>
                        <p class="sas">{sas}</p>
                        <div class="inline">
                            <button disabled=move || ctx.busy.get() on:click=stop>{tr!("違う", "Don't match")}</button>
                            <button class="primary" disabled=move || ctx.busy.get() on:click=confirm>{tr!("同じ。登録する", "They match — add")}</button>
                        </div>
                    }
                    .into_any(),
                    Some(_) => view! {
                        <OfferView offer />
                        <button disabled=move || ctx.busy.get() on:click=stop>{tr!("やめる", "Cancel")}</button>
                    }
                    .into_any(),
                    None => view! {
                        <button disabled=move || ctx.busy.get() on:click=start>
                            {icon("plus")}
                            <span>{if registered { tr!("さらに端末を登録", "Add one more device") } else { tr!("別の端末を登録", "Add another device") }}</span>
                        </button>
                    }
                    .into_any(),
                };
                let devices = st.devices.iter().cloned().map(|d| {
                    let id = d.id.clone();
                    view! {
                        <div class="status-line">
                            {icon("phone")}
                            <span>{d.name}</span>
                            <button class="link" type="button" disabled=move || ctx.busy.get()
                                on:click=move |_| {
                                    ctx.run("link_revoke", IdArgs { id: id.clone() }, move |_: ()| {
                                        refresh();
                                        ctx.refresh_cloud();
                                    })
                                }>{tr!("失効", "Revoke")}</button>
                        </div>
                    }
                }).collect_view();
                let mode = registered.then(|| {
                    let on = st.fill_needs_device;
                    view! {
                        <label class="check">
                            <span>{tr!("入力のたびに端末の承認を求める", "Require device approval for every fill")}</span>
                            <input type="checkbox" class="switch" prop:checked=on disabled=move || ctx.busy.get()
                                on:change=move |ev| {
                                    let needs_device = event_target_checked(&ev);
                                    ctx.notice.set(Some(
                                        tr!(
                                            "署名なしに戻すときは、登録済みの端末で承認してください。",
                                            "To turn this off, approve on your registered device."
                                        )
                                        .into(),
                                    ));
                                    ctx.run("link_set_fill_mode", FillModeArgs { needs_device }, move |_: ()| refresh())
                                } />
                        </label>
                    }
                });
                view! { {head} <p class="hint">{intro}</p> {devices} {mode} {pairing} }.into_any()
            }}
        </section>
    }
}

#[derive(Clone, PartialEq, Deserialize)]
struct RecoveryRequest {
    id: String,
    requested_at: u64,
    release_at: u64,
}

#[derive(Clone, PartialEq, Deserialize)]
struct CustodyStatus {
    state: String,
    has_place: bool,
    pending: Vec<RecoveryRequest>,
}

/// 「12月31日(木) 15:04」のような、この端末の時刻。
fn moment(at: u64) -> String {
    let date = js_sys::Date::new(&JsValue::from_f64(at as f64 * 1000.0));
    let options = js_sys::Object::new();
    for (key, value) in [("month", "short"), ("day", "numeric"), ("weekday", "short"), ("hour", "numeric"), ("minute", "2-digit")] {
        let _ = js_sys::Reflect::set(&options, &key.into(), &value.into());
    }
    date.to_locale_string(i18n::tag(), &options).into()
}

/// 状態を 1 秒ごとに読み、変わったときだけ描き直す。
fn custody_state() -> RwSignal<Option<CustodyStatus>> {
    let status = RwSignal::new(None::<CustodyStatus>);
    let refresh = move || {
        spawn_local(async move {
            if let Ok(found) = invoke::<CustodyStatus>("custody_status", &NoArgs {}).await {
                if status.try_get_untracked().is_some_and(|shown| shown.as_ref() != Some(&found)) {
                    status.set(Some(found));
                }
            }
        })
    };
    refresh();
    if let Ok(handle) = set_interval_with_handle(refresh, Duration::from_secs(1)) {
        on_cleanup(move || handle.clear());
    }
    status
}

/// 身に覚えのない復旧の要求の知らせ（一覧と設定に出す）。
#[component]
fn RecoveryRequests(status: RwSignal<Option<CustodyStatus>>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    move || {
        status.get().map(|st| st.pending).unwrap_or_default().into_iter().map(|p| {
            let id = p.id.clone();
            view! {
                <div class="callout warn">{icon("alert")}<span>{tr!(
                    "{asked}に、NoHack のクラウドを使った復旧が要求されました。{at}から復旧できるようになります。身に覚えがなければ取り消してください。",
                    "Someone asked to recover your vault using the NoHack cloud ({asked}). It can go ahead from {at}. If this wasn't you, cancel it.",
                    asked = moment(p.requested_at),
                    at = moment(p.release_at)
                )}</span></div>
                <button class="danger" disabled=move || ctx.busy.get() on:click=move |_| {
                    ctx.run("custody_cancel", IdArgs { id: id.clone() }, move |_: ()| ctx.notice.set(Some(tr!("要求を取り消しました。", "Request cancelled.").into())))
                }>{tr!("復旧の要求を取り消す", "Cancel the recovery request")}</button>
            }
        }).collect_view()
    }
}

/// NoHack のクラウドに、復旧断片を 1 個だけ預ける。クラウドが設定されていないビルドでは出さない。
#[component]
fn CustodySection() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let status = custody_state();
    let sure = RwSignal::new(false);
    let begin = move |_| ctx.run("custody_begin", NoArgs {}, move |_: ()| ctx.notice.set(Some(tr!("ブラウザが開きます。パスキーを登録してください。", "Your browser will open. Add a passkey there.").into())));
    let enable = move |_| {
        ctx.run("custody_enable", NoArgs {}, move |_: RecoveryInfo| {
            ctx.refresh_cloud();
            ctx.notice.set(Some(tr!("復旧断片を 1 個預けました。", "One recovery share is now in the cloud.").into()));
        })
    };
    let disable = move |_| {
        if !sure.get_untracked() {
            sure.set(true);
            return;
        }
        ctx.run("custody_disable", NoArgs {}, move |_: RecoveryInfo| {
            sure.set(false);
            ctx.refresh_cloud();
            ctx.notice.set(Some(tr!("クラウドに預けたものを消しました。", "Removed from the cloud.").into()));
        })
    };
    let quit = move || view! {
        <button class="link" type="button" disabled=move || ctx.busy.get() on:click=disable>
            {move || if sure.get() { tr!("もう一度押すと、クラウドから消します", "Click again to delete from the cloud") } else { tr!("預けるのをやめる", "Stop using the cloud") }}
        </button>
    };
    move || {
        let st = status.get().filter(|st| st.state != "unavailable")?;
        let (class, pill) = match st.state.as_str() {
            "on" => ("pill ok", tr!("預けています", "On")),
            "failed" => ("pill bad", tr!("確認できません", "Not verified")),
            "stale" => ("pill warn", tr!("止まっています", "Paused")),
            "linking" => ("pill warn", tr!("パスキー待ち", "Needs passkey")),
            _ => ("pill", tr!("オフ", "Off")),
        };
        let body = match st.state.as_str() {
            "on" | "failed" => view! {
                <p class="hint">{if st.state == "on" {
                    tr!("端末を失ったら、パスキーでの本人確認と 72 時間の待機のあと、もう 1 つの置き場所と合わせて復旧できます。", "If you lose this device, you can recover with your passkey, a 72-hour wait, and your other place.")
                } else {
                    tr!("預けた断片を確かめられませんでした。通信を確かめるか、預け直してください。", "The share couldn't be verified. Check your connection, or store it again.")
                }}</p>
                {(st.state == "failed").then(|| view! { <button disabled=move || ctx.busy.get() on:click=enable>{tr!("預け直す", "Store it again")}</button> })}
                <button disabled=move || ctx.busy.get() on:click=begin>{tr!("パスキーを追加", "Add another passkey")}</button>
                {quit()}
            }.into_any(),
            "stale" => view! {
                <p class="hint">{tr!("別の端末が鍵を作り直したので、クラウドの分は古くなりました。この端末でもう一度預けられます。", "Another device made new keys, so the cloud's share is out of date. You can store it again from this device.")}</p>
                <button disabled=move || ctx.busy.get() on:click=enable>{tr!("預け直す", "Store it again")}</button>
                {quit()}
            }.into_any(),
            "linking" => view! {
                <p class="hint">{tr!("ブラウザの画面で、復旧用のパスキーを登録してください。", "Add a recovery passkey in your browser.")}</p>
                <button class="primary" disabled=move || ctx.busy.get() on:click=enable>{tr!("登録が済んだので預ける", "I've added it — continue")}</button>
                <button disabled=move || ctx.busy.get() on:click=begin>{tr!("ブラウザの画面を開き直す", "Open the page again")}</button>
                {quit()}
            }.into_any(),
            _ => view! {
                <p class="hint">{tr!(
                    "復旧断片を 1 個だけ預けます。クラウドが全て盗まれても、パスワードは開けません。開くための鍵は、クラウドに送りません。",
                    "Stores just one recovery share. Even if the whole cloud is stolen, your passwords can't be opened: the key needed for that is never sent there."
                )}</p>
                {(!st.has_place).then(|| view! { <p class="hint small">{tr!("先に、別の端末を登録するか、クラウドのアカウントに接続してください。", "First add another device or connect a cloud account.")}</p> })}
                <button disabled=move || ctx.busy.get() || !st.has_place on:click=begin>{tr!("預け始める", "Get started")}</button>
            }.into_any(),
        };
        Some(view! {
            <section class="card">
                <div class="card-head"><span class="chip">{icon("cloud")}</span><h2>{tr!("NoHack のクラウド", "NoHack cloud")}</h2><span class=class>{pill}</span></div>
                <RecoveryRequests status />
                {body}
            </section>
        })
    }
}

/// NoHack のクラウドに預けた断片で、新しい端末に復旧する。待機の間、アプリを閉じてもよい。
#[component]
fn CloudRecover() -> impl IntoView {
    #[derive(Clone, PartialEq, Deserialize)]
    struct Progress {
        state: String,
        code: String,
        until: Option<u64>,
    }
    let ctx = expect_context::<Ctx>();
    let progress = RwSignal::new(None::<Progress>);
    let refresh = move || {
        spawn_local(async move {
            match invoke::<Progress>("custody_recover_status", &NoArgs {}).await {
                Ok(found) if progress.try_get_untracked().is_some_and(|shown| shown.as_ref() != Some(&found)) => progress.set(Some(found)),
                Err(e) if progress.try_get_untracked() == Some(None) => ctx.error.set(Some(e)),
                _ => {}
            }
        })
    };
    refresh();
    if let Ok(handle) = set_interval_with_handle(refresh, Duration::from_secs(5)) {
        on_cleanup(move || handle.clear());
    }
    let begin = move |_| ctx.run("custody_recover_begin", NoArgs {}, move |_: ()| refresh());
    let cancel = move |_| ctx.run("custody_recover_cancel", NoArgs {}, move |_: ()| refresh());
    let finish = move |_| ctx.run("custody_recover_finish", NoArgs {}, move |info: RecoveryInfo| ctx.show_recovery(info));
    let connect = move |account: String| ctx.run("cloud_connect_for_restore", AccountArgs { account }, move |_: ()| ctx.refresh_cloud());
    ctx.refresh_cloud();
    view! {
        <div class="panel">
            <PageHead title=tr!("NoHack のクラウドを使って復旧", "Recover using the NoHack cloud") back=Screen::Setup />
            {move || match progress.get() {
                None => view! { <div class="spinner"></div> }.into_any(),
                Some(p) => match p.state.as_str() {
                    "asking" => view! {
                        <p class="hint">{tr!("ブラウザの画面で、この 6 桁を入力し、パスキーで本人確認をしてください。", "In your browser, enter these 6 digits and verify with your passkey.")}</p>
                        <p class="sas">{p.code}</p>
                        <button disabled=move || ctx.busy.get() on:click=begin>{tr!("ブラウザの画面を開き直す", "Open the page again")}</button>
                        <button class="link" type="button" disabled=move || ctx.busy.get() on:click=cancel>{tr!("やめる", "Cancel")}</button>
                    }.into_any(),
                    "waiting" => view! {
                        <div class="callout">{icon("clock")}<span>{tr!("{at}から復旧できます。それまで、アプリを閉じてかまいません。", "You can recover from {at}. You can close the app until then.", at = moment(p.until.unwrap_or_default()))}</span></div>
                        <p class="hint">{tr!("この待ち時間は、他人が勝手に復旧しようとしたときに、気付いて取り消すためのものです。", "The wait gives you time to notice and cancel if someone else is trying to get in.")}</p>
                    }.into_any(),
                    "ready" => view! {
                        <p class="hint">{tr!("クラウドの準備ができました。もう 1 つの置き場所の復旧断片と合わせて開きます。前に登録したスマートフォンや別のパソコンに預けている場合は、「登録した端末から復旧」に進んでください。", "The cloud is ready. Your vault opens together with the share in your other place. If that's a phone or computer you registered, use Restore from a registered device.")}</p>
                        <button class="primary big" disabled=move || ctx.busy.get() on:click=finish>{tr!("復旧する", "Recover")}</button>
                        <button disabled=move || ctx.busy.get() on:click=move |_| ctx.go(Screen::RestorePhone)>{icon("phone")}<span>{tr!("登録した端末から復旧", "Restore from a registered device")}</span></button>
                        {move || ctx.cloud.get().map(|c| c.accounts.into_iter().filter(|a| a.configured && !a.connected).map(|a| {
                            let id = a.id.clone();
                            view! { <button disabled=move || ctx.busy.get() on:click=move |_| connect(id.clone())>{tr!("{name}を接続", "Connect {name}", name = a.name)}</button> }
                        }).collect_view())}
                    }.into_any(),
                    "closed" => view! {
                        <div class="callout warn">{icon("alert")}<span>{tr!("この要求は、取り消されたか、期限が過ぎました。", "This request was cancelled or has expired.")}</span></div>
                        <button disabled=move || ctx.busy.get() on:click=cancel>{tr!("最初からやり直す", "Start over")}</button>
                    }.into_any(),
                    _ => view! {
                        <p class="hint">{tr!(
                            "預けたときに登録したパスキーと、もう 1 つの置き場所（登録した端末、iCloud キーチェーンなど）が要ります。安全のため、要求してから 72 時間待ちます。",
                            "You'll need the passkey you added, plus your other place (a registered device, iCloud Keychain and so on). For safety there's a 72-hour wait."
                        )}</p>
                        <button class="primary big" disabled=move || ctx.busy.get() on:click=begin>{tr!("始める", "Get started")}</button>
                    }.into_any(),
                },
            }}
        </div>
    }
}

#[derive(Clone, PartialEq, Deserialize)]
struct SyncPeer {
    id: String,
    name: String,
    synced_at: Option<u64>,
    added_by: String,
    brought: Vec<Brought>,
    split: bool,
}

/// ある端末が足した端末。
#[derive(Clone, PartialEq, Deserialize)]
struct Brought {
    id: String,
    name: String,
}

/// ほかの端末が、端末を足した・外したという知らせ。
#[derive(Clone, PartialEq, Deserialize)]
struct SyncNotice {
    added: bool,
    /// 端末ではなく、パスキーが変わった。
    passkey: bool,
    name: String,
    by: String,
}

/// 端末の一覧を変えられるパスキー。
#[derive(Clone, PartialEq, Deserialize)]
struct SyncPasskey {
    id: String,
    added_by: String,
}

#[derive(Clone, PartialEq, Deserialize)]
struct SyncInvite {
    state: String,
    name: String,
    code: String,
}

#[derive(Clone, PartialEq, Deserialize)]
struct SyncStatus {
    state: String,
    peers: Vec<SyncPeer>,
    invite: Option<SyncInvite>,
    notices: Vec<SyncNotice>,
    passkeys: Vec<SyncPasskey>,
    passkeys_safe: bool,
    passkeys_ready: bool,
    recovery_here: bool,
    /// "off" | "on" | "stale" | "full"
    mailbox: String,
    mailbox_doubt: bool,
    mailbox_ready: bool,
}

#[derive(Serialize)]
struct MailboxArgs {
    on: bool,
}

#[derive(Serialize)]
struct ResetArgs {
    new_passkey: bool,
}

#[derive(Serialize)]
struct IdsArgs {
    ids: Vec<String>,
}

#[derive(Serialize)]
struct CodeArgs {
    code: String,
}

/// 「3 分前」のような言い方。
fn ago(at: Option<u64>) -> String {
    let Some(at) = at else { return tr!("まだ同期していません", "Not synced yet").into() };
    match (js_sys::Date::now() / 1000.0) as u64 {
        now if now < at + 90 => tr!("同期済み", "Up to date").into(),
        now if now < at + 5400 => tr!("{n} 分前に同期", "Synced {n} min ago", n = (now - at) / 60),
        now if now < at + 129_600 => tr!("{n} 時間前に同期", "Synced {n} h ago", n = (now - at) / 3600),
        now => tr!("{n} 日前に同期", "Synced {n} days ago", n = (now - at) / 86_400),
    }
}

/// 項目の一覧にも出す、同期の異変（ほかの端末が一覧を変えた・同期が止まった）。設定を開かなくても気付けるようにする。
fn sync_alert() -> RwSignal<Option<&'static str>> {
    let alert = RwSignal::new(None);
    let refresh = move || {
        spawn_local(async move {
            let Ok(st) = invoke::<SyncStatus>("sync_status", &NoArgs {}).await else { return };
            let found = if st.state == "removed" {
                Some(tr!("この端末は、別の端末から外されました", "This device was removed from another device"))
            } else if st.mailbox_doubt {
                Some(tr!("同期で、正しくないデータを受け取りました。確かめてください", "Syncing received invalid data. Please check it"))
            } else if !st.notices.is_empty() {
                Some(tr!("端末の一覧が変わりました。確かめてください", "Your device list changed. Please check it"))
            } else if st.peers.iter().any(|p| p.split) || st.mailbox == "stale" || st.mailbox == "full" {
                Some(tr!("一部の端末との同期が止まっています", "Syncing with some devices has stopped"))
            } else {
                None
            };
            if alert.try_get_untracked().is_some_and(|shown| shown != found) {
                alert.set(found);
            }
        })
    };
    refresh();
    if let Ok(handle) = set_interval_with_handle(refresh, Duration::from_secs(5)) {
        on_cleanup(move || handle.clear());
    }
    alert
}

/// 端末間の同期。どの端末でも単独で開ける。端末を足す・外す。
#[component]
fn SyncSection() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let status = RwSignal::new(None::<SyncStatus>);
    let offer = RwSignal::new(None::<PairingOffer>);
    // 外す前に、もう一度確かめている端末。
    let removing = RwSignal::new(None::<String>);
    // その端末が足した端末も、一緒に外すか。
    let with_brought = RwSignal::new(true);
    // 外す前に、もう一度確かめているパスキー。
    let dropping = RwSignal::new(None::<String>);
    // パスキーを全て失くしたときの作り直しを、もう一度確かめているか。
    let lost = RwSignal::new(false);
    let refresh = move || {
        spawn_local(async move {
            if let Ok(found) = invoke::<SyncStatus>("sync_status", &NoArgs {}).await {
                // 変わったときだけ描き直す（押している途中のボタンを作り直さない）。
                if status.try_get_untracked().is_some_and(|shown| shown.as_ref() != Some(&found)) {
                    status.set(Some(found));
                }
            }
        })
    };
    refresh();
    if let Ok(handle) = set_interval_with_handle(refresh, Duration::from_secs(1)) {
        on_cleanup(move || handle.clear());
    }
    let start = move |_| {
        ctx.run("sync_invite", NoArgs {}, move |made: PairingOffer| {
            offer.set(Some(made));
            refresh();
        })
    };
    let stop = move |_| {
        offer.set(None);
        ctx.run("sync_invite_cancel", NoArgs {}, move |_: ()| refresh());
    };
    let copy = move |_| {
        #[derive(Serialize)]
        struct Args {
            text: String,
        }
        let Some(made) = offer.get_untracked() else { return };
        ctx.run("copy_text", Args { text: made.code }, move |_: ()| {
            ctx.notice.set(Some(tr!("コードをコピーしました。使えるのは 10 分以内に 1 台だけです。", "Code copied. It works for one device, within 10 minutes.").into()))
        });
    };
    let recovered = move |info: RecoveryInfo| {
        removing.set(None);
        lost.set(false);
        refresh();
        ctx.refresh_cloud();
        ctx.notice.set(Some(if info.state == "ready" {
            tr!("鍵を作り直しました。", "New keys are in place.").into()
        } else {
            tr!("鍵を作り直しました。復旧の備えも確かめてください。", "New keys are in place. Check your recovery setup too.").into()
        }));
    };
    let invite = move |st: &SyncStatus| match st.invite.clone() {
        Some(SyncInvite { state, name, code }) if state == "check" => {
            let shown = code.clone();
            view! {
                <p class="small">{tr!(
                    "「{name}」が参加しようとしています。その端末の画面の 6 桁と同じか確かめてください。",
                    "\u{201c}{name}\u{201d} wants to join. Check that these 6 digits match that device.",
                    name = name
                )}</p>
                <p class="sas">{shown}</p>
                <div class="inline">
                    <button disabled=move || ctx.busy.get() on:click=stop>{tr!("違う", "Don't match")}</button>
                    <button class="primary" disabled=move || ctx.busy.get()
                        on:click=move |_| ctx.run("sync_invite_confirm", CodeArgs { code: code.clone() }, move |_: ()| { offer.set(None); refresh() })>
                        {tr!("同じ。加える", "They match — add")}
                    </button>
                </div>
            }
            .into_any()
        }
        Some(SyncInvite { state, name, .. }) if state == "confirmed" => view! {
            <p class="caption">{tr!("「{name}」に渡しています…", "Setting up \u{201c}{name}\u{201d}…", name = name)}</p>
        }
        .into_any(),
        Some(SyncInvite { state, .. }) if state == "waiting" => view! {
            {move || offer.get().and_then(|o| o.qr_svg).map(|svg| view! { <div class="qr" inner_html=svg></div> })}
            <p class="caption">{tr!(
                "新しい端末の NoHack で「使っている端末とつなぐ」を開き、このコードを読み取るか貼り付けてください。",
                "On the new device, open \u{201c}Connect to a device you already use\u{201d} in NoHack, then scan or paste this code."
            )}</p>
            {(st.mailbox != "off").then(|| view! { <p class="hint small">{tr!("2 台を同じ Wi-Fi につないでください。", "Put both devices on the same Wi-Fi.")}</p> })}
            <button type="button" disabled=move || ctx.busy.get() || offer.get().is_none() on:click=copy>{tr!("コードをコピー", "Copy code")}</button>
            <button disabled=move || ctx.busy.get() on:click=stop>{tr!("やめる", "Cancel")}</button>
        }
        .into_any(),
        _ if !st.passkeys_ready => view! {
            <p class="hint small">{tr!(
                "この版では、まだ端末を加えられません。パスキーの準備ができた版から使えます。",
                "This version can't add devices yet. It will work once passkeys are ready."
            )}</p>
        }
        .into_any(),
        _ => view! {
            {st.passkeys.is_empty().then(|| view! { <p class="hint small">{tr!(
                "最初に、パスキーを 1 つ作ります。端末を加えるときと外すときに使います。",
                "You'll create a passkey first. You'll use it to add and remove devices."
            )}</p> })}
            <button disabled=move || ctx.busy.get() on:click=start>{icon("plus")}<span>{tr!("端末を加える", "Add a device")}</span></button>
        }
        .into_any(),
    };
    let peers = move |st: &SyncStatus| {
        st.peers
            .iter()
            .cloned()
            .map(|peer| {
                let (ask, remove, asked) = (peer.id.clone(), peer.id.clone(), peer.id.clone());
                let brought = peer.brought.clone();
                let name = peer.name.clone();
                view! {
                    <div class="status-line">
                        {icon("devices")}
                        <span>{peer.name}<small class="muted">
                            {" · "}{if peer.split { tr!("同期を止めています", "Not syncing").to_string() } else { ago(peer.synced_at) }}
                            {(!peer.added_by.is_empty()).then(|| tr!(" · 「{by}」が追加", " · added by \u{201c}{by}\u{201d}", by = peer.added_by))}
                        </small></span>
                        <button class="link" type="button" disabled=move || ctx.busy.get() on:click=move |_| { with_brought.set(true); removing.set(Some(ask.clone())) }>{tr!("外す", "Remove")}</button>
                    </div>
                    {move || (removing.get().as_ref() == Some(&asked)).then(|| {
                        let id = remove.clone();
                        let brought = brought.clone();
                        let names = brought.iter().map(|b| b.name.clone()).collect::<Vec<_>>().join(tr!("、", ", "));
                        let has_brought = !brought.is_empty();
                        let run = move |_| {
                            let mut ids = vec![id.clone()];
                            if with_brought.get_untracked() {
                                ids.extend(brought.iter().map(|b| b.id.clone()));
                            }
                            ctx.run("sync_remove", IdsArgs { ids }, recovered)
                        };
                        view! {
                            <div class="callout warn">{icon("alert")}<span>{tr!(
                                "「{name}」には、以後の変更が届かなくなります。その端末に既にある項目は消せません。失くした・盗まれたときは、大事なサイトのパスワードも変えてください。",
                                "\u{201c}{name}\u{201d} won't get any further changes. Items already on it can't be erased, so if it was lost or stolen, also change your important passwords.",
                                name = name.clone()
                            )}</span></div>
                            {has_brought.then(|| view! {
                                <label class="check">
                                    <input type="checkbox" prop:checked=move || with_brought.get() on:change:target=move |ev| with_brought.set(ev.target().checked()) />
                                    <span>{tr!(
                                        "この端末が追加した端末も外す: {names}（盗まれたときは、必ず外してください）",
                                        "Also remove devices it added: {names} (always do this if it was stolen)",
                                        names = names
                                    )}</span>
                                </label>
                            })}
                            <div class="inline">
                                <button disabled=move || ctx.busy.get() on:click=move |_| removing.set(None)>{tr!("やめる", "Cancel")}</button>
                                <button class="danger" disabled=move || ctx.busy.get()
                                    on:click=run>{tr!("外して鍵を作り直す", "Remove and make new keys")}</button>
                            </div>
                        }
                    })}
                }
            })
            .collect_view()
    };
    // NoHack のクラウド（暗号化した変更を預かる場所）を使うか。
    let mailbox = move |st: &SyncStatus| {
        let on = st.mailbox != "off";
        let about = match st.mailbox.as_str() {
            "on" => tr!("使っています", "On"),
            "stale" => tr!("7 日以上つながっていないので、同期を止めています", "Not reached for over 7 days, so syncing has stopped"),
            "full" => tr!("一杯です。復旧の設定で鍵を作り直すと空になります", "Full. Make new keys in the recovery settings to empty it"),
            _ => tr!("使っていません", "Off"),
        };
        view! {
            <div class="status-line">
                {icon("cloud")}
                <span>{tr!("NoHack のクラウド", "NoHack cloud")}<small class="muted">{" · "}{about}</small></span>
                <button class="link" type="button" disabled=move || ctx.busy.get()
                    on:click=move |_| ctx.run("sync_mailbox", MailboxArgs { on: !on }, move |_: ()| refresh())>
                    {if on { tr!("使わない", "Turn off") } else { tr!("使う", "Turn on") }}
                </button>
            </div>
            <p class="hint small">{tr!(
                "暗号化した変更を預けるので、相手の端末が開いていなくても届きます。NoHack には、中身も、誰のものかも分かりません。",
                "Changes wait there encrypted, so they arrive even when your other devices are closed. NoHack can't see what they are or whose they are."
            )}</p>
        }
    };
    // パスキーを全て失くしたとき。この端末を正として、新しいパスキーで作り直す。
    let start_fresh = move || view! {
        <button class="link" type="button" disabled=move || ctx.busy.get() on:click=move |_| lost.set(true)>{tr!("パスキーを全て失くした", "I lost all my passkeys")}</button>
        {move || lost.get().then(|| view! {
            <div class="callout warn">{icon("alert")}<span>{tr!(
                "新しいパスキーを作り、この端末の内容を正しいものとして作り直します。ほかの端末は、加え直してください。",
                "You'll create a new passkey and reset using what's on this device. You'll need to add your other devices again."
            )}</span></div>
            <div class="inline">
                <button disabled=move || ctx.busy.get() on:click=move |_| lost.set(false)>{tr!("やめる", "Cancel")}</button>
                <button class="danger" disabled=move || ctx.busy.get() on:click=move |_| ctx.run("sync_reset", ResetArgs { new_passkey: true }, recovered)>{tr!("作り直す", "Reset")}</button>
            </div>
        })}
    };
    let passkeys = move |st: &SyncStatus| {
        let last = st.passkeys.len() == 1;
        let rows = st.passkeys.iter().cloned().enumerate().map(|(i, passkey)| {
            let (ask, asked, id) = (passkey.id.clone(), passkey.id.clone(), passkey.id);
            view! {
                <div class="status-line">
                    {icon("passkey")}
                    <span>{tr!("パスキー {n}", "Passkey {n}", n = i + 1)}
                        {(!passkey.added_by.is_empty()).then(|| view! { <small class="muted">{tr!(" · 「{by}」が追加", " · added by \u{201c}{by}\u{201d}", by = passkey.added_by)}</small> })}
                    </span>
                    {(!last).then(|| view! {
                        <button class="link" type="button" disabled=move || ctx.busy.get() on:click=move |_| dropping.set(Some(ask.clone()))>{tr!("外す", "Remove")}</button>
                    })}
                </div>
                {move || (dropping.get().as_ref() == Some(&asked)).then(|| {
                    let id = id.clone();
                    view! {
                        <div class="callout warn">{icon("alert")}<span>{tr!(
                            "このパスキーでは、端末を加えたり外したりできなくなります。",
                            "You won't be able to use this passkey to add or remove devices."
                        )}</span></div>
                        <div class="inline">
                            <button disabled=move || ctx.busy.get() on:click=move |_| dropping.set(None)>{tr!("やめる", "Cancel")}</button>
                            <button class="danger" disabled=move || ctx.busy.get()
                                on:click=move |_| ctx.run("sync_passkey_remove", IdArgs { id: id.clone() }, move |_: ()| { dropping.set(None); refresh() })>{tr!("外す", "Remove")}</button>
                        </div>
                    }
                })}
            }
        }).collect_view();
        view! {
            <p class="hint">{tr!(
                "端末を加えるときと外すときは、パスキーで確かめます。盗まれた端末だけでは、一覧を変えられません。",
                "Adding or removing a device takes a passkey, so a stolen device can't change the list on its own."
            )}</p>
            {rows}
            {(!st.passkeys_safe).then(|| view! { <div class="callout warn">{icon("alert")}<span>{tr!(
                "パスキーが 1 つだけです。失くすと端末を加えたり外したりできなくなるので、もう 1 つ加えてください。",
                "You have only one passkey. If you lose it, you can't add or remove devices, so add another."
            )}</span></div> })}
            <button disabled=move || ctx.busy.get() on:click=move |_| ctx.run("sync_passkey_add", NoArgs {}, move |_: ()| {
                refresh();
                ctx.notice.set(Some(tr!("パスキーを加えました。", "Passkey added.").into()));
            })>{icon("plus")}<span>{tr!("パスキーを加える", "Add a passkey")}</span></button>
            {start_fresh()}
        }
    };
    view! {
        <section class="card">
            {move || {
                let found = status.get();
                let on = found.as_ref().is_some_and(|st| st.state == "on");
                let head = view! {
                    <div class="card-head">
                        <span class="chip">{icon("devices")}</span>
                        <h2>{tr!("端末間の同期", "Sync across devices")}</h2>
                        {on.then(|| view! { <span class="pill ok">{tr!("オン", "On")}</span> })}
                    </div>
                };
                let Some(st) = found else { return head.into_any() };
                let body = match st.state.as_str() {
                    "removed" => view! {
                        <div class="callout warn">{icon("alert")}<span>{tr!(
                            "この端末は、別の端末から外されました。新しい変更は届きません。もう一度使うには、最初からつなぎ直してください。自分で外した覚えがなければ、この端末を正として作り直し、ほかの端末を足し直してください。",
                            "This device was removed from another device and no longer gets changes. To use it again, start over and reconnect. If you didn't remove it, reset using this device and add your other devices again."
                        )}</span></div>
                        <button disabled=move || ctx.busy.get() on:click=move |_| ctx.run("sync_start_over", NoArgs {}, move |_: ()| ctx.go(Screen::Setup))>{tr!("最初からつなぎ直す", "Start over")}</button>
                        <p class="hint small">{tr!("今の項目は消さず、ファイルとして残します。", "Your current items are kept as a file.")}</p>
                        <button disabled=move || ctx.busy.get() on:click=move |_| ctx.run("sync_reset", ResetArgs { new_passkey: false }, recovered)>{tr!("この端末を正として作り直す", "Reset using this device")}</button>
                        {start_fresh()}
                    }.into_any(),
                    _ => view! {
                        <p class="hint">{tr!(
                            "どの端末でも単独で開けます。項目は、端末どうしで暗号化したままやり取りします。",
                            "Every device opens on its own. Items travel between your devices end-to-end encrypted."
                        )}</p>
                        {(!st.notices.is_empty()).then(|| {
                            let lines = st.notices.iter().map(|n| {
                                let line = if n.passkey && n.added {
                                    tr!("「{by}」がパスキーを追加しました。", "\u{201c}{by}\u{201d} added a passkey.", by = n.by)
                                } else if n.passkey {
                                    tr!("「{by}」がパスキーを外しました。", "\u{201c}{by}\u{201d} removed a passkey.", by = n.by)
                                } else if n.added {
                                    tr!("「{by}」が「{name}」を追加しました。", "\u{201c}{by}\u{201d} added \u{201c}{name}\u{201d}.", by = n.by, name = n.name)
                                } else {
                                    tr!("「{by}」が「{name}」を外しました。", "\u{201c}{by}\u{201d} removed \u{201c}{name}\u{201d}.", by = n.by, name = n.name)
                                };
                                view! { <br />{line} }
                            }).collect_view();
                            view! {
                                <div class="callout warn">{icon("alert")}<span>
                                    {tr!("心当たりがなければ、変えた端末と追加された端末を外してください。", "If this wasn't you, remove both the device that made the change and any it added.")}
                                    {lines}
                                </span></div>
                                <button disabled=move || ctx.busy.get() on:click=move |_| ctx.run("sync_notices_seen", NoArgs {}, move |_: ()| refresh())>{tr!("心当たりがある", "It was me")}</button>
                            }
                        })}
                        {st.peers.iter().any(|p| p.split).then(|| view! {
                            <div class="callout warn">{icon("alert")}<span>{tr!(
                                "端末の一覧が食い違ったので、一部の端末との同期を止めました。2 台で同時に端末を加えたり外したりすると起きます。この端末の一覧が正しければ、その端末を外して足し直してください。心当たりがなければ、外したままにしてください。",
                                "Syncing with some devices has stopped because they disagree about the device list. This happens when two devices change the list at once. If the list here is right, remove that device and add it again. If you don't recognize the change, leave it removed."
                            )}</span></div>
                            <button disabled=move || ctx.busy.get() on:click=move |_| ctx.run("sync_start_over", NoArgs {}, move |_: ()| ctx.go(Screen::Setup))>{tr!("この端末を、別の端末につなぎ直す", "Reconnect this device to another one")}</button>
                        })}
                        {st.mailbox_doubt.then(|| view! {
                            <div class="callout warn">{icon("alert")}<span>{tr!(
                                "クラウドか、ほかの端末のどれかが、正しくないデータを送ってきました。偽の項目は取り込んでいません。失くした端末や、心当たりのない端末があれば、外してください。",
                                "The cloud or one of your devices sent invalid data. No fake items were accepted. If you've lost a device or don't recognize one, remove it."
                            )}</span></div>
                            <button disabled=move || ctx.busy.get() on:click=move |_| ctx.run("sync_notices_seen", NoArgs {}, move |_: ()| refresh())>{tr!("確かめた", "Got it")}</button>
                        })}
                        {peers(&st)}
                        {(!st.passkeys.is_empty() && st.invite.is_none() && (st.mailbox_ready || st.mailbox != "off")).then(|| mailbox(&st))}
                        {(on && !st.recovery_here).then(|| view! { <p class="hint small">{tr!("復旧の備えは、別の端末が受け持っています。", "Another device takes care of recovery.")}</p> })}
                        {invite(&st)}
                        {(!st.passkeys.is_empty() && st.invite.is_none()).then(|| passkeys(&st))}
                    }.into_any(),
                };
                view! { {head} {body} }.into_any()
            }}
        </section>
    }
}

/// 別の端末の Vault を、このパソコンでも使えるようにする（最初の画面から開く）。
#[component]
fn JoinVault() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let code = RwSignal::new(String::new());
    let check = RwSignal::new(None::<(String, String)>);
    let start = move |ev: SubmitEvent| {
        ev.prevent_default();
        #[derive(Deserialize)]
        struct Seen {
            name: String,
            code: String,
        }
        ctx.run("sync_join_start", CodeArgs { code: code.get_untracked().trim().to_owned() }, move |seen: Seen| check.set(Some((seen.name, seen.code))))
    };
    let cancel = move |_| {
        check.set(None);
        ctx.run("sync_join_cancel", NoArgs {}, |_: ()| {});
    };
    let finish = move |_| {
        ctx.run("sync_join_finish", NoArgs {}, move |_: ()| {
            ctx.go(Screen::List);
            ctx.notice.set(Some(tr!("つながりました。この端末だけでも開けます。", "Connected. This device can open your vault on its own.").into()));
        })
    };
    view! {
        <form class="panel" on:submit=start>
            <PageHead title=tr!("使っている端末とつなぐ", "Connect to a device you already use") back=Screen::Setup />
            {move || match check.get() {
                None => view! {
                    <p class="hint">{tr!(
                        "使っている端末の「設定 → 端末間の同期 → 端末を加える」でコードを出し、ここに貼り付けてください。",
                        "On the device you already use, open Settings → Sync across devices → Add a device, then paste the code here."
                    )}</p>
                    <label class="field">
                        <span>{tr!("使っている端末のコード", "Code from your other device")}</span>
                        <textarea rows="3" placeholder="nhs1-…" spellcheck="false" prop:value=move || code.get() on:input:target=move |ev| code.set(ev.target().value())></textarea>
                    </label>
                    <div class="actions"><button class="primary big" type="submit" disabled=move || ctx.busy.get() || code.get().trim().is_empty()>{tr!("つなぐ", "Connect")}</button></div>
                }.into_any(),
                Some((name, digits)) => view! {
                    <p class="hint">{tr!(
                        "「{name}」の画面の 6 桁と同じか確かめてください。同じなら、両方の端末で「同じ」を押します。",
                        "Check that these 6 digits match \u{201c}{name}\u{201d}. If they do, confirm on both devices.",
                        name = name
                    )}</p>
                    <p class="sas">{digits}</p>
                    <div class="inline">
                        <button type="button" disabled=move || ctx.busy.get() on:click=cancel>{tr!("違う", "Don't match")}</button>
                        <button type="button" class="primary" disabled=move || ctx.busy.get() on:click=finish>
                            {move || if ctx.busy.get() { tr!("相手の端末での確認を待っています…", "Waiting for the other device…") } else { tr!("同じ", "They match") }}
                        </button>
                    </div>
                }.into_any(),
            }}
        </form>
    }
}

/// 自動更新の様子（アプリ側の `updates::UpdateStatus`）。
#[derive(Clone, Debug, Default, Deserialize, PartialEq)]
struct UpdateStatus {
    #[serde(default)]
    current: String,
    #[serde(default)]
    available: Option<String>,
    #[serde(default)]
    phase: String,
    #[serde(default)]
    error: String,
}

/// 新しい版の様子を読み、10 分ごとに読み直す。
fn update_status() -> RwSignal<UpdateStatus> {
    let status = RwSignal::new(UpdateStatus::default());
    spawn_local(async move {
        loop {
            if let Ok(s) = invoke::<UpdateStatus>("update_status", &NoArgs {}).await {
                status.set(s);
            }
            sleep_ms(10 * 60 * 1000).await;
        }
    });
    status
}

/// 待つ（ブラウザの setTimeout）。
async fn sleep_ms(ms: i32) {
    let promise = js_sys::Promise::new(&mut |resolve, _| {
        if let Some(window) = web_sys::window() {
            let _ = window.set_timeout_with_callback_and_timeout_and_arguments_0(&resolve, ms);
        }
    });
    let _ = wasm_bindgen_futures::JsFuture::from(promise).await;
}

fn install_update(status: RwSignal<UpdateStatus>) {
    status.update(|s| s.phase = "downloading".into());
    spawn_local(async move {
        if let Err(e) = invoke::<()>("install_update", &NoArgs {}).await {
            status.update(|s| {
                s.phase = "error".into();
                s.error = e;
            });
        }
    });
}

#[component]
fn UpdatesCard() -> impl IntoView {
    let status = update_status();
    let check = move |_| {
        status.update(|s| s.phase = "checking".into());
        spawn_local(async move {
            if let Ok(s) = invoke::<UpdateStatus>("check_update", &NoArgs {}).await {
                status.set(s);
            }
        });
    };
    view! {
        <section class="card">
            {move || {
                let s = status.get();
                let busy = s.phase == "checking" || s.phase == "downloading";
                let (pill_class, pill) = match (&s.available, s.phase.as_str()) {
                    (_, "disabled") => ("pill", tr!("開発版", "Dev build")),
                    (Some(_), _) => ("pill warn", tr!("更新あり", "Update available")),
                    (None, "error") => ("pill bad", tr!("失敗", "Failed")),
                    (None, _) => ("pill ok", tr!("最新", "Up to date")),
                };
                let text = match (&s.available, s.phase.as_str()) {
                    (_, "disabled") => tr!("開発中のビルドは、自動で更新しません。", "Development builds don't update automatically.").to_string(),
                    (_, "error") => s.error.clone(),
                    (_, "downloading") => tr!("新しい版を入れています。終わると起動し直します。", "Installing the update. NoHack will restart when it's done.").to_string(),
                    (Some(v), _) => tr!("新しい版 {v} があります（いまは {c}）。", "Version {v} is available (you have {c}).", v = v, c = s.current),
                    (None, _) => tr!("バージョン {c}。新しい版は自動で確かめます。", "Version {c}. NoHack checks for updates automatically.", c = s.current),
                };
                let has_update = s.available.is_some() && s.phase != "disabled";
                let can_check = s.phase != "disabled";
                view! {
                    <div class="card-head"><span class="chip">{icon("download")}</span><h2>{tr!("アップデート", "Updates")}</h2><span class=pill_class>{pill}</span></div>
                    <p class="hint">{text}</p>
                    {has_update.then(|| view! {
                        <button class="primary" disabled=busy on:click=move |_| install_update(status)>{icon("download")}{tr!("更新して起動し直す", "Update and restart")}</button>
                    })}
                    {(!has_update && can_check).then(|| view! {
                        <button disabled=busy on:click=check>{icon("refresh")}{tr!("今すぐ確かめる", "Check now")}</button>
                    })}
                }
            }}
        </section>
    }
}

/// 移行元の製品と、書き出しの手順。
struct ImportSource {
    name: &'static str,
    site: &'static str,
    steps: &'static str,
}

fn import_sources() -> Vec<ImportSource> {
    vec![
        ImportSource {
            name: "1Password",
            site: "https://1password.com",
            steps: tr!(
                "1Password のアプリで「ファイル」→「書き出す」を開き、アカウントを選んで「1PUX」で書き出します。",
                "In the 1Password app, choose File → Export, pick your account and export as 1PUX."
            ),
        },
        ImportSource {
            name: "Bitwarden",
            site: "https://bitwarden.com",
            steps: tr!(
                "Bitwarden で「ツール」→「保管庫のエクスポート」を開き、形式に「.json」（暗号化なし）を選びます。",
                "In Bitwarden, open Tools → Export vault and choose the .json format (not the encrypted one)."
            ),
        },
        ImportSource {
            name: "Chrome / Edge / Brave",
            site: "https://google.com",
            steps: tr!(
                "Chrome で「設定」→「自動入力とパスワード」→「Google パスワード マネージャー」→「設定」→「パスワードをエクスポート」を選びます。Edge は「設定」→「パスワード」の「…」→「パスワードのエクスポート」です。",
                "In Chrome, go to Settings → Autofill and passwords → Google Password Manager → Settings → Export passwords. In Edge, open Settings → Passwords, then … → Export passwords."
            ),
        },
        ImportSource {
            name: tr!("Apple のパスワード / Safari", "Apple Passwords / Safari"),
            site: "https://apple.com",
            steps: tr!(
                "Mac の「パスワード」アプリで「ファイル」→「すべてのパスワードをファイルに書き出す」を選びます。",
                "In the Passwords app on your Mac, choose File → Export All Passwords to File."
            ),
        },
        ImportSource {
            name: "Firefox",
            site: "https://firefox.com",
            steps: tr!(
                "Firefox でアドレスバーに about:logins と入れ、右上の「…」→「パスワードをエクスポート」を選びます。",
                "In Firefox, type about:logins in the address bar, then choose … → Export passwords."
            ),
        },
        ImportSource {
            name: "LastPass",
            site: "https://lastpass.com",
            steps: tr!(
                "LastPass の保管庫で「詳細オプション」→「エクスポート」を選び、CSV を保存します。",
                "In your LastPass vault, choose Advanced options → Export and save the CSV."
            ),
        },
        ImportSource {
            name: "Dashlane",
            site: "https://dashlane.com",
            steps: tr!(
                "Dashlane の「設定」→「データのエクスポート」で CSV を書き出します（zip のまま選べます）。",
                "In Dashlane, use Settings → Export data and export as CSV (you can choose the zip as is)."
            ),
        },
        ImportSource {
            name: "Proton Pass",
            site: "https://proton.me",
            steps: tr!(
                "Proton Pass の「設定」→「エクスポート」で、暗号化しない形式（CSV または JSON）を選びます。",
                "In Proton Pass, open Settings → Export and choose an unencrypted format (CSV or JSON)."
            ),
        },
        ImportSource {
            name: "KeePassXC",
            site: "https://keepassxc.org",
            steps: tr!(
                "KeePassXC で「データベース」→「エクスポート」→「CSV ファイル」を選びます。",
                "In KeePassXC, choose Database → Export → CSV File."
            ),
        },
        ImportSource {
            name: tr!("そのほか（CSV）", "Other (CSV)"),
            site: "",
            steps: tr!(
                "多くの製品は CSV で書き出せます。1 行目に「name」「url」「username」「password」などの見出しがあれば読めます。",
                "Most products can export a CSV. It can be read if the first row has headings such as name, url, username and password."
            ),
        },
    ]
}

#[derive(Clone, Deserialize)]
struct ImportPreview {
    source: String,
    source_label: String,
    total: usize,
    new: usize,
    same: usize,
    update: usize,
    conflict: usize,
    passkeys: usize,
    passkeys_unsupported: bool,
    skipped: usize,
    merged: usize,
    with_totp: usize,
    samples: Vec<ImportSample>,
}

impl ImportPreview {
    /// OS の仕組みで直接受け取ったもの（ファイルではない）。
    fn direct(&self) -> bool {
        self.source == "exchange"
    }
}

/// パスワードが食い違う項目の扱い。
#[derive(Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ImportChoice {
    KeepBoth,
    UseImported,
    KeepCurrent,
}

#[derive(Clone, Deserialize)]
struct ImportSample {
    title: String,
    username: String,
    host: String,
    /// new・same・update・conflict・duplicate
    status: String,
    passkey: bool,
}

#[derive(Clone)]
enum ImportStep {
    Pick,
    Reading,
    Preview(ImportPreview),
    /// 保存した数と、直接受け取ったものか（ファイルを消す案内を出さない）。
    Done(usize, bool),
}

/// ファイルの中身を読む。
async fn read_file(file: web_sys::File) -> Result<Vec<u8>, String> {
    let buffer = wasm_bindgen_futures::JsFuture::from(file.array_buffer())
        .await
        .map_err(|_| tr!("ファイルを読めませんでした。", "Couldn't read the file.").to_string())?;
    Ok(js_sys::Uint8Array::new(&buffer).to_vec())
}

#[component]
fn Import() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let step = RwSignal::new(ImportStep::Pick);
    let chosen = RwSignal::new(None::<usize>);
    let choice = RwSignal::new(ImportChoice::KeepBoth);
    let dragging = RwSignal::new(false);
    let input = NodeRef::<leptos::html::Input>::new();

    let start = move |file: web_sys::File| {
        step.set(ImportStep::Reading);
        ctx.error.set(None);
        spawn_local(async move {
            #[derive(Serialize)]
            struct Args {
                data: Vec<u8>,
            }
            let result = match read_file(file).await {
                Ok(data) => invoke::<ImportPreview>("import_preview", &Args { data }).await,
                Err(e) => Err(e),
            };
            match result {
                Ok(preview) => {
                    choice.set(ImportChoice::KeepBoth);
                    step.set(ImportStep::Preview(preview));
                }
                Err(e) => {
                    step.set(ImportStep::Pick);
                    ctx.error.set(Some(e));
                }
            }
            // 同じファイルを選び直しても読み直せるように、選んだファイルを外す。
            if let Some(el) = input.get_untracked() {
                el.set_value("");
            }
        });
    };
    let on_pick = move |ev: leptos::ev::Event| {
        let el: web_sys::HtmlInputElement = event_target(&ev);
        if let Some(file) = el.files().and_then(|f| f.get(0)) {
            start(file);
        }
    };
    let on_drop = move |ev: leptos::ev::DragEvent| {
        ev.prevent_default();
        dragging.set(false);
        if let Some(file) = ev.data_transfer().and_then(|d| d.files()).and_then(|f| f.get(0)) {
            start(file);
        }
    };
    let cancel = move |_| {
        spawn_local(async { let _ = invoke::<()>("import_cancel", &NoArgs {}).await; });
        step.set(ImportStep::Pick);
    };
    let commit = move |_| {
        #[derive(Serialize)]
        struct Args {
            conflicts: ImportChoice,
        }
        let direct = matches!(step.get_untracked(), ImportStep::Preview(ref p) if p.direct());
        ctx.run("import_commit", Args { conflicts: choice.get_untracked() }, move |count: usize| step.set(ImportStep::Done(count, direct)));
    };
    let leave = move |_| {
        spawn_local(async { let _ = invoke::<()>("import_cancel", &NoArgs {}).await; });
        ctx.go(Screen::List)
    };
    // 直接受け取ったもの（macOS の「ほかのアプリに書き出す」）があれば、読んで確かめる画面にする。
    Effect::new(move |_| {
        if !ctx.import_waiting.get() || matches!(step.get_untracked(), ImportStep::Reading) {
            return;
        }
        step.set(ImportStep::Reading);
        ctx.error.set(None);
        spawn_local(async move {
            match invoke::<ImportPreview>("import_received", &NoArgs {}).await {
                Ok(preview) => {
                    choice.set(ImportChoice::KeepBoth);
                    step.set(ImportStep::Preview(preview));
                }
                Err(e) => {
                    step.set(ImportStep::Pick);
                    ctx.error.set(Some(e));
                }
            }
            ctx.import_waiting.set(false);
        });
    });

    view! {
        <div class="panel import">
            <div class="page-head">
                <button class="ghost" type="button" aria-label=tr!("戻る", "Back") title=tr!("戻る", "Back") on:click=leave>{icon("chev-left")}</button>
                <h1>{tr!("ほかのパスワードマネージャーから移行", "Move from another password manager")}</h1>
            </div>
            {move || match step.get() {
                ImportStep::Pick | ImportStep::Reading => {
                    let reading = matches!(step.get(), ImportStep::Reading);
                    view! {
                        <p class="hint">{tr!(
                            "いま使っている製品で書き出したファイルを選んでください。形式は自動で見分けます。",
                            "Choose the file you exported from the product you use now. The format is detected automatically."
                        )}</p>
                        {(platform().0 == "Mac").then(|| view! {
                            <div class="callout">{icon("download")}<span>{tr!(
                                "macOS 26 以降なら、ファイルなしで直接移せます（パスキーも移ります）。Apple の「パスワード」・Bitwarden・1Password・Dashlane などで「ほかのアプリに書き出す」を選び、書き出し先に NoHack を選んでください。",
                                "On macOS 26 or later you can move directly, with no file (passkeys too). In Apple Passwords, Bitwarden, 1Password, Dashlane and others, choose \"Export to another app\" and pick NoHack."
                            )}</span></div>
                        })}
                        <div class="sources">
                            {import_sources().into_iter().enumerate().map(|(i, source)| {
                                let brand = brand_icons::lookup(source.site).map(|b| Brand { path: b.path, fg: b.fg, bg: b.bg });
                                let mark = item_mark(source.name, brand, "", true);
                                view! {
                                    <button type="button" class="source" class:on=move || chosen.get() == Some(i)
                                        aria-pressed=move || (chosen.get() == Some(i)).to_string()
                                        on:click=move |_| chosen.update(|c| *c = if *c == Some(i) { None } else { Some(i) })>
                                        {mark}<span>{source.name}</span>
                                    </button>
                                }
                            }).collect_view()}
                        </div>
                        {move || chosen.get().map(|i| {
                            let source = &import_sources()[i];
                            view! { <div class="callout">{icon("info")}<span>{source.steps}</span></div> }
                        })}
                        <label class="dropzone" class:over=move || dragging.get() class:busy=reading
                            on:dragover=move |ev: leptos::ev::DragEvent| { ev.prevent_default(); dragging.set(true); }
                            on:dragleave=move |_| dragging.set(false)
                            on:drop=on_drop>
                            <input node_ref=input type="file" accept=".csv,.json,.1pux,.zip,.data,.txt" on:change=on_pick disabled=reading />
                            {if reading {
                                view! { <div class="spinner"></div><strong>{tr!("読んでいます…", "Reading…")}</strong> }.into_any()
                            } else {
                                view! {
                                    {icon("download")}
                                    <strong>{tr!("ファイルを選ぶ", "Choose a file")}</strong>
                                    <span>{tr!("ここにドラッグしても読めます（CSV・JSON・1PUX・zip）", "Or drag it here (CSV, JSON, 1PUX, zip)")}</span>
                                }.into_any()
                            }}
                        </label>
                        <p class="caption">{tr!(
                            "ファイルはこの端末の中だけで読みます。どこにも送りません。",
                            "The file is read only on this device. It isn't sent anywhere."
                        )}</p>
                    }.into_any()
                }
                ImportStep::Preview(p) => {
                    let shown = p.samples.len();
                    let more = p.total.saturating_sub(shown);
                    let shared = p.samples.iter().any(|x| x.status == "duplicate");
                    let (direct, counts) = (p.direct(), (p.new, p.update, p.conflict));
                    let changes = move |c: ImportChoice| counts.0 + counts.1 + if c == ImportChoice::KeepCurrent { 0 } else { counts.2 };
                    let heading = if p.direct() {
                        tr!("{source} から {n} 件を受け取りました", "Received {n} items from {source}", source = p.source_label.clone(), n = p.total)
                    } else {
                        tr!("{source} から {n} 件を読みました", "Read {n} items from {source}", source = p.source_label.clone(), n = p.total)
                    };
                    let stat = |n: usize, label: &'static str, class: &'static str| (n > 0).then(|| view! { <div class=class><strong>{n}</strong><span>{label}</span></div> });
                    let option = move |value: ImportChoice, title: &'static str, detail: &'static str| view! {
                        <label class="choice" class:on=move || choice.get() == value>
                            <input type="radio" name="conflicts" prop:checked=move || choice.get() == value on:change=move |_| choice.set(value) />
                            <span><strong>{title}</strong><span>{detail}</span></span>
                        </label>
                    };
                    view! {
                        <section class="card">
                            <div class="card-head"><span class="chip">{icon("check")}</span><h2>{heading}</h2></div>
                            <div class="stats">
                                {stat(p.new, tr!("新しい項目", "New"), "")}
                                {stat(p.update, tr!("足りない情報を足す", "Fill in missing info"), "")}
                                {stat(p.conflict, if shared { tr!("同じサイト・ユーザー名", "Same site and user") } else { tr!("パスワードが違う", "Different password") }, "warn")}
                                {stat(p.same, tr!("変わらない", "Unchanged"), "dim")}
                            </div>
                            {(p.passkeys > 0 || p.with_totp > 0).then(|| view! { <p class="hint">{tr!(
                                "パスキー {k} 件、確認コード（2FA）つき {t} 件を含みます。",
                                "Includes {k} passkeys and {t} items with 2FA.",
                                k = p.passkeys, t = p.with_totp
                            )}</p> })}
                            {(p.update > 0).then(|| view! { <p class="hint">{tr!(
                                "すでにある項目は、今の値を変えずに、足りない情報（2FA・メモ・パスキーなど）だけを足します。",
                                "For items you already have, only missing info (2FA, notes, passkeys, …) is added. Current values stay."
                            )}</p> })}
                            {p.passkeys_unsupported.then(|| view! { <div class="callout warn">{icon("alert")}<span>{tr!(
                                "別の端末と共有の Vault には、パスキーを保存できません。パスキーは取り込まれません。",
                                "Passkeys can't be stored in a vault shared with another device. They won't be imported."
                            )}</span></div> })}
                            {(p.skipped > 0).then(|| view! { <p class="hint">{tr!(
                                "カード・住所など、ログイン情報とメモ以外の {n} 件は取り込みません。",
                                "{n} entries that aren't logins or notes (cards, addresses, …) won't be imported.",
                                n = p.skipped
                            )}</p> })}
                            {(p.merged > 0).then(|| view! { <p class="hint">{if direct {
                                tr!("受け取った中で重なっていた {n} 件は 1 つにまとめました。", "{n} duplicates in what was received were merged.", n = p.merged)
                            } else {
                                tr!("ファイルの中で重なっていた {n} 件は 1 つにまとめました。", "{n} duplicates within the file were merged.", n = p.merged)
                            }}</p> })}
                        </section>
                        {(p.conflict > 0).then(|| view! {
                            <section class="card choices">
                                <h3>{if shared {
                                    tr!("同じサイト・ユーザー名の項目が {n} 件あります", "{n} items match one you already have", n = p.conflict)
                                } else {
                                    tr!("パスワードが違う項目が {n} 件あります", "{n} items have a different password", n = p.conflict)
                                }}</h3>
                                {option(ImportChoice::KeepBoth, tr!("両方残す", "Keep both"), tr!("取り込んだ方を、別の項目として足します。", "Adds the imported one as a separate item."))}
                                {option(ImportChoice::UseImported, tr!("取り込んだ方にする", "Use the imported one"), tr!("今の項目を書き換えます。前のパスワードはメモに残します。", "Updates the current item. The old password is kept in its notes."))}
                                {option(ImportChoice::KeepCurrent, tr!("今のままにする", "Keep the current one"), tr!("今の項目は変えません（パスキーだけは足します）。", "Leaves the current item as is (passkeys are still added)."))}
                            </section>
                        })}
                        <ul class="import-list">
                            {p.samples.into_iter().map(|s| {
                                let mark = item_mark(&s.title, brand_icons::lookup(&s.host).map(|b| Brand { path: b.path, fg: b.fg, bg: b.bg }), "", true);
                                let sub = match (s.username.is_empty(), s.host.is_empty()) {
                                    (false, false) => format!("{} · {}", s.username, s.host),
                                    (false, true) => s.username,
                                    (true, false) => s.host,
                                    (true, true) => tr!("メモ", "Note").to_string(),
                                };
                                let status = s.status.clone();
                                let dim = {
                                    let status = status.clone();
                                    move || status == "same" || ((status == "conflict" || status == "duplicate") && choice.get() == ImportChoice::KeepCurrent)
                                };
                                let pill = match status.as_str() {
                                    "update" => Some(("pill ok", tr!("情報を足す", "Fill in"))),
                                    "same" => Some(("pill", tr!("変わらない", "Unchanged"))),
                                    "conflict" => Some(("pill warn", tr!("パスワードが違う", "Different"))),
                                    "duplicate" => Some(("pill warn", tr!("すでにある", "Exists"))),
                                    _ => None,
                                };
                                view! {
                                    <li class:dim=dim>
                                        {mark}
                                        <span class="row-text"><strong>{s.title}</strong><span>{sub}</span></span>
                                        {s.passkey.then(|| view! { <span class="pill ok">{tr!("パスキー", "Passkey")}</span> })}
                                        {pill.map(|(class, label)| view! { <span class=class>{label}</span> })}
                                    </li>
                                }
                            }).collect_view()}
                            {(more > 0).then(|| view! { <li class="more">{tr!("ほか {n} 件", "and {n} more", n = more)}</li> })}
                        </ul>
                        <div class="actions">
                            <button type="button" on:click=cancel>{if direct { tr!("取りやめる", "Cancel") } else { tr!("ファイルを選び直す", "Choose another file") }}</button>
                            <button class="primary" type="button" disabled=move || changes(choice.get()) == 0 || ctx.busy.get() on:click=commit>
                                {move || {
                                    let n = changes(choice.get());
                                    if n == 0 { tr!("変わる項目はありません", "Nothing to change").to_string() } else { tr!("取り込む（{n} 件）", "Import ({n})", n = n) }
                                }}
                            </button>
                        </div>
                    }.into_any()
                }
                ImportStep::Done(n, direct) => view! {
                    <div class="done">
                        <div class="badge">{icon("check")}</div>
                        <strong>{tr!("{n} 件を取り込みました", "Imported {n} items", n = n)}</strong>
                    </div>
                    {(!direct).then(|| view! { <div class="callout warn">{icon("alert")}<span>{tr!(
                        "書き出したファイルには、パスワードがそのまま入っています。ゴミ箱からも消してください。前のパスワードマネージャーのデータは、NoHack で使えることを確かめてから消すと安心です。",
                        "The exported file contains your passwords in plain text. Delete it, and empty the trash too. Keep your old password manager's data until you've checked everything works in NoHack."
                    )}</span></div> })}
                    <button class="primary" type="button" on:click=move |_| ctx.go(Screen::List)>{tr!("一覧へ", "Go to items")}</button>
                }.into_any(),
            }}
        </div>
    }
}

#[derive(Clone, PartialEq, Deserialize)]
struct RemoteRestore {
    sas: String,
    phase: String,
}

#[derive(Clone, PartialEq, Deserialize)]
struct Split {
    code: String,
    proposal: Option<String>,
    approved: bool,
    ready: bool,
    unlocked: bool,
}

#[derive(Clone, PartialEq, Deserialize)]
struct ApproverStatus {
    /// "none" | "waiting" | "paired"
    link: String,
    sas: Option<String>,
    problem: Option<String>,
    holds_recovery: bool,
    restore: Option<RemoteRestore>,
    split: Option<Split>,
}

/// このパソコンを、ほかのパソコンの操作を承認する側として使う。カメラも QR も要らず、コードの貼り付けでつなぐ。
#[component]
fn Approver() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let status = RwSignal::new(None::<ApproverStatus>);
    let code = RwSignal::new(String::new());
    let refresh = move || {
        spawn_local(async move {
            if let Ok(found) = invoke::<ApproverStatus>("approver_status", &NoArgs {}).await {
                if status.get_untracked().as_ref() != Some(&found) {
                    status.set(Some(found));
                }
            }
        })
    };
    refresh();
    if let Ok(handle) = set_interval_with_handle(refresh, Duration::from_secs(1)) {
        on_cleanup(move || handle.clear());
    }
    let call = move |cmd: &'static str| ctx.run(cmd, NoArgs {}, move |_: ()| refresh());
    let join = move |_| {
        #[derive(Serialize)]
        struct Args {
            code: String,
        }
        ctx.run("approver_join", Args { code: code.get_untracked() }, move |_: ()| {
            code.set(String::new());
            refresh();
        })
    };
    let copy = move |text: String| {
        #[derive(Serialize)]
        struct Args {
            text: String,
        }
        ctx.run("copy_text", Args { text }, move |_: ()| ctx.notice.set(Some(tr!("コードをコピーしました。", "Code copied.").into())));
    };
    let answer = move |accept: bool| {
        #[derive(Serialize)]
        struct Args {
            accept: bool,
        }
        ctx.run("approver_split_answer", Args { accept }, move |_: ()| refresh())
    };
    let paste = move |label: &'static str| {
        view! {
            <label class="field">
                <span>{label}</span>
                <textarea rows="3" placeholder="nhq2-…" spellcheck="false" prop:value=move || code.get() on:input:target=move |ev| code.set(ev.target().value())></textarea>
            </label>
            <button class="primary" disabled=move || ctx.busy.get() || code.get().trim().is_empty() on:click=join>{tr!("つなぐ", "Connect")}</button>
        }
    };
    let signing = move |st: &ApproverStatus| {
        if let Some(RemoteRestore { sas, phase }) = st.restore.clone() {
            return view! {
                <p class="small">{tr!("復旧するパソコンの画面の 6 桁と同じか確かめてください。", "Check that these 6 digits match the computer you're restoring.")}</p>
                <p class="sas">{sas}</p>
                {match phase.as_str() {
                    "confirm" => view! {
                        <div class="inline">
                            <button disabled=move || ctx.busy.get() on:click=move |_| call("approver_restore_cancel")>{tr!("違う・やめる", "Don't match")}</button>
                            <button class="primary" disabled=move || ctx.busy.get() on:click=move |_| call("approver_restore_send")>{tr!("同じ。送る", "They match — send")}</button>
                        </div>
                    }.into_any(),
                    "sending" => view! { <p class="caption">{tr!("送っています…", "Sending…")}</p> }.into_any(),
                    _ => view! {
                        <p class="caption">{tr!("送りました。相手のパソコンで「復元する」を押してください。", "Sent. Click Restore on the other computer.")}</p>
                        <button disabled=move || ctx.busy.get() on:click=move |_| call("approver_restore_cancel")>{tr!("やめる", "Cancel")}</button>
                    }.into_any(),
                }}
            }.into_any();
        }
        match st.link.as_str() {
            "waiting" => view! {
                {st.sas.clone().map(|sas| view! {
                    <p class="small">{tr!("相手の画面の 6 桁と同じなら、相手のパソコンで「登録する」を押してください。", "If these 6 digits match, click Add on the other computer.")}</p>
                    <p class="sas">{sas}</p>
                })}
                <p class="caption">{tr!("相手のパソコンでの確認を待っています…", "Waiting for the other computer…")}</p>
                <button disabled=move || ctx.busy.get() on:click=move |_| call("approver_leave")>{tr!("やめる", "Cancel")}</button>
            }.into_any(),
            "paired" => view! {
                <div class="callout">{icon("check")}<span>{if st.holds_recovery {
                    tr!("登録済みです。要求が届くと、この画面が開きます。相手の復旧の備えも預かっています。", "Registered. This window opens when a request arrives. It also keeps the other computer's recovery data.")
                } else {
                    tr!("登録済みです。要求が届くと、この画面が開きます。", "Registered. This window opens when a request arrives.")
                }}</span></div>
                <details>
                    <summary>{tr!("新しいパソコンに復旧する・解除する", "Restore a new computer, or disconnect")}</summary>
                    <div class="stack">
                        {paste(tr!("復旧するパソコンのコード", "Code from the computer you're restoring"))}
                        <p class="hint small">{tr!("解除したら、相手のパソコンの設定でも失効してください。", "After disconnecting, also revoke this device in the other computer's settings.")}</p>
                        <button disabled=move || ctx.busy.get() on:click=move |_| call("approver_leave")>{tr!("登録を解除", "Disconnect")}</button>
                    </div>
                </details>
            }.into_any(),
            _ => view! {
                <p class="hint small">{tr!(
                    "相手のパソコンの「設定 → 別の端末による承認 → 別の端末を登録」でコードをコピーし、ここに貼り付けます。",
                    "On the other computer, open Settings → Approval on another device → Add another device, copy the code, and paste it here."
                )}</p>
                {paste(tr!("相手のパソコンのコード", "Code from the other computer"))}
            }.into_any(),
        }
    };
    let splitting = move |st: &ApproverStatus| match st.split.clone() {
        None => view! {
            <p class="hint small">{tr!(
                "相手のパソコンを「別の端末の確認で使う」で始めるときは、こちらです。鍵を 2 台で分けて持ちます。",
                "Use this if the other computer is set to \u{201c}Approve from another device\u{201d}. The key is split between the two."
            )}</p>
            <button disabled=move || ctx.busy.get() on:click=move |_| call("approver_split_start")>{tr!("このパソコンのコードを作る", "Make this computer's code")}</button>
        }.into_any(),
        Some(split) if split.ready => view! {
            <div class="callout">{icon("check")}<span>{tr!("つながっています。項目を開くたびに、この画面に確認が出ます。", "Connected. You'll be asked here each time an item is opened.")}</span></div>
            {(!split.unlocked).then(|| view! {
                <p class="hint small">{tr!("一覧を開いておくと、確認に項目の題名も出ます。", "Unlock the list to see item names in requests.")}</p>
                <button disabled=move || ctx.busy.get() on:click=move |_| call("approver_split_unlock")>{tr!("一覧を開く", "Unlock the list")}</button>
            })}
        }.into_any(),
        Some(Split { proposal: Some(fingerprint), .. }) => view! {
            <p class="hint small">{tr!("相手の画面の確認コードと同じか確かめてください。違っていたら拒否してください。", "Check that this code matches the other computer. If it doesn't, deny it.")}</p>
            <div class="share"><span>{tr!("確認コード", "Verification code")}</span><code class="fingerprint">{fingerprint}</code></div>
            <div class="inline">
                <button disabled=move || ctx.busy.get() on:click=move |_| answer(false)>{tr!("拒否", "Deny")}</button>
                <button class="primary" disabled=move || ctx.busy.get() on:click=move |_| answer(true)>{tr!("同じ。承認", "They match — approve")}</button>
            </div>
        }.into_any(),
        Some(split) => {
            let text = split.code.clone();
            view! {
                {if split.approved {
                    view! { <p class="hint small">{tr!("承認しました。相手のパソコンで「鍵を作成」を押してください。", "Approved. Click Create keys on the other computer.")}</p> }.into_any()
                } else {
                    view! {
                        <p class="hint small">{tr!("このコードを、相手のパソコンの「他の端末のコード」に貼り付けてください。", "Paste this code into the other computer's device code box.")}</p>
                        <code class="box">{split.code}</code>
                        <button class="primary" disabled=move || ctx.busy.get() on:click=move |_| copy(text.clone())>{tr!("コードをコピー", "Copy code")}</button>
                    }.into_any()
                }}
                <button disabled=move || ctx.busy.get() on:click=move |_| call("approver_split_cancel")>{tr!("やめる", "Cancel")}</button>
            }.into_any()
        }
    };
    view! {
        <div class="panel">
            <PageHead title=tr!("ほかのパソコンを承認する", "Approve for another computer") back=Screen::Loading />
            <p class="hint">{tr!(
                "別のパソコンで AI などがログインするとき、この{device}で内容を見て許可します。要求を受け取るには、NoHack を起動しておいてください。",
                "When an AI or browser signs in on another computer, you approve it on this {device}. Keep NoHack running to receive requests.",
                device = pad(platform().0)
            )}</p>
            {move || match status.get() {
                None => view! { <div class="spinner"></div> }.into_any(),
                Some(st) => view! {
                    <section class="card">
                        <div class="card-head"><span class="chip">{icon("laptop")}</span><h2>{tr!("承認する端末になる", "Become an approving device")}</h2></div>
                        {st.problem.clone().map(|problem| view! { <div class="callout warn">{icon("alert")}<span>{problem}</span></div> })}
                        {signing(&st)}
                    </section>
                    <section class="card">
                        <div class="card-head"><span class="chip">{icon("key")}</span><h2>{tr!("鍵も分けて持つ", "Hold part of the key")}</h2></div>
                        {splitting(&st)}
                    </section>
                }.into_any(),
            }}
        </div>
    }
}

/// ほかのパソコンから届いた要求の確認。許可を押すと、このパソコンでの本人確認が出る。
#[component]
fn RemoteApprove(request: RemoteRequest) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let deny = NodeRef::<leptos::html::Button>::new();
    deny.on_load(|el| {
        let _ = el.focus();
    });
    let problem = RwSignal::new(None::<String>);
    let sending = RwSignal::new(false);
    let target = StoredValue::new((request.way.clone(), request.id.clone(), request.hash.clone()));
    let answer = move |allow: bool| {
        #[derive(Serialize)]
        struct Args {
            way: String,
            id: String,
            hash: String,
            allow: bool,
        }
        if sending.get_untracked() {
            return;
        }
        sending.set(true);
        problem.set(None);
        let (way, id, hash) = target.get_value();
        spawn_local(async move {
            match invoke::<()>("approver_answer", &Args { way, id: id.clone(), hash, allow }).await {
                // 待っている間に、別の要求へ替わっていることがある。
                Ok(()) => {
                    if ctx.remote.get_untracked().is_some_and(|r| r.id == id) {
                        ctx.remote.set(None);
                    }
                }
                Err(e) => {
                    let _ = problem.try_set(Some(e));
                }
            }
            let _ = sending.try_set(false);
        });
    };
    let reveal = move |_| {
        spawn_local(async move {
            if let Err(e) = invoke::<()>("approver_split_unlock", &NoArgs {}).await {
                let _ = problem.try_set(Some(e));
            }
        })
    };
    let heading = match request.kind.as_str() {
        "agent_signup" => tr!("アカウントの作成を許可しますか？", "Allow creating an account?"),
        "agent_2fa" | "agent_2fa_replace" => tr!("2 段階認証の登録を許可しますか？", "Allow setting up 2FA?"),
        "passkey_create" => tr!("パスキーの作成を許可しますか？", "Allow creating a passkey?"),
        "agent_fill" | "fill" | "passkey_get" => tr!("ログインを許可しますか？", "Allow this sign-in?"),
        _ => tr!("この操作を許可しますか？", "Allow this action?"),
    };
    let nameless = request.way == "share" && request.title.is_empty();
    let left = RwSignal::new(request.seconds_left);
    if let Ok(handle) = set_interval_with_handle(move || left.update(|n| *n = n.saturating_sub(1)), Duration::from_secs(1)) {
        on_cleanup(move || handle.clear());
    }
    // 出た直後は「許可」を押せない（押し間違いを防ぐ）。
    let armed = RwSignal::new(false);
    set_timeout(
        move || {
            let _ = armed.try_set(true);
        },
        Duration::from_millis(700),
    );
    let on_key = move |ev: leptos::ev::KeyboardEvent| {
        if ev.key() == "Escape" {
            answer(false);
        }
    };
    let row = |label: &'static str, strong: String, note: String| {
        (!strong.is_empty()).then(|| view! {
            <div><dt>{label}</dt><dd><span class="row-text"><strong>{strong}</strong><span>{note}</span></span></dd></div>
        })
    };
    view! {
        <div class="overlay" role="alertdialog" aria-modal="true" aria-labelledby="remote-title" on:keydown=on_key>
            <div class="dialog">
                <div class="dialog-body">
                    <div class="dialog-head">
                        <span class="tag">{icon("laptop")}{tr!("別のパソコンからの依頼", "Request from another computer")}</span>
                        <span class="ring" aria-hidden="true">{icon("seal")}</span>
                        <h1 id="remote-title">{heading}</h1>
                        <p class="hint">{tr!("覚えがなければ、拒否してください。", "If you don't recognize this, deny it.")}</p>
                    </div>
                    {(!request.purpose.is_empty()).then(|| view! {
                        <figure class="purpose">
                            <figcaption>{icon("bot")}<span>{tr!("AI の説明", "AI's note")}</span><em>{tr!("AI の申告です", "Reported by the AI")}</em></figcaption>
                            <blockquote>{request.purpose.clone()}</blockquote>
                        </figure>
                    })}
                    <dl class="request remote">
                        {row(tr!("サイト", "Site"), request.origin.clone(), String::new())}
                        {row(tr!("項目", "Item"), request.title.clone(), request.username.clone())}
                        {row(tr!("内容", "Details"), request.summary.clone(), String::new())}
                        {row(tr!("依頼元", "Requested by"), request.agent.clone(), tr!("AI が名乗った名前です", "Name given by the AI").to_string())}
                    </dl>
                    {nameless.then(|| view! { <button class="link" type="button" on:click=reveal>{tr!("一覧を開いて、項目名を見る", "Unlock the list to see the item name")}</button> })}
                    <ul class="facts">
                        <li>{icon("info")}<span>{tr!("サイトと依頼元は、相手のパソコンの申告です。", "The site and requester are reported by the other computer.")}</span></li>
                    </ul>
                    {move || problem.get().map(|text| view! { <div class="callout warn" role="alert">{icon("alert")}<span>{text}</span></div> })}
                </div>
                <p class="timer">
                    {icon("clock")}
                    <span class="left" aria-live="off">{move || if sending.get() {
                        tr!("本人確認をしてください…", "Verify it's you…").to_string()
                    } else {
                        tr!("あと {n} 秒で期限が切れます", "Expires in {n}s", n = left.get())
                    }}</span>
                </p>
                <div class="inline">
                    <button node_ref=deny disabled=move || sending.get() on:click=move |_| answer(false)>{tr!("拒否", "Deny")}<kbd>"esc"</kbd></button>
                    <button class="primary" disabled=move || !armed.get() || sending.get() on:click=move |_| answer(true)>{tr!("許可", "Allow")}</button>
                </div>
            </div>
        </div>
    }
}

#[component]
fn Settings() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    ctx.refresh_cloud();
    view! {
        <div class="panel">
            <PageHead title=tr!("設定", "Settings") back=Screen::List />
            <RecoveryStrength />
            <Show when=move || !ctx.shared.get()><CustodySection /><SyncSection /></Show>
            <DevicesSection />
            <section class="card">
                <div class="card-head"><span class="chip">{icon("shield")}</span><h2>{tr!("ほかのパソコンを承認する", "Approve for another computer")}</h2></div>
                <p class="hint">{tr!(
                    "別のパソコンで AI などがログインするときの確認を、この{device}に出します。",
                    "Get approval requests here when an AI or browser signs in on another computer. This {device} decides.",
                    device = pad(platform().0)
                )}</p>
                <button type="button" on:click=move |_| ctx.go(Screen::Approver)>{tr!("開く", "Open")}</button>
            </section>
            <section class="card">
                <div class="card-head"><span class="chip">{icon("archive")}</span><h2>{tr!("ほかのパスワードマネージャーから移行", "Move from another password manager")}</h2></div>
                <p class="hint">{tr!(
                    "1Password・Bitwarden・Chrome などから書き出したファイルを、まとめて取り込めます。",
                    "Bring everything over from a file exported by 1Password, Bitwarden, Chrome and others."
                )}</p>
                <button type="button" on:click=move |_| ctx.go(Screen::Import)>{tr!("取り込む", "Import")}</button>
            </section>
            <section class="card">
                {move || {
                    let (pill_class, pill, text) = match ctx.backup.get().as_str() {
                        "ok" => ("pill ok", tr!("最新", "Up to date"), tr!("最新の状態を保存しています。", "Your latest changes are backed up.")),
                        "failed" => (
                            "pill bad",
                            tr!("失敗", "Failed"),
                            tr!("バックアップを保存できませんでした。保存先を確かめてください。", "Couldn't save the backup. Check the backup location."),
                        ),
                        _ => (
                            "pill",
                            tr!("オフ", "Off"),
                            tr!(
                                "クラウドのフォルダには保存していません。別の端末を登録していれば、暗号化したバックアップをその端末に写します。",
                                "Nothing is saved to a cloud folder. If you've added another device, an encrypted backup is copied to it."
                            ),
                        ),
                    };
                    view! {
                        <div class="card-head"><span class="chip">{icon("archive")}</span><h2>{tr!("バックアップ", "Backup")}</h2><span class=pill_class>{pill}</span></div>
                        <p class="hint">{text}</p>
                    }
                }}
            </section>
            <section class="card">
                <div class="card-head"><span class="chip">{icon("laptop")}</span><h2>{tr!("この端末", "This device")}</h2></div>
                <p class="hint">
                    {move || if ctx.shared.get() {
                        tr!("鍵を分けて持つモードです。開くには、もう 1 台の確認が必要です。", "Split-key mode. Opening needs another device.")
                    } else {
                        tr!("この端末だけで開けるモードです。", "This device opens your vault on its own.")
                    }}
                </p>
            </section>
            <UpdatesCard />
        </div>
    }
}

#[derive(Serialize)]
struct IdArgs {
    id: String,
}

/// 項目の頭文字と、題名から決まる色の番号。
/// 項目の印。サービスのロゴ → サイトのアイコン → 頭文字の箱、の順に使う。
/// CSP が inline の style を許さないので、色は SVG の属性で付ける。
fn item_mark(title: &str, brand: Option<Brand>, icon: &str, small: bool) -> AnyView {
    let size = if small { "mark-sm" } else { "" };
    if let Some(brand) = brand {
        return view! {
            <svg class=format!("brand {size}") viewBox="0 0 32 32" aria-hidden="true">
                <rect width="32" height="32" rx="9" fill=brand.bg />
                <path transform="translate(7 7) scale(0.75)" fill=brand.fg d=brand.path />
            </svg>
        }
        .into_any();
    }
    if !icon.is_empty() {
        return view! { <span class=format!("site-icon {size}") aria-hidden="true"><img src=icon.to_string() alt="" /></span> }.into_any();
    }
    let (letter, class) = avatar(title);
    view! { <span class=format!("{class} {size}") aria-hidden="true">{letter}</span> }.into_any()
}

fn avatar(title: &str) -> (String, String) {
    let letter = title.trim().chars().next().map(|c| c.to_uppercase().collect()).unwrap_or_else(|| "?".to_string());
    let hue = title.chars().fold(0u32, |acc, c| acc.wrapping_mul(31).wrapping_add(c as u32)) % 6;
    (letter, format!("avatar h{hue}"))
}

#[component]
fn List() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let custody = custody_state();
    let items = RwSignal::new(Vec::<Item>::new());
    let query = RwSignal::new(String::new());
    let loaded = RwSignal::new(false);
    ctx.run("list_items", NoArgs {}, move |list: Vec<Item>| {
        items.set(list);
        loaded.set(true);
    });
    // 項目が変わったら（他の端末からの取り込みを含む）、操作を止めずに裏で読み直す。
    Effect::new(move |previous: Option<u64>| {
        let rev = ctx.items_rev.get();
        if previous.is_some_and(|p| p != rev) {
            spawn_local(async move {
                if let Ok(list) = invoke::<Vec<Item>>("list_items", &NoArgs {}).await {
                    items.set(list);
                    loaded.set(true);
                }
            });
        }
        rev
    });
    ctx.refresh_cloud();
    let sync_alert = sync_alert();
    let update = update_status();
    let search = NodeRef::<leptos::html::Input>::new();
    search.on_load(|el| {
        let _ = el.focus();
    });

    let filtered = move || {
        let q = query.get().to_lowercase();
        items
            .get()
            .into_iter()
            .filter(|i| {
                q.is_empty()
                    || i.title.to_lowercase().contains(&q)
                    || i.username.to_lowercase().contains(&q)
                    || i.url.to_lowercase().contains(&q)
            })
            .collect::<Vec<_>>()
    };
    // ロックは、ほかの処理（クラウドのサインイン待ちなど）の最中でも、すぐ効かせる。
    let lock = move |_| {
        spawn_local(async move {
            let _ = invoke::<()>("lock", &NoArgs {}).await;
            ctx.go(Screen::Locked);
        })
    };
    let copy_code = move |id: String| {
        ctx.run("copy_totp", IdArgs { id }, move |left: u64| {
            ctx.notice.set(Some(tr!(
                "確認コードをコピーしました（あと {n} 秒有効）。30 秒後に消去します。",
                "Verification code copied (valid for {n}s more). It'll be cleared in 30 seconds.",
                n = left
            )))
        })
    };
    let add = move |_| ctx.go(Screen::Edit(None));
    let copy_password = move |id: String| {
        ctx.run("copy_password", IdArgs { id }, move |_: ()| {
            ctx.notice.set(Some(tr!("パスワードをコピーしました。30 秒後に消去します。", "Password copied. It'll be cleared in 30 seconds.").into()))
        })
    };
    // 検索して Enter で、先頭の項目のパスワードをコピーする。
    let on_enter = move |ev: leptos::ev::KeyboardEvent| {
        // かな漢字変換を確定する Enter では、コピーしない。
        if ev.is_composing() || ev.key_code() == 229 {
            return;
        }
        if ev.key() == "Enter" && !query.get_untracked().is_empty() {
            if let Some(first) = filtered().into_iter().next() {
                copy_password(first.id);
            }
        }
    };

    view! {
        <div class="list">
            <header class="bar">
                <label class="search">
                    {icon("search")}
                    <input
                        node_ref=search
                        type="search"
                        placeholder=tr!("検索", "Search")
                        aria-label=tr!("項目を検索", "Search items")
                        prop:value=move || query.get()
                        on:input:target=move |ev| query.set(ev.target().value())
                        on:keydown=on_enter
                    />
                </label>
                <button class="ghost" aria-label=tr!("今すぐロック", "Lock now") title=tr!("今すぐロック", "Lock now") on:click=lock>{icon("lock")}</button>
                <button class="ghost" aria-label=tr!("設定", "Settings") title=tr!("設定", "Settings") on:click=move |_| ctx.go(Screen::Settings)>{icon("settings")}</button>
                <button class="icon primary" aria-label=tr!("項目を追加", "Add item") title=tr!("項目を追加", "Add item") on:click=add>{icon("plus")}</button>
            </header>
            {move || {
                let q = query.get();
                if q.is_empty() {
                    return ().into_any();
                }
                filtered().into_iter().next().map(|first| {
                    view! { <p class="keyhint"><kbd>"↵"</kbd><span>{tr!("「{title}」のパスワードをコピー", "Copy password for {title}", title = first.title)}</span></p> }
                }).into_any()
            }}
            <ul class:blank=move || filtered().is_empty()>
                {move || {
                    let rows = filtered();
                    if rows.is_empty() {
                        if !loaded.get() {
                            return view! { <li class="empty"><div class="spinner"></div></li> }.into_any();
                        }
                        if items.with(Vec::is_empty) {
                            return view! {
                                <li class="empty">
                                    <div class="badge">{icon("key")}</div>
                                    <strong>{tr!("まだ項目がありません", "No items yet")}</strong>
                                    <span>{tr!("ログイン情報を追加すると、ここに並びます。", "Add a login and it'll show up here.")}</span>
                                    <button class="primary" on:click=add>{icon("plus")}<span>{tr!("最初の項目を追加", "Add your first item")}</span></button>
                                    <button type="button" on:click=move |_| ctx.go(Screen::Import)>{tr!("ほかのパスワードマネージャーから移行", "Move from another password manager")}</button>
                                </li>
                            }
                            .into_any();
                        }
                        return view! { <li class="empty plain">
                                <strong>{tr!("一致する項目がありません", "No matching items")}</strong>
                                <span>{tr!("題名・ユーザー名・URL で探せます。", "Search by title, username, or URL.")}</span>
                            </li> }.into_any();
                    }
                    rows.into_iter()
                        .map(|item| {
                            let (id, username, edit) = (item.id.clone(), item.username.clone(), item.clone());
                            let code_id = item.has_totp.then(|| item.id.clone());
                            let copy_username = move |_| {
                                #[derive(Serialize)]
                                struct Args {
                                    text: String,
                                }
                                ctx.run("copy_text", Args { text: username.clone() }, move |_: ()| {
                                    ctx.notice.set(Some(tr!("ユーザー名をコピーしました。", "Username copied.").into()))
                                })
                            };
                            let mark = item_mark(&item.title, item.brand.clone(), &item.icon, false);
                            let has_username = !item.username.is_empty();
                            view! {
                                <li>
                                    <button class="row" title=tr!("開いて編集", "Open to edit") on:click=move |_| ctx.go(Screen::Edit(Some(edit.clone())))>
                                        {mark}
                                        <span class="row-text">
                                            <strong>{item.title}</strong>
                                            <span>{if has_username { item.username } else { tr!("ユーザー名なし", "No username").to_string() }}</span>
                                        </span>
                                    </button>
                                    <button
                                        class="ghost"
                                        title=tr!("ユーザー名をコピー", "Copy username")
                                        aria-label=tr!("ユーザー名をコピー", "Copy username")
                                        disabled=!has_username
                                        on:click=copy_username
                                    >
                                        {icon("user")}
                                    </button>
                                    {code_id.map(|code_id| view! {
                                        <button class="ghost" title=tr!("確認コードをコピー", "Copy verification code") aria-label=tr!("確認コードをコピー", "Copy verification code") on:click=move |_| copy_code(code_id.clone())>
                                            {icon("clock")}
                                        </button>
                                    })}
                                    <button class="ghost" title=tr!("パスワードをコピー", "Copy password") aria-label=tr!("パスワードをコピー", "Copy password") on:click=move |_| copy_password(id.clone())>
                                        {icon("key")}
                                    </button>
                                </li>
                            }
                        })
                        .collect_view()
                        .into_any()
                }}
            </ul>
            {move || sync_alert.get().map(|text| view! {
                <button class="nudge option slim warn" on:click=move |_| ctx.go(Screen::Settings)>
                    {icon("alert")}
                    <span class="option-text"><strong>{text}</strong></span>
                    {icon("chev-right")}
                </button>
            })}
            {move || {
                let s = update.get();
                let version = s.available.clone().filter(|_| s.phase != "disabled")?;
                let busy = s.phase == "downloading";
                Some(view! {
                    <button class="nudge option slim" disabled=busy on:click=move |_| install_update(update)>
                        {icon("download")}
                        <span class="option-text"><strong>{if busy {
                            tr!("更新しています…", "Updating…").to_string()
                        } else {
                            tr!("新しい版 {v} に更新する", "Update to version {v}", v = version)
                        }}</strong></span>
                        {icon("chev-right")}
                    </button>
                })
            }}
            {move || {
                if ctx.shared.get() {
                    return None;
                }
                let recovery = ctx.cloud.get()?.recovery;
                match recovery.state.as_str() {
                    "incomplete" => {
                        let missing = recovery.missing.clone();
                        let detail = match missing.as_str() {
                            "phone" => tr!("スマートフォンか別のパソコンを登録してください", "Add your phone or another computer").to_string(),
                            "cloud" => tr!("{name} に接続してください", "Connect your {name}", name = recovery.missing_name),
                            _ => tr!("押すと、復旧の準備をやり直します", "Click to set up recovery again").to_string(),
                        };
                        Some(view! {
                            <button class="nudge option slim warn" disabled=move || ctx.busy.get() on:click=move |_| match missing.as_str() {
                                "phone" => ctx.go(Screen::PhoneSetup),
                                "cloud" => ctx.go(Screen::Settings),
                                _ => ctx.run("refresh_recovery", NoArgs {}, move |info: RecoveryInfo| ctx.show_recovery(info)),
                            }>
                                {icon("alert")}
                                <span class="option-text">
                                    <strong>{tr!("復旧の備えがまだです", "Recovery isn't set up yet")}</strong>
                                    <span>{detail}</span>
                                </span>
                                {icon("chev-right")}
                            </button>
                        }.into_any())
                    }
                    "waiting_for_phone" => Some(view! {
                        <div class="nudge callout">
                            {icon("phone")}
                            <span>{tr!(
                                "登録した端末で NoHack を開いてください（復旧の準備を仕上げます）",
                                "Open NoHack on your registered device (it finishes setting up recovery)"
                            )}</span>
                        </div>
                    }.into_any()),
                    _ => None,
                }
            }}
            <RecoveryRequests status=custody />
            {move || (can_strengthen(ctx) && recovery_state(ctx) == "ready").then(|| view! {
                <button class="nudge option slim" on:click=move |_| ctx.go(Screen::Settings)>
                    {icon("shield")}
                    <span class="option-text"><strong>{tr!("復旧の守りを強くできます", "Strengthen your recovery protection")}</strong></span>
                    {icon("chev-right")}
                </button>
            })}
            {move || ctx.cloud.get().is_some_and(|c| c.overexposed).then(|| view! {
                <button class="nudge option slim" disabled=move || ctx.busy.get() on:click=move |_| {
                    ctx.run("refresh_recovery", NoArgs {}, move |info: RecoveryInfo| {
                        ctx.show_recovery(info);
                        ctx.refresh_cloud();
                    })
                }>
                    {icon("shield")}
                    <span class="option-text">
                        <strong>{tr!("復旧断片の預け方を新しくする", "Update how your recovery shares are stored")}</strong>
                        <span>{tr!(
                            "いまは 1 社のアカウントに 2 個あります。そこには 1 個だけを残します。",
                            "One account holds two shares now. This leaves just one there."
                        )}</span>
                    </span>
                    {icon("chev-right")}
                </button>
            })}
            {move || {
                let count = ctx.cloud.get().map_or(0, |c| c.damaged);
                (count > 0).then(|| {
                    let asked = RwSignal::new(false);
                    view! {
                        <div class="callout warn">
                            {icon("alert")}
                            <span>{tr!(
                                "{n} 件の項目を読めませんでした（データが壊れています）。ほかの項目は使えます。",
                                "{n} item(s) couldn't be read (the data is damaged). Your other items work.",
                                n = count
                            )}</span>
                            <button type="button" on:click=move |_| {
                                if !asked.get_untracked() {
                                    asked.set(true);
                                    return;
                                }
                                ctx.run("delete_damaged", NoArgs {}, move |_: ()| ctx.refresh_cloud())
                            }>
                                {move || if asked.get() { tr!("もう一度押すと削除", "Click again to delete") } else { tr!("削除", "Delete") }}
                            </button>
                        </div>
                    }
                })
            }}
            {move || (ctx.backup.get() == "failed").then(|| view! {
                <div class="callout error">{icon("alert")}<span>{tr!("バックアップを保存できませんでした。設定で確かめてください。", "Couldn't save the backup. Check Settings.")}</span></div>
            })}
        </div>
    }
}

/// 項目の、置き換えられた以前の値。
#[derive(Clone, PartialEq, Deserialize)]
struct PastValue {
    field: String,
    value: String,
    at: u64,
}

/// 以前の値 1 つ。値は、押すまで見せない。
#[component]
fn PastRow(past: PastValue) -> impl IntoView {
    let show = RwSignal::new(false);
    let label = match past.field.as_str() {
        "password" => tr!("パスワード", "Password"),
        "totp" => tr!("2 段階認証のセットアップキー", "Two-factor setup key"),
        "notes" => tr!("メモ", "Notes"),
        _ => tr!("ユーザー名", "Username"),
    };
    let date = js_sys::Date::new(&((past.at * 1000) as f64).into()).to_locale_string("default", &wasm_bindgen::JsValue::UNDEFINED);
    let value = past.value;
    view! {
        <div class="past">
            <small class="muted">{label}{" · "}{String::from(date)}</small>
            <div class="inline">
                <code>{move || if show.get() { value.clone() } else { "••••••••".to_owned() }}</code>
                <button class="link" type="button" on:click=move |_| show.update(|s| *s = !*s)>{move || if show.get() { tr!("隠す", "Hide") } else { tr!("表示", "Show") }}</button>
            </div>
        </div>
    }
}

#[component]
fn Edit(item: Option<Item>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let id = item.as_ref().map(|i| i.id.clone());
    let field = |f: fn(&Item) -> &String| RwSignal::new(item.as_ref().map(f).cloned().unwrap_or_default());
    let title = field(|i| &i.title);
    let username = field(|i| &i.username);
    let url = field(|i| &i.url);
    let password = RwSignal::new(String::new());
    let notes = RwSignal::new(String::new());
    // 確認コード（2FA）のセットアップキー。既存の値は読み込まない（空なら今の設定のまま）。
    let totp = RwSignal::new(String::new());
    let show = RwSignal::new(false);
    let confirm_delete = RwSignal::new(false);

    let has_totp = item.as_ref().is_some_and(|i| i.has_totp);
    // 既存の項目は、編集画面を開いたときにだけ秘密を読み込む。
    // 読み込めるまでは保存させない（空のパスワードとメモで、上書きしてしまわないように）。
    let loaded = RwSignal::new(id.is_none());
    let load_failed = RwSignal::new(false);
    let load_id = id.clone();
    let load = move || {
        let Some(id) = load_id.clone() else { return };
        load_failed.set(false);
        spawn_local(async move {
            match invoke::<(String, String)>("reveal_item", &IdArgs { id }).await {
                Ok((p, n)) => {
                    password.set(p);
                    notes.set(n);
                    loaded.set(true);
                }
                Err(e) => {
                    load_failed.set(true);
                    ctx.fail(e);
                }
            }
        })
    };
    load();
    // 置き換えられた以前の値。開いたときにだけ読み込む。
    let past = RwSignal::new(None::<Vec<PastValue>>);
    let past_id = id.clone();
    let load_past = move |_| {
        let Some(id) = past_id.clone() else { return };
        match past.get_untracked() {
            Some(_) => past.set(None),
            None => ctx.run("item_history", IdArgs { id }, move |found: Vec<PastValue>| past.set(Some(found))),
        }
    };
    // 削除の確認を出した時刻（ミリ秒）。二度押しの誤操作で消さないために使う。
    let armed_at = StoredValue::new(0f64);

    let generate = move |_| {
        #[derive(Serialize)]
        struct Args {
            length: usize,
        }
        ctx.run("generate_password", Args { length: 20 }, move |p: String| {
            password.set(p);
            show.set(true);
        });
    };

    let save_id = id.clone();
    let submit = move |ev: SubmitEvent| {
        ev.prevent_default();
        if !loaded.get_untracked() {
            return;
        }
        #[derive(Serialize)]
        struct Form {
            title: String,
            username: String,
            url: String,
            password: String,
            notes: String,
            totp: String,
        }
        #[derive(Serialize)]
        struct Args {
            id: Option<String>,
            form: Form,
        }
        let args = Args {
            id: save_id.clone(),
            form: Form {
                title: title.get_untracked(),
                username: username.get_untracked(),
                url: url.get_untracked(),
                password: password.get_untracked(),
                notes: notes.get_untracked(),
                totp: totp.get_untracked(),
            },
        };
        ctx.run("save_item", args, move |_: ()| ctx.go(Screen::List));
    };

    let delete_id = id.clone();
    let delete = move |_| {
        let Some(id) = delete_id.clone() else { return };
        let now = js_sys::Date::now();
        if !confirm_delete.get_untracked() {
            confirm_delete.set(true);
            armed_at.set_value(now);
            // 押されないままなら、確認を引っ込める。
            set_timeout(
                move || {
                    if js_sys::Date::now() - armed_at.get_value() >= 5000.0 {
                        let _ = confirm_delete.try_set(false);
                    }
                },
                Duration::from_secs(5),
            );
            return;
        }
        // ダブルクリックの 2 回目では消さない。
        if now - armed_at.get_value() < 600.0 {
            return;
        }
        ctx.run("delete_item", IdArgs { id }, move |_: ()| ctx.go(Screen::List));
    };
    let is_existing = id.is_some();

    view! {
        <form class="panel" on:submit=submit>
            <PageHead title=if is_existing { tr!("項目を編集", "Edit item") } else { tr!("項目を追加", "Add item") } back=Screen::List />
            <Field label=tr!("題名", "Title") value=title focus=!is_existing />
            <Field label=tr!("ユーザー名", "Username") value=username />
            <Field label="URL" value=url placeholder="https://" />
            {
                let load = load.clone();
                move || {
                    let load = load.clone();
                    load_failed.get().then(|| view! {
                        <div class="callout error">
                            {icon("alert")}
                            <span>{tr!("パスワードとメモを読み込めませんでした。読み込めるまで保存できません。", "Couldn't load the password and notes. You can't save until they load.")}</span>
                            <button type="button" on:click=move |_| load()>{tr!("もう一度", "Retry")}</button>
                        </div>
                    })
                }
            }
            <div class="field">
                <label for="item-password">{tr!("パスワード", "Password")}</label>
                <div class="input-group">
                    <input
                        id="item-password"
                        type=move || if show.get() { "text" } else { "password" }
                        autocomplete="off"
                        spellcheck="false"
                        autocapitalize="off"
                        disabled=move || !loaded.get()
                        placeholder=move || if loaded.get() { "" } else { tr!("読み込んでいます…", "Loading…") }
                        prop:value=move || password.get()
                        on:input:target=move |ev| password.set(ev.target().value())
                    />
                    <button
                        class="ghost"
                        type="button"
                        aria-pressed=move || show.get().to_string()
                        aria-label=tr!("パスワードを表示", "Show password")
                        title=move || if show.get() { tr!("隠す", "Hide") } else { tr!("表示", "Show") }
                        on:click=move |_| show.update(|s| *s = !*s)
                    >
                        {move || if show.get() { icon("eye-off").into_any() } else { icon("eye").into_any() }}
                    </button>
                    <button class="ghost" type="button" aria-label=tr!("パスワードを生成", "Generate password") title=tr!("パスワードを生成", "Generate password") on:click=generate>
                        {icon("refresh")}
                    </button>
                </div>
            </div>
            <label class="field">
                <span>{tr!("2 段階認証のセットアップキー", "Two-factor setup key")}</span>
                <input
                    type="password"
                    autocomplete="off"
                    spellcheck="false"
                    placeholder=move || if has_totp {
                        tr!("設定済み（変えるときだけ入力）", "Already set (type only to change it)")
                    } else if is_existing {
                        tr!("セットアップキー、または otpauth://（未設定）", "Setup key or otpauth:// (not set)")
                    } else {
                        tr!("セットアップキー、または otpauth://", "Setup key or otpauth://")
                    }
                    prop:value=move || totp.get()
                    on:input:target=move |ev| totp.set(ev.target().value())
                />
            </label>
            <label class="field">
                <span>{tr!("メモ", "Notes")}</span>
                <textarea
                    rows="3"
                    disabled=move || !loaded.get()
                    prop:value=move || notes.get()
                    on:input:target=move |ev| notes.set(ev.target().value())
                ></textarea>
            </label>
            {is_existing.then(|| view! {
                <button class="link" type="button" disabled=move || ctx.busy.get() on:click=load_past>
                    {move || if past.get().is_some() { tr!("以前の値を閉じる", "Hide previous values") } else { tr!("以前の値を見る", "Previous values") }}
                </button>
                {move || past.get().map(|found| if found.is_empty() {
                    view! { <p class="hint small">{tr!("以前の値はありません。", "No previous values.")}</p> }.into_any()
                } else {
                    found.into_iter().map(|p| view! { <PastRow past=p /> }).collect_view().into_any()
                })}
            })}
            <div class="actions">
                <Show when=move || is_existing>
                    <button class="danger" class:armed=move || confirm_delete.get() type="button" on:click=delete.clone()>
                        {move || if confirm_delete.get() { tr!("もう一度押すと削除", "Click again to delete") } else { tr!("削除", "Delete") }}
                    </button>
                </Show>
                <span class="grow"></span>
                <button type="button" on:click=move |_| ctx.go(Screen::List)>{tr!("キャンセル", "Cancel")}</button>
                <button class="primary" type="submit" disabled=move || ctx.busy.get() || !loaded.get()>{tr!("保存", "Save")}</button>
            </div>
        </form>
    }
}

/// AI エージェントのログインで届いている確認コードを、利用者が入力する。
/// 入力したコードは、窓口に 1 回だけ渡り、この画面にも保存にも残らない。
/// 遠隔の画面共有でも、Mac の前で入力しても同じ。ブラウザで直接入力するなら「ブラウザで入力する」を押す。
#[component]
fn EnterCode(request: CodeRequest) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let id = request.id;
    let value = RwSignal::new(String::new());
    let send = move |code: Option<String>| {
        #[derive(Serialize)]
        struct Args {
            id: u64,
            code: Option<String>,
        }
        value.set(String::new());
        ctx.code_request.set(None);
        spawn_local(async move {
            if let Err(e) = invoke::<bool>("answer_code", &Args { id, code }).await {
                ctx.fail(e);
            }
        });
    };
    let submit = move || {
        if let Some(code) = clean_code(&value.get_untracked()) {
            send(Some(code));
        }
    };
    let on_key = move |ev: leptos::ev::KeyboardEvent| match ev.key().as_str() {
        "Escape" => send(None),
        "Enter" => submit(),
        _ => {}
    };
    let valid = move || clean_code(&value.get()).is_some();
    let agent = request.agent.clone();
    let has_agent = !agent.is_empty();
    let purpose = request.purpose.clone();
    let has_purpose = has_agent && !purpose.is_empty();
    let site = if request.site.is_empty() { request.origin.clone() } else { request.site.clone() };
    let username = if request.username.is_empty() { tr!("ユーザー名なし", "No username").to_string() } else { request.username.clone() };
    view! {
        <div class="overlay" role="dialog" aria-modal="true" aria-labelledby="code-title" on:keydown=on_key>
            <div class="dialog">
                <div class="dialog-body">
                    <div class="dialog-head">
                        <span class="tag ai">{icon("bot")}{tr!("AI エージェントからの依頼", "Request from an AI agent")}</span>
                        <h1 id="code-title">{tr!("確認コードを入力してください", "Enter the one-time code")}</h1>
                        <p class="hint">{tr!("SMS やメールに届いたコードを入れてください。このコードは 1 回だけ使い、保存しません。", "Enter the code from the SMS or email. It is used once and not stored.")}</p>
                    </div>
                    <Show when=move || has_purpose>
                        <figure class="purpose">
                            <figcaption>{icon("bot")}<span>{tr!("AI の説明", "AI's note")}</span><em>{tr!("AI の申告です", "Reported by the AI")}</em></figcaption>
                            <blockquote>{purpose.clone()}</blockquote>
                        </figure>
                    </Show>
                    <dl class="request">
                        <div>
                            <dt>{tr!("サイト", "Site")}</dt>
                            <dd><span class="row-text"><strong>{site}</strong></span></dd>
                        </div>
                        <div>
                            <dt>{tr!("項目", "Item")}</dt>
                            <dd><span class="row-text"><strong>{request.title}</strong><span>{username}</span></span></dd>
                        </div>
                        <Show when=move || has_agent>
                            <div>
                                <dt>{tr!("依頼元", "Requested by")}</dt>
                                <dd>
                                    <span class="chip">{icon("bot")}</span>
                                    <span class="row-text"><strong>{agent.clone()}</strong><span>{tr!("AI が名乗った名前です", "Name given by the AI")}</span></span>
                                </dd>
                            </div>
                        </Show>
                    </dl>
                    <label class="field">
                        <span>{tr!("確認コード", "One-time code")}</span>
                        <input
                            type="text"
                            inputmode="text"
                            autocomplete="one-time-code"
                            autocapitalize="off"
                            spellcheck="false"
                            maxlength="12"
                            autofocus=true
                            prop:value=move || value.get()
                            on:input=move |ev| value.set(event_target_value(&ev))
                        />
                    </label>
                </div>
                <p class="timer">
                    {icon("clock")}
                    <span>{tr!("2 分以内に入力してください。過ぎると、ブラウザで入力する形になります。", "Enter it within 2 minutes. After that, enter it in the browser.")}</span>
                </p>
                <div class="inline">
                    <button on:click=move |_| send(None)>{tr!("ブラウザで入力する", "Enter in browser")}</button>
                    <button class="primary" disabled=move || !valid() on:click=move |_| submit()>{tr!("入力する", "Submit")}</button>
                </div>
            </div>
        </div>
    }
}

/// ブラウザ拡張への入力の確認。開いている画面の上に重ねて出す。
#[component]
fn Approve(approval: Approval) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let id = approval.id;
    let deny = NodeRef::<leptos::html::Button>::new();
    // 誤って許可しないよう、最初の選択は「拒否」にしておく。
    deny.on_load(|el| {
        let _ = el.focus();
    });
    let answer = move |allow: bool| {
        #[derive(Serialize)]
        struct Args {
            id: u64,
            allow: bool,
        }
        ctx.approval.set(None);
        spawn_local(async move {
            if let Err(e) = invoke::<()>("answer_approval", &Args { id, allow }).await {
                ctx.fail(e);
            }
        });
    };
    let from_agent = !approval.agent.is_empty();
    let purpose = approval.purpose.clone();
    let has_purpose = from_agent && !purpose.is_empty();
    let kind = approval.kind.as_str();
    // 見出しにはサイト名を入れる（「github.com に / ログインしようとしています」、英語は「Sign in to / github.com?」）。
    // 日本語はサイト名・助詞・述語の順、英語は述語・サイト名の順に並べる。
    let (particle, heading, lead, label, go) = match (kind, from_agent) {
        ("passkey_create", false) => ("の", "パスキーを作りますか？", "Create a passkey for", tr!("パスキー", "Passkey"), tr!("許可して作成", "Allow and create")),
        ("passkey_create", true) => ("の", "パスキーを作ろうとしています", "Create a passkey for", tr!("パスキー", "Passkey"), tr!("許可して作成", "Allow and create")),
        ("passkey_get", false) => ("に", "パスキーでログインしますか？", "Sign in with a passkey to", tr!("パスキー", "Passkey"), tr!("許可してログイン", "Allow and sign in")),
        ("passkey_get", true) => ("に", "パスキーでログインしようとしています", "Sign in with a passkey to", tr!("パスキー", "Passkey"), tr!("許可してログイン", "Allow and sign in")),
        ("agent_fill", _) => ("に", "ログインしようとしています", "Sign in to", tr!("項目", "Item"), tr!("許可してログイン", "Allow and sign in")),
        ("agent_signup", _) => ("に", "アカウントを作ろうとしています", "Create an account on", tr!("新しい項目", "New item"), tr!("許可して登録", "Allow and sign up")),
        ("agent_2fa" | "agent_2fa_replace", _) => ("の", "2 段階認証を登録しようとしています", "Set up 2FA on", tr!("保存先の項目", "Saved in"), tr!("許可して登録", "Allow and set up")),
        _ => ("に", "入力しますか？", "Fill in your login on", tr!("項目", "Item"), tr!("許可して入力", "Allow and fill")),
    };
    // 守られていること・確かめることを、短い行で並べる。
    let facts: Vec<(&'static str, &'static str)> = match (kind, from_agent) {
        ("agent_fill", _) => vec![
            ("shield", tr!("パスワードは AI に渡さず、NoHack が入力します。", "NoHack fills in your password. The AI never sees it.")),
            ("clock", tr!("許可は、このログインの間（3 分以内）だけです。", "Approval covers this sign-in only (up to 3 minutes).")),
        ],
        ("agent_signup", _) => vec![
            ("shield", tr!("パスワードは NoHack が作って保存し、入力します。AI には渡しません。", "NoHack makes, saves and fills in the password. It isn't given to the AI.")),
            ("info", tr!("許可すると、このユーザー名で登録を送信します。", "Allowing this submits the sign-up form with this username.")),
        ],
        ("agent_2fa", _) => vec![
            ("shield", tr!("設定画面のキーをこの項目に保存し、確認コードを入力します。", "Saves the key shown on the page to this item, then fills in a code.")),
            ("info", tr!("許可すると、次のログインから確認コードが必要になります。", "Once set up, signing in will also need a code.")),
        ],
        ("agent_2fa_replace", _) => vec![
            ("alert", tr!("この項目には、すでに 2 段階認証の設定があります。新しいものに置き換えます。", "This item already has a 2FA setup. It will be replaced.")),
            ("info", tr!("前の設定は、項目のメモに残します。", "The old setup is kept in the item's notes.")),
        ],
        (_, true) => vec![("shield", tr!("秘密鍵は、ブラウザにも AI にも渡しません。", "Your private key never goes to the browser or the AI."))],
        _ => vec![("info", tr!("ブラウザで自分が選んだ操作か、確かめてください。", "Make sure you started this in your browser."))],
    };
    let reminder = tr!("覚えがなければ、拒否してください。", "If you don't recognize this, deny it.");
    let agent = approval.agent.clone();
    // サイトは、https かどうかと、ホスト名を分けて見せる。
    let (scheme, host) = match approval.origin.split_once("://") {
        Some((scheme, host)) => (format!("{scheme}://"), host.to_string()),
        None => (String::new(), approval.origin.clone()),
    };
    let secure = scheme == "https://";
    let title_host = if approval.site.is_empty() { host.clone() } else { approval.site.clone() };
    // ホスト名を「サブドメイン」と「登録ドメイン（明るく、途中で折らない）」と「ポートなど」に分ける。
    let (sub, site_part, rest) = {
        let name_end = host.find([':', '/', '?', '#']).unwrap_or(host.len());
        let (name, rest) = host.split_at(name_end);
        let site = approval.site.to_ascii_lowercase();
        if !site.is_empty() && name.len() > site.len() && name.to_ascii_lowercase().ends_with(&site) {
            let cut = name.len() - site.len();
            (name[..cut].to_string(), name[cut..].to_string(), rest.to_string())
        } else {
            (String::new(), name.to_string(), rest.to_string())
        }
    };
    let brand = brand_icons::lookup(&approval.origin).map(|b| Brand { path: b.path, fg: b.fg, bg: b.bg });
    let mark = item_mark(&approval.title, brand, "", true);
    let username = if approval.username.is_empty() { tr!("ユーザー名なし", "No username").to_string() } else { approval.username.clone() };
    // 残りの秒数。長さはアプリの側が決め、自動で拒否する時刻を渡してくる。
    let deadline = approval.deadline as f64;
    let remaining = move || ((deadline - js_sys::Date::now()) / 1000.0).ceil().max(0.0) as u32;
    let left = RwSignal::new(remaining());
    let whole = left.get_untracked().max(1);
    if let Ok(handle) = set_interval_with_handle(move || left.set(remaining()), Duration::from_secs(1)) {
        on_cleanup(move || handle.clear());
    }
    let on_key = move |ev: leptos::ev::KeyboardEvent| {
        if ev.key() == "Escape" {
            answer(false);
        }
    };
    // 出た直後は「許可」を押せない。別の場所を押そうとした手が、ちょうど出てきた確認に当たるのを防ぐ。
    let armed = RwSignal::new(false);
    set_timeout(
        move || {
            let _ = armed.try_set(true);
        },
        Duration::from_millis(700),
    );
    view! {
        <div class="overlay" role="alertdialog" aria-modal="true" aria-labelledby="approve-title" on:keydown=on_key>
            <div class="dialog">
                <div class="dialog-body">
                <div class="dialog-head">
                    {if from_agent {
                        view! { <span class="tag ai">{icon("bot")}{tr!("AI エージェントからの依頼", "Request from an AI agent")}</span> }.into_any()
                    } else {
                        view! { <span class="tag">{icon("globe")}{tr!("ブラウザからの確認", "Request from your browser")}</span> }.into_any()
                    }}
                    <span class="ring" aria-hidden="true">{icon("seal")}</span>
                    {if i18n::is_ja() {
                        view! { <h1 id="approve-title"><span class="title-host">{title_host}</span>" "{particle}<br />{heading}</h1> }.into_any()
                    } else {
                        view! { <h1 id="approve-title">{lead}<br /><span class="title-host">{title_host}</span>"?"</h1> }.into_any()
                    }}
                    <p class="hint">{reminder}</p>
                </div>
                <Show when=move || has_purpose>
                    <figure class="purpose">
                        <figcaption>{icon("bot")}<span>{tr!("AI の説明", "AI's note")}</span><em>{tr!("AI の申告です", "Reported by the AI")}</em></figcaption>
                        <blockquote>{purpose.clone()}</blockquote>
                    </figure>
                </Show>
                <dl class="request">
                    <div>
                        <dt>{tr!("サイト", "Site")}</dt>
                        <dd class="origin" title=approval.origin.clone()>
                            <span class="lockmark" class:plain=!secure>{icon(if secure { "lock" } else { "alert" })}</span>
                            <span class="row-text">
                                <span class="host"><span class="scheme">{scheme}</span><span class="sub">{sub}</span><wbr /><span class="site">{site_part}</span><span class="scheme">{rest}</span></span>
                                <Show when=move || !secure><span class="insecure">{tr!("通信が暗号化されていません", "Connection isn't encrypted")}</span></Show>
                            </span>
                        </dd>
                    </div>
                    <div>
                        <dt>{label}</dt>
                        <dd>
                            {mark}
                            <span class="row-text"><strong>{approval.title}</strong><span>{username}</span></span>
                        </dd>
                    </div>
                    <Show when=move || from_agent>
                        <div>
                            <dt>{tr!("依頼元", "Requested by")}</dt>
                            <dd>
                                <span class="chip">{icon("bot")}</span>
                                <span class="row-text"><strong>{agent.clone()}</strong><span>{tr!("AI が名乗った名前です", "Name given by the AI")}</span></span>
                            </dd>
                        </div>
                    </Show>
                </dl>
                <ul class="facts">
                    {facts.into_iter().map(|(glyph, text)| view! { <li>{icon(glyph)}<span>{text}</span></li> }).collect_view()}
                </ul>
                </div>
                <p class="timer">
                    {icon("clock")}
                    <span class="left" aria-live="off">{move || tr!("あと {n} 秒で自動的に拒否", "Auto-deny in {n}s", n = left.get())}</span>
                </p>
                <div class="countdown" aria-hidden="true"><i style:transform=move || format!("scaleX({:.3})", f64::from(left.get()) / f64::from(whole))></i></div>
                <div class="inline">
                    <button node_ref=deny on:click=move |_| answer(false)>{tr!("拒否", "Deny")}<kbd>"esc"</kbd></button>
                    <button class="primary" disabled=move || !armed.get() on:click=move |_| answer(true)>{go}</button>
                </div>
            </div>
        </div>
    }
}

#[component]
fn App() -> impl IntoView {
    let ctx = Ctx {
        screen: RwSignal::new(Screen::Loading),
        error: RwSignal::new(None),
        notice: RwSignal::new(None),
        busy: RwSignal::new(false),
        approval: RwSignal::new(None),
        code_request: RwSignal::new(None),
        remote: RwSignal::new(None),
        pairing: RwSignal::new(None),
        shared: RwSignal::new(false),
        backup: RwSignal::new(String::new()),
        backup_found: RwSignal::new(false),
        cloud: RwSignal::new(None),
        unlock_wanted: RwSignal::new(None),
        items_rev: RwSignal::new(0),
        import_waiting: RwSignal::new(false),
    };
    provide_context(ctx);

    // 起動時の振り分けと、自動ロック・メニューからのロックの検出。
    let refresh = move || {
        spawn_local(async move {
            match invoke::<Status>("status", &NoArgs {}).await {
                Ok(status) => {
                    if ctx.approval.get_untracked() != status.approval {
                        ctx.approval.set(status.approval);
                    }
                    if ctx.code_request.get_untracked() != status.code_request {
                        ctx.code_request.set(status.code_request);
                    }
                    let remote = status.remote.into_iter().next();
                    let unchanged = match (&ctx.remote.get_untracked(), &remote) {
                        (Some(shown), Some(now)) => shown.same(now),
                        (None, None) => true,
                        _ => false,
                    };
                    if !unchanged {
                        ctx.remote.set(remote);
                    }
                    if ctx.pairing.get_untracked() != status.pairing {
                        ctx.pairing.set(status.pairing);
                    }
                    ctx.shared.set(status.mode == "shared");
                    if ctx.backup.get_untracked() != status.backup {
                        ctx.backup.set(status.backup.clone());
                    }
                    ctx.backup_found.set(status.backup_found);
                    if ctx.unlock_wanted.get_untracked() != status.unlock_wanted {
                        ctx.unlock_wanted.set(status.unlock_wanted.clone());
                    }
                    if ctx.items_rev.get_untracked() != status.items_rev {
                        ctx.items_rev.set(status.items_rev);
                    }
                    if ctx.import_waiting.get_untracked() != status.import_waiting {
                        ctx.import_waiting.set(status.import_waiting);
                    }
                    // 直接受け取ったものは、解錠されていれば移行の画面で確かめてもらう（施錠中は解錠のあと）。
                    if status.import_waiting && status.unlocked && ctx.approval.get_untracked().is_none() && ctx.screen.get_untracked() != Screen::Import {
                        ctx.go(Screen::Import);
                    }
                    let home = || match (status.mode.as_str(), status.unlocked) {
                        ("none", _) => Screen::Setup,
                        ("pairing", _) => Screen::Pairing,
                        (_, false) => Screen::Locked,
                        (_, true) => Screen::List,
                    };
                    match (ctx.screen.get_untracked(), status.mode.as_str()) {
                        (Screen::Loading, _) => ctx.go(home()),
                        // 他の端末で鍵が作られたら、待っていた端末も先へ進む。
                        (Screen::Pairing, "shared") | (Screen::Pairing, "none") => ctx.go(home()),
                        (Screen::Setup, "pairing") => ctx.go(Screen::Pairing),
                        (Screen::List | Screen::Edit(_) | Screen::Settings | Screen::PhoneSetup, _) if !status.unlocked => ctx.go(Screen::Locked),
                        // 無人で動かす端末は、起動の少しあとに一覧が開く。ロックの画面から先へ進める。
                        (Screen::Locked, "shared") if status.unlocked => ctx.go(Screen::List),
                        _ => {}
                    }
                }
                Err(e) => ctx.error.set(Some(e)),
            }
        })
    };
    refresh();
    set_interval(refresh, Duration::from_secs(1));
    // スマートフォンが復旧断片を受け取るのを待っている間は、受け取ったらすぐ知らせを消せるように、ときどき確かめる。
    set_interval(
        move || {
            if !ctx.cloud.get_untracked().is_some_and(|c| c.recovery.state == "waiting_for_phone") {
                return;
            }
            spawn_local(async move {
                if invoke::<String>("recovery_state", &NoArgs {}).await.is_ok_and(|now| now != "waiting_for_phone") {
                    ctx.refresh_cloud();
                }
            });
        },
        Duration::from_secs(3),
    );

    // 通知は、読める長さの間だけ出して自動で消す。
    Effect::new(move |_| {
        if let Some(message) = ctx.notice.get() {
            let seconds = (3 + message.chars().count() / 12).min(14) as u64;
            set_timeout(
                move || {
                    if ctx.notice.get_untracked().as_deref() == Some(message.as_str()) {
                        ctx.notice.set(None);
                    }
                },
                Duration::from_secs(seconds),
            );
        }
    });
    // 失敗の知らせも、読める長さのあとで消す（操作の邪魔になり続けないように）。
    Effect::new(move |_| {
        if let Some(message) = ctx.error.get() {
            let seconds = (6 + message.chars().count() / 10).min(20) as u64;
            set_timeout(
                move || {
                    if ctx.error.get_untracked().as_deref() == Some(message.as_str()) {
                        ctx.error.set(None);
                    }
                },
                Duration::from_secs(seconds),
            );
        }
    });
    // 画面を操作している間は、自動ロックしない（入力の途中で閉じて、書きかけを失わないように）。
    // アプリには、ときどき知らせるだけにする。
    let last_touch = StoredValue::new(0f64);
    let touch = move || {
        let now = js_sys::Date::now();
        if now - last_touch.get_value() >= 15_000.0 {
            last_touch.set_value(now);
            spawn_local(async {
                let _ = invoke::<()>("touch", &NoArgs {}).await;
            });
        }
    };
    window_event_listener(leptos::ev::keydown, move |_| touch());
    window_event_listener(leptos::ev::pointerdown, move |_| touch());
    // Esc で、ひとつ前の画面（または通知）に戻る。編集中の内容を失わないよう、編集画面では使わない。
    window_event_listener(leptos::ev::keydown, move |ev| {
        if ev.key() != "Escape" || ctx.approval.get_untracked().is_some() || ctx.code_request.get_untracked().is_some() || ctx.remote.get_untracked().is_some() {
            return;
        }
        if ctx.error.get_untracked().is_some() {
            ctx.error.set(None);
            return;
        }
        match ctx.screen.get_untracked() {
            Screen::Settings => ctx.go(Screen::List),
            // 開いた場所（最初の画面・ロック・設定）は、いまの状態から決め直す。
            Screen::Approver => ctx.go(Screen::Loading),
            Screen::Import => {
                spawn_local(async { let _ = invoke::<()>("import_cancel", &NoArgs {}).await; });
                ctx.go(Screen::List)
            }
            Screen::Recover => ctx.go(Screen::Locked),
            Screen::Restore | Screen::CloudRecover => ctx.go(Screen::Setup),
            // 確認を待っている間は、途中でやめない（相手の画面とずれるため）。
            Screen::Join if !ctx.busy.get_untracked() => {
                spawn_local(async { let _ = invoke::<()>("sync_join_cancel", &NoArgs {}).await; });
                ctx.go(Screen::Setup)
            }
            Screen::RestorePhone => {
                spawn_local(async { let _ = invoke::<()>("restore_phone_cancel", &NoArgs {}).await; });
                ctx.go(Screen::Setup)
            }
            Screen::PhoneSetup => {
                spawn_local(async { let _ = invoke::<()>("link_reject", &NoArgs {}).await; });
                ctx.go(Screen::List)
            }
            _ => {}
        }
    });

    view! {
        <main>
            // 確認を出している間は、背後の画面をキーボードや読み上げから操作できないようにする。
            <div class="content" inert=move || ctx.approval.get().is_some() || ctx.code_request.get().is_some() || ctx.remote.get().is_some()>
            {move || match ctx.screen.get() {
                Screen::Loading => view! { <div class="spinner"></div> }.into_any(),
                Screen::Setup => view! { <Setup /> }.into_any(),
                Screen::Pairing => view! { <PairingScreen /> }.into_any(),
                Screen::Restore => view! { <Restore /> }.into_any(),
                Screen::RestorePhone => view! { <RestorePhone /> }.into_any(),
                Screen::PhoneSetup => view! { <PhoneSetup /> }.into_any(),
                Screen::Locked => view! { <Locked /> }.into_any(),
                Screen::Recover => view! { <Recover /> }.into_any(),
                Screen::List => view! { <List /> }.into_any(),
                Screen::Settings => view! { <Settings /> }.into_any(),
                Screen::Edit(item) => view! { <Edit item /> }.into_any(),
                Screen::Import => view! { <Import /> }.into_any(),
                Screen::Approver => view! { <Approver /> }.into_any(),
                Screen::Join => view! { <JoinVault /> }.into_any(),
                Screen::CloudRecover => view! { <CloudRecover /> }.into_any(),
            }}
            </div>
            <div class="toasts">
                <Show when=move || ctx.error.get().is_some()>
                    <div class="toast error" role="alert">
                        {icon("alert")}
                        <span>{move || ctx.error.get()}</span>
                        <button aria-label=tr!("閉じる", "Close") on:click=move |_| ctx.error.set(None)>{icon("x")}</button>
                    </div>
                </Show>
                <Show when=move || ctx.notice.get().is_some()>
                    <div class="toast notice" role="status">
                        {icon("check")}
                        <span>{move || ctx.notice.get()}</span>
                    </div>
                </Show>
            </div>
            // 自分のパソコンの確認が出ている間は、そちらを先に答えてもらう。
            {move || (ctx.approval.get().is_none() && ctx.code_request.get().is_none()).then(|| ctx.remote.get().map(|request| view! { <RemoteApprove request /> }))}
            {move || ctx.approval.get().map(|approval| view! { <Approve approval /> })}
            {move || ctx.code_request.get().map(|request| view! { <EnterCode request /> })}
            <footer>{tr!("開発版・未監査。実際の認証情報は入れないでください。", "Development build, not audited. Don't store real credentials.")}</footer>
        </main>
    }
}

fn main() {
    console_error_panic_hook::set_once();
    apply_language();
    leptos::mount::mount_to_body(App);
}
