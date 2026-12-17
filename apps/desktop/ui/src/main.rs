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
use wasm_bindgen::prelude::*;

#[wasm_bindgen]
extern "C" {
    #[wasm_bindgen(js_namespace = ["window", "__TAURI__", "core"], js_name = invoke, catch)]
    async fn tauri_invoke(cmd: &str, args: JsValue) -> Result<JsValue, JsValue>;
}

async fn invoke<T: DeserializeOwned>(cmd: &str, args: &impl Serialize) -> Result<T, String> {
    const FALLBACK: &str = "操作に失敗しました。";
    let args = serde_wasm_bindgen::to_value(args).map_err(|_| FALLBACK.to_string())?;
    match tauri_invoke(cmd, args).await {
        Ok(value) => serde_wasm_bindgen::from_value(value).map_err(|_| FALLBACK.to_string()),
        Err(e) => Err(e.as_string().unwrap_or_else(|| FALLBACK.to_string())),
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
}

/// この端末の呼び名と、本人確認の呼び名。Mac 以外でも文言が合うようにする。
fn platform() -> (&'static str, &'static str) {
    let ua = USER_AGENT.with(String::clone);
    if ua.contains("Mac") {
        ("Mac", "Touch ID")
    } else if ua.contains("Windows") {
        ("PC", "Windows Hello")
    } else {
        ("PC", "生体認証")
    }
}

/// 文の途中に入れる語。英数字の語だけ、前後に空白を入れる。
fn pad(word: &str) -> String {
    if word.is_ascii() { format!(" {word} ") } else { word.to_string() }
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
    /// "none" | "standard" | "pairing" | "shared"
    mode: String,
    pairing: Option<Pairing>,
    /// バックアップの状態: "off" | "ok" | "failed"
    backup: String,
    /// まだ Vault がなく、復元できるバックアップが見つかっているか。
    backup_found: bool,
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

/// 復旧断片をどこに預けたかと、利用者が控える必要がある断片。
#[derive(Clone, PartialEq, Deserialize)]
struct RecoveryInfo {
    manual: Vec<String>,
    stored_in: Vec<String>,
}

/// ブラウザ拡張への入力の確認待ち。
#[derive(Clone, PartialEq, Deserialize)]
struct Approval {
    id: u64,
    origin: String,
    title: String,
    username: String,
    /// "fill" | "passkey_create" | "passkey_get" | "agent_fill"
    #[serde(default)]
    kind: String,
    /// AI エージェントの依頼のとき、エージェントが名乗った名前。
    #[serde(default)]
    agent: String,
}

#[derive(Clone, PartialEq, Deserialize)]
struct Item {
    id: String,
    title: String,
    username: String,
    url: String,
}

#[derive(Clone, PartialEq)]
enum Screen {
    Loading,
    Setup,
    /// 複数端末の構成を組む。
    Pairing,
    /// バックアップから復元する。
    Restore,
    /// 復旧断片の表示。控えたことを確かめるまで先へ進めない。
    Shares(RecoveryInfo),
    Locked,
    Recover,
    List,
    /// 復旧の守りやバックアップの状態。
    Settings,
    Edit(Option<Item>),
}

#[derive(Clone, Copy)]
struct Ctx {
    screen: RwSignal<Screen>,
    error: RwSignal<Option<String>>,
    notice: RwSignal<Option<String>>,
    busy: RwSignal<bool>,
    approval: RwSignal<Option<Approval>>,
    pairing: RwSignal<Option<Pairing>>,
    /// 複数端末で共有する Vault を使っているか。
    shared: RwSignal<bool>,
    backup: RwSignal<String>,
    backup_found: RwSignal<bool>,
    /// クラウドのアカウントの接続状況。
    cloud: RwSignal<Option<CloudStatus>>,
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

    /// 復旧断片の画面へ進む。控えるものがなければ、そのまま一覧へ進む。
    fn show_recovery(self, info: RecoveryInfo) {
        if info.manual.is_empty() {
            self.go(Screen::List);
            let mut unique: Vec<&str> = Vec::new();
            for name in &info.stored_in {
                if !unique.contains(&name.as_str()) {
                    unique.push(name);
                }
            }
            let places = unique.join("、");
            self.notice.set(Some(format!(
                "復旧の準備ができました（保存先: {places}）。控えるものはありません。iCloud キーチェーンを使っている場合は、システム設定で有効になっていることを確かめてください。"
            )));
        } else {
            self.go(Screen::Shares(info));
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
            <button class="ghost" type="button" aria-label="戻る" title="戻る" on:click=move |_| ctx.go(back.clone())>
                {icon("chev-left")}
            </button>
            <h1>{title}</h1>
        </div>
    }
}

#[component]
fn Setup() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let create = move |_| ctx.run("create_vault", NoArgs {}, move |info: RecoveryInfo| ctx.show_recovery(info));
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
                <h1>"鍵は、あなたの端末だけに。"</h1>
                <p class="lead">{format!("パスワードもパスキーも{}で守ります。", pad(platform().1))}<br />"運営元にも、AI にも預けません。"</p>
            </div>
            <div class="stack">
                <Show when=move || ctx.backup_found.get()>
                    <div class="callout">
                        {icon("archive")}
                        <span>{format!("以前の端末のバックアップが見つかりました。項目をこの{}に戻せます。", pad(platform().0))}</span>
                    </div>
                    <button class="big primary" on:click=move |_| ctx.go(Screen::Restore)>"バックアップから復元"</button>
                </Show>
                <button
                    class="big"
                    class:primary=move || !ctx.backup_found.get()
                    disabled=move || ctx.busy.get()
                    on:click=create
                >
                    {move || if ctx.backup_found.get() { "新しく始める".to_string() } else { format!("この{}で始める", pad(platform().0)) }}
                </button>
                <button class="option" disabled=move || ctx.busy.get() on:click=share>
                    {icon("devices")}
                    <span class="option-text">
                        <strong>"複数の端末で始める"</strong>
                        <span>"鍵を分けて持ちます。1 台を失っても開けません。"</span>
                    </span>
                    {icon("chev-right")}
                </button>
                <button class="option" disabled=move || ctx.busy.get() on:click=remote>
                    {icon("phone")}
                    <span class="option-text">
                        <strong>"スマートフォンの確認で使う"</strong>
                        <span>"離れていても、AI のログインを手元で許可できます。"</span>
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
            ctx.notice.set(Some("この端末のコードをコピーしました。他の端末の NoHack に貼り付けてください。".into()))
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
            ctx.notice.set(Some("他の端末に構成を送りました。各端末で確認コードを確かめて「承認」を押してください。".into()))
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
                <span>{format!("端末 {} 台 / パスワードを開くのに必要な端末 {} 台", r.devices, r.threshold)}</span>
            </div>
        }
    };

    view! {
        <div class="panel">
            <PageHeadAction title="端末をつなぐ" label="取りやめる" />
            {move || match pairing() {
                None => view! { <div class="spinner"></div> }.into_any(),
                // 他の端末から構成が届いている: 確認コードを確かめて承認する
                Some(Pairing { proposal: Some(r), .. }) => view! {
                    <p class="hint">
                        "他の端末から構成が届きました。下の確認コードが、全員の端末で同じであることを確かめてください。違っていたら拒否してください。"
                    </p>
                    {roster("確認コード", r)}
                    <div class="grow"></div>
                    <div class="inline">
                        <button class="big" disabled=move || ctx.busy.get() on:click=reject>"拒否"</button>
                        <button class="big primary" disabled=move || ctx.busy.get() on:click=accept>"承認"</button>
                    </div>
                }
                .into_any(),
                // この端末は承認済み: 取りまとめ役なら鍵を作る。そうでなければ待つ。
                Some(Pairing { approved: Some(r), .. }) => {
                    let r_can_create = r.can_create;
                    view! {
                    <p class="hint">
                        "この端末は承認済みです。全員の端末で同じ確認コードが表示され、承認されたことを確かめてください。"
                    </p>
                    {roster("確認コード", r)}
                    <Show
                        when=move || r_can_create
                        fallback=|| view! { <div class="callout">{icon("check")}<span>"構成を作った端末で鍵が作成されるのを待っています…"</span></div> }
                    >
                        <div class="grow"></div>
                        <button class="big primary" disabled=move || ctx.busy.get() on:click=create>
                            {move || if ctx.busy.get() { "鍵を作成しています…" } else { "鍵を作成" }}
                        </button>
                    </Show>
                }
                .into_any()
                }
                // まだ何も決まっていない: コードを交換する
                Some(p) => view! {
                    <section class="card">
                        <h2><span class="num">"1"</span>"この端末のコードを渡す"</h2>
                        <p class="hint small">"各端末でこの画面を開き、それぞれのコードをコピーして、構成を作る 1 台に送ります。"</p>
                        <code class="box">{p.code}</code>
                        <button disabled=move || ctx.busy.get() on:click=copy>"この端末のコードをコピー"</button>
                    </section>
                    <section class="card">
                    <h2><span class="num">"2"</span>"構成を作る（1 台だけで行う）"</h2>
                    <label class="field">
                        <span>"他の端末のコード（1 行に 1 つ）"</span>
                        <textarea
                            rows="3"
                            placeholder="nhp1-…"
                            spellcheck="false"
                            prop:value=move || codes.get()
                            on:input:target=move |ev| codes.set(ev.target().value())
                        ></textarea>
                    </label>
                    <button class="primary" disabled=move || ctx.busy.get() on:click=propose>"この構成を他の端末に送る"</button>
                    </section>
                }
                .into_any(),
            }}
        </div>
    }
}

#[component]
fn Shares(info: RecoveryInfo) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let confirmed = RwSignal::new(false);
    let count = info.manual.len();
    let stored = info.stored_in.join("、");
    view! {
        <div class="panel">
            <div class="page-head"><h1>"復旧断片を控えてください"</h1></div>
            <p class="hint">
                {if stored.is_empty() {
                    format!("下の {count} 個を控えてください。")
                } else {
                    format!("復旧断片の 1 個は「{stored}」に保存しました。残りの {count} 個を控えてください。")
                }}
                "端末を失ったときは、この断片で復旧します。別々の場所に保管してください。"
            </p>
            <div class="callout warn">{icon("alert")}<span>"この画面を閉じると、二度と表示できません。"</span></div>
            {info
                .manual
                .into_iter()
                .enumerate()
                .map(|(i, share)| {
                    view! {
                        <div class="share">
                            <span>{format!("断片 {} / {}", i + 1, count)}</span>
                            <code>{share}</code>
                        </div>
                    }
                })
                .collect_view()}
            <label class="check">
                <input type="checkbox" on:change:target=move |ev| confirmed.set(ev.target().checked()) />
                <span>"全て控えて、別々の場所に保管します"</span>
            </label>
            <div class="actions">
                <button class="big primary" disabled=move || !confirmed.get() on:click=move |_| ctx.go(Screen::List)>
                    "続ける"
                </button>
            </div>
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
            <h1>"ロックされています"</h1>
            <p class="hint">{format!("{}で解除します。", pad(platform().1).trim_start())}</p>
            <button node_ref=button class="primary big" disabled=move || ctx.busy.get() on:click=unlock>
                {icon("touch")}
                <span>{move || if ctx.busy.get() { "本人確認を待っています…" } else { "ロックを解除" }}</span>
            </button>
            <Show when=move || !ctx.shared.get()>
                <button class="link" type="button" on:click=move |_| ctx.go(Screen::Recover)>
                    "解除できないときは復旧断片で復旧"
                </button>
            </Show>
        </div>
    }
}

#[component]
fn Recover() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let first = RwSignal::new(String::new());
    let second = RwSignal::new(String::new());
    let submit = move |ev: SubmitEvent| {
        ev.prevent_default();
        #[derive(Serialize)]
        struct Args {
            shares: Vec<String>,
        }
        let args = Args { shares: vec![first.get_untracked(), second.get_untracked()] };
        ctx.run("recover", args, move |info: RecoveryInfo| ctx.show_recovery(info));
    };
    view! {
        <form class="panel" on:submit=submit>
            <PageHead title="復旧" back=Screen::Locked />
            <p class="hint">
                {format!("復旧断片で Vault を開き直し、この{}の新しい鍵に結び付けます。完了すると古い断片は使えなくなり、新しい断片が発行されます。", pad(platform().0))}
            </p>
            <Field label="復旧断片（1 個目）" value=first placeholder="nhr1-…" focus=true />
            <Field label="復旧断片（2 個目。この端末に保存した断片が残っていれば不要）" value=second placeholder="nhr1-…" />
            <div class="actions"><button class="primary big" type="submit" disabled=move || ctx.busy.get()>"復旧する"</button></div>
        </form>
    }
}

/// バックアップから復元する。復旧断片は預け先にあるものを自動で使い、足りない分だけ入力する。
#[component]
fn Restore() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let first = RwSignal::new(String::new());
    let second = RwSignal::new(String::new());
    let submit = move |ev: SubmitEvent| {
        ev.prevent_default();
        #[derive(Serialize)]
        struct Args {
            shares: Vec<String>,
        }
        let args = Args { shares: vec![first.get_untracked(), second.get_untracked()] };
        ctx.run("restore_backup", args, move |info: RecoveryInfo| ctx.show_recovery(info));
    };
    view! {
        <form class="panel" on:submit=submit>
            <PageHead title="バックアップから復元" back=Screen::Setup />
            <p class="hint">
                {format!("バックアップと復旧断片で、項目をこの{}に復元します。復旧断片がクラウドに保存されていれば、何も入力せずに「復元する」を押してください。", pad(platform().0))}
            </p>
            <Field label="復旧断片（控えている場合）" value=first placeholder="nhr1-…" />
            <Field label="復旧断片（2 個目）" value=second placeholder="nhr1-…" />
            <div class="actions"><button class="primary big" type="submit" disabled=move || ctx.busy.get()>"復元する"</button></div>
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

/// 復旧の守りを強くできる状態か（単独の Vault で、提供元の違うクラウドが 2 つ未満で、接続できる先がある）。
fn can_strengthen(ctx: Ctx) -> bool {
    !ctx.shared.get()
        && ctx.cloud.get().is_some_and(|found| {
            let (_, offered, clouds) = cloud_summary(&found);
            clouds < 2 && !offered.is_empty()
        })
}

/// 復旧断片をどこに預けているかと、接続するアカウントの操作。単独の Vault のときだけ出す。
#[component]
fn RecoveryStrength() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let connect = move |account: AccountStatus| {
        ctx.notice.set(Some(format!("ブラウザが開きます。{}でサインインし、アクセスを許可してください。", account.name)));
        ctx.run("cloud_connect", AccountArgs { account: account.id }, move |info: RecoveryInfo| {
            ctx.show_recovery(info);
            ctx.refresh_cloud();
        });
    };
    let disconnect = move |account: AccountStatus| {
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
                        <div class="card-head"><span class="chip">{icon("shield")}</span><h2>"復旧の守り"</h2><span class="pill ok">"端末で分散"</span></div>
                        <p class="hint">"複数の端末で使っているため、鍵は端末に分かれています。クラウドのアカウントは使いません。"</p>
                    </section>
                }
                .into_any();
            }
            let (connected, offered, clouds) = cloud_summary(&found);
            let (pill_class, pill, level) = if clouds >= 2 {
                ("pill ok", "強化", "別々の会社に分けて保存しています。どちらか 1 社を破られても開けません。")
            } else if clouds == 1 {
                ("pill warn", "標準", "1 つのクラウドに保存しています。もう 1 社のアカウントを足すと、より安全になります。")
            } else {
                ("pill", "クラウドなし", "クラウドには保存していません。足りない分は、控えた復旧断片で復旧します。")
            };
            view! {
                <section class="card">
                    <div class="card-head"><span class="chip">{icon("shield")}</span><h2>"復旧の守り"</h2><span class=pill_class>{pill}</span></div>
                    <p class="hint">{level}</p>
                    {found.apple.then(|| view! {
                        <div class="status-line">{icon("cloud")}<span>"iCloud キーチェーン"</span><span class="pill ok">"使えます"</span></div>
                    })}
                    {connected.into_iter().map(|account| {
                        let name = account.name.clone();
                        view! {
                            <div class="status-line">
                                {icon("cloud")}
                                <span>{name}</span>
                                <button class="link" type="button" on:click=move |_| disconnect(account.clone())>"接続を解除"</button>
                            </div>
                        }
                    }).collect_view()}
                    {(clouds < 2).then(|| offered.into_iter().map(|account| {
                        let label = format!("{}を接続", account.name);
                        view! {
                            <button disabled=move || ctx.busy.get() on:click=move |_| connect(account.clone())>{label}</button>
                        }
                    }).collect_view())}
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
        ctx.notice.set(Some("登録済みの端末がある場合は、その端末で承認してください。".into()));
        ctx.run("link_confirm", NoArgs {}, move |_: ()| {
            offer.set(None);
            ctx.notice.set(Some("端末を登録しました。".into()));
            refresh();
        })
    };
    view! {
        <section class="card">
            {move || {
                let Some(st) = link.get() else {
                    return view! {
                        <div class="card-head"><span class="chip">{icon("phone")}</span><h2>"スマートフォンによる承認"</h2></div>
                    }
                    .into_any();
                };
                let registered = !st.devices.is_empty();
                let head = view! {
                    <div class="card-head">
                        <span class="chip">{icon("phone")}</span>
                        <h2>"スマートフォンによる承認"</h2>
                        {registered.then(|| view! { <span class="pill ok">"登録済み"</span> })}
                    </div>
                };
                let intro = if registered {
                    "ブラウザ拡張への入力は、登録した端末の署名がないと許可されません。"
                } else {
                    "スマートフォンを登録すると、ブラウザ拡張への入力を、スマートフォンの生体認証での承認に限れます。"
                };
                let pairing = match st.pairing.clone() {
                    Some(PairingProgress { sas: Some(sas), phone_name }) => view! {
                        <p class="small">{format!("「{}」が参加しました。スマートフォンの画面の 6 桁と同じか確かめてください。", phone_name.unwrap_or_default())}</p>
                        <p class="sas">{sas}</p>
                        <div class="inline">
                            <button disabled=move || ctx.busy.get() on:click=stop>"違う"</button>
                            <button class="primary" disabled=move || ctx.busy.get() on:click=confirm>"同じ。登録する"</button>
                        </div>
                    }
                    .into_any(),
                    Some(_) => view! {
                        {move || offer.get().and_then(|o| o.qr_svg).map(|svg| view! { <div class="qr" inner_html=svg></div> })}
                        <p class="caption">"スマートフォンの NoHack で、この QR を読み取ってください。"</p>
                        <button disabled=move || ctx.busy.get() on:click=stop>"やめる"</button>
                    }
                    .into_any(),
                    None => view! {
                        <button disabled=move || ctx.busy.get() on:click=start>
                            {icon("plus")}
                            <span>{if registered { "別の端末を登録" } else { "スマートフォンを登録" }}</span>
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
                                    ctx.run("link_revoke", IdArgs { id: id.clone() }, move |_: ()| refresh())
                                }>"失効"</button>
                        </div>
                    }
                }).collect_view();
                let mode = registered.then(|| {
                    let on = st.fill_needs_device;
                    view! {
                        <label class="check">
                            <span>"入力のたびに端末の承認を求める"</span>
                            <input type="checkbox" class="switch" prop:checked=on disabled=move || ctx.busy.get()
                                on:change=move |ev| {
                                    let needs_device = event_target_checked(&ev);
                                    ctx.notice.set(Some("署名なしに戻すときは、登録済みの端末で承認してください。".into()));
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

#[component]
fn Settings() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    ctx.refresh_cloud();
    view! {
        <div class="panel">
            <PageHead title="設定" back=Screen::List />
            <RecoveryStrength />
            <DevicesSection />
            <section class="card">
                {move || {
                    let (pill_class, pill, text) = match ctx.backup.get().as_str() {
                        "ok" => ("pill ok", "最新", "最新の状態を保存しています。"),
                        "failed" => ("pill bad", "失敗", "バックアップを保存できませんでした。保存先を確かめてください。"),
                        _ => ("pill", "オフ", "保存先がないため、バックアップは作っていません。"),
                    };
                    view! {
                        <div class="card-head"><span class="chip">{icon("archive")}</span><h2>"バックアップ"</h2><span class=pill_class>{pill}</span></div>
                        <p class="hint">{text}</p>
                    }
                }}
            </section>
            <section class="card">
                <div class="card-head"><span class="chip">{icon("laptop")}</span><h2>"この端末"</h2></div>
                <p class="hint">
                    {move || if ctx.shared.get() {
                        "複数の端末で使うモードです。"
                    } else {
                        "この端末だけで使うモードです。"
                    }}
                </p>
            </section>
        </div>
    }
}

#[derive(Serialize)]
struct IdArgs {
    id: String,
}

/// 項目の頭文字と、題名から決まる色の番号。
fn avatar(title: &str) -> (String, String) {
    let letter = title.trim().chars().next().map(|c| c.to_uppercase().collect()).unwrap_or_else(|| "?".to_string());
    let hue = title.chars().fold(0u32, |acc, c| acc.wrapping_mul(31).wrapping_add(c as u32)) % 6;
    (letter, format!("avatar h{hue}"))
}

#[component]
fn List() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let items = RwSignal::new(Vec::<Item>::new());
    let query = RwSignal::new(String::new());
    let loaded = RwSignal::new(false);
    ctx.run("list_items", NoArgs {}, move |list: Vec<Item>| {
        items.set(list);
        loaded.set(true);
    });
    ctx.refresh_cloud();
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
    let lock = move |_| ctx.run("lock", NoArgs {}, move |_: ()| ctx.go(Screen::Locked));
    let add = move |_| ctx.go(Screen::Edit(None));
    let copy_password = move |id: String| {
        ctx.run("copy_password", IdArgs { id }, move |_: ()| {
            ctx.notice.set(Some("パスワードをコピーしました。30 秒後に消去します。".into()))
        })
    };
    // 検索して Enter で、先頭の項目のパスワードをコピーする。
    let on_enter = move |ev: leptos::ev::KeyboardEvent| {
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
                        placeholder="検索"
                        aria-label="項目を検索"
                        prop:value=move || query.get()
                        on:input:target=move |ev| query.set(ev.target().value())
                        on:keydown=on_enter
                    />
                </label>
                <button class="ghost" aria-label="今すぐロック" title="今すぐロック" on:click=lock>{icon("lock")}</button>
                <button class="ghost" aria-label="設定" title="設定" on:click=move |_| ctx.go(Screen::Settings)>{icon("settings")}</button>
                <button class="icon primary" aria-label="項目を追加" title="項目を追加" on:click=add>{icon("plus")}</button>
            </header>
            {move || {
                let q = query.get();
                if q.is_empty() {
                    return ().into_any();
                }
                filtered().into_iter().next().map(|first| {
                    view! { <p class="keyhint"><kbd>"↵"</kbd><span>{format!("「{}」のパスワードをコピー", first.title)}</span></p> }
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
                                    <strong>"まだ項目がありません"</strong>
                                    <span>"ログイン情報を追加すると、ここに並びます。"</span>
                                    <button class="primary" on:click=add>{icon("plus")}<span>"最初の項目を追加"</span></button>
                                </li>
                            }
                            .into_any();
                        }
                        return view! { <li class="empty plain"><strong>"一致する項目がありません"</strong><span>"題名・ユーザー名・URL で探せます。"</span></li> }.into_any();
                    }
                    rows.into_iter()
                        .map(|item| {
                            let (id, username, edit) = (item.id.clone(), item.username.clone(), item.clone());
                            let copy_username = move |_| {
                                #[derive(Serialize)]
                                struct Args {
                                    text: String,
                                }
                                ctx.run("copy_text", Args { text: username.clone() }, move |_: ()| {
                                    ctx.notice.set(Some("ユーザー名をコピーしました。".into()))
                                })
                            };
                            let (letter, class) = avatar(&item.title);
                            let has_username = !item.username.is_empty();
                            view! {
                                <li>
                                    <button class="row" title="開いて編集" on:click=move |_| ctx.go(Screen::Edit(Some(edit.clone())))>
                                        <span class=class aria-hidden="true">{letter}</span>
                                        <span class="row-text">
                                            <strong>{item.title}</strong>
                                            <span>{if has_username { item.username } else { "ユーザー名なし".to_string() }}</span>
                                        </span>
                                    </button>
                                    <button
                                        class="ghost"
                                        title="ユーザー名をコピー"
                                        aria-label="ユーザー名をコピー"
                                        disabled=!has_username
                                        on:click=copy_username
                                    >
                                        {icon("user")}
                                    </button>
                                    <button class="ghost" title="パスワードをコピー" aria-label="パスワードをコピー" on:click=move |_| copy_password(id.clone())>
                                        {icon("key")}
                                    </button>
                                </li>
                            }
                        })
                        .collect_view()
                        .into_any()
                }}
            </ul>
            {move || can_strengthen(ctx).then(|| view! {
                <button class="nudge option slim" on:click=move |_| ctx.go(Screen::Settings)>
                    {icon("shield")}
                    <span class="option-text"><strong>"復旧の守りを強くできます"</strong></span>
                    {icon("chev-right")}
                </button>
            })}
            {move || (ctx.backup.get() == "failed").then(|| view! {
                <div class="callout error">{icon("alert")}<span>"バックアップを保存できませんでした。設定で確かめてください。"</span></div>
            })}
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
    let show = RwSignal::new(false);
    let confirm_delete = RwSignal::new(false);

    // 既存の項目は、編集画面を開いたときにだけ秘密を読み込む。
    if let Some(id) = id.clone() {
        ctx.run("reveal_item", IdArgs { id }, move |(p, n): (String, String)| {
            password.set(p);
            notes.set(n);
        });
    }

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
        #[derive(Serialize)]
        struct Form {
            title: String,
            username: String,
            url: String,
            password: String,
            notes: String,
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
            },
        };
        ctx.run("save_item", args, move |_: ()| ctx.go(Screen::List));
    };

    let delete_id = id.clone();
    let delete = move |_| {
        let Some(id) = delete_id.clone() else { return };
        if !confirm_delete.get_untracked() {
            confirm_delete.set(true);
            return;
        }
        ctx.run("delete_item", IdArgs { id }, move |_: ()| ctx.go(Screen::List));
    };
    let is_existing = id.is_some();

    view! {
        <form class="panel" on:submit=submit>
            <PageHead title=if is_existing { "項目を編集" } else { "項目を追加" } back=Screen::List />
            <Field label="題名" value=title focus=!is_existing />
            <Field label="ユーザー名" value=username />
            <Field label="URL" value=url placeholder="https://" />
            <div class="field">
                <label for="item-password">"パスワード"</label>
                <div class="input-group">
                    <input
                        id="item-password"
                        type=move || if show.get() { "text" } else { "password" }
                        autocomplete="off"
                        spellcheck="false"
                        prop:value=move || password.get()
                        on:input:target=move |ev| password.set(ev.target().value())
                    />
                    <button
                        class="ghost"
                        type="button"
                        aria-pressed=move || show.get().to_string()
                        aria-label="パスワードを表示"
                        title=move || if show.get() { "隠す" } else { "表示" }
                        on:click=move |_| show.update(|s| *s = !*s)
                    >
                        {move || if show.get() { icon("eye-off").into_any() } else { icon("eye").into_any() }}
                    </button>
                    <button class="ghost" type="button" aria-label="パスワードを生成" title="パスワードを生成" on:click=generate>
                        {icon("refresh")}
                    </button>
                </div>
            </div>
            <label class="field">
                <span>"メモ"</span>
                <textarea
                    rows="3"
                    prop:value=move || notes.get()
                    on:input:target=move |ev| notes.set(ev.target().value())
                ></textarea>
            </label>
            <div class="actions">
                <Show when=move || is_existing>
                    <button class="danger" class:armed=move || confirm_delete.get() type="button" on:click=delete.clone()>
                        {move || if confirm_delete.get() { "もう一度押して削除" } else { "削除" }}
                    </button>
                </Show>
                <span class="grow"></span>
                <button type="button" on:click=move |_| ctx.go(Screen::List)>"キャンセル"</button>
                <button class="primary" type="submit" disabled=move || ctx.busy.get()>"保存"</button>
            </div>
        </form>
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
    let kind = approval.kind.as_str();
    // 見出しにはサイト名を入れる（「github.com に / ログインしようとしています」）。
    let (particle, heading, label, go) = match (kind, from_agent) {
        ("passkey_create", false) => ("の", "パスキーを作りますか？", "パスキー", "許可して作成"),
        ("passkey_create", true) => ("の", "パスキーを作ろうとしています", "パスキー", "許可して作成"),
        ("passkey_get", false) => ("に", "パスキーでログインしますか？", "パスキー", "許可してログイン"),
        ("passkey_get", true) => ("に", "パスキーでログインしようとしています", "パスキー", "許可してログイン"),
        ("agent_fill", _) => ("に", "ログインしようとしています", "項目", "許可してログイン"),
        _ => ("に", "入力しますか？", "項目", "許可して入力"),
    };
    // 守られていること・確かめることを、短い行で並べる。
    let facts: Vec<(&'static str, &'static str)> = match (kind, from_agent) {
        ("agent_fill", _) => vec![
            ("shield", "パスワードは AI に渡さず、NoHack が入力します。"),
            ("clock", "許可は、このログインの間（3 分以内）だけです。"),
        ],
        (_, true) => vec![("shield", "秘密鍵は、ブラウザにも AI にも渡しません。")],
        _ => vec![("info", "ブラウザで自分が選んだ操作か、確かめてください。")],
    };
    let reminder = "覚えがなければ、拒否してください。";
    let agent = approval.agent.clone();
    // サイトは、https かどうかと、ホスト名を分けて見せる。
    let (scheme, host) = match approval.origin.split_once("://") {
        Some((scheme, host)) => (format!("{scheme}://"), host.to_string()),
        None => (String::new(), approval.origin.clone()),
    };
    let secure = scheme == "https://";
    let title_host = host.clone();
    let (letter, avatar_class) = avatar(&approval.title);
    let username = if approval.username.is_empty() { "ユーザー名なし".to_string() } else { approval.username.clone() };
    // 残りの秒数。0 になる前に、アプリの側が自動で拒否する。
    let left = RwSignal::new(30u32);
    if let Ok(handle) = set_interval_with_handle(move || left.update(|n| *n = n.saturating_sub(1)), Duration::from_secs(1)) {
        on_cleanup(move || handle.clear());
    }
    let on_key = move |ev: leptos::ev::KeyboardEvent| {
        if ev.key() == "Escape" {
            answer(false);
        }
    };
    view! {
        <div class="overlay" role="alertdialog" aria-labelledby="approve-title" on:keydown=on_key>
            <div class="dialog">
                <div class="dialog-body">
                <div class="dialog-head">
                    {if from_agent {
                        view! { <span class="tag ai">{icon("bot")}"AI エージェントからの依頼"</span> }.into_any()
                    } else {
                        view! { <span class="tag">{icon("globe")}"ブラウザからの確認"</span> }.into_any()
                    }}
                    <span class="ring" aria-hidden="true">{icon("seal")}</span>
                    <h1 id="approve-title"><span class="title-host">{title_host}</span>" "{particle}<br />{heading}</h1>
                    <p class="hint">{reminder}</p>
                </div>
                <dl class="request">
                    <div>
                        <dt>"サイト"</dt>
                        <dd class="origin" title=approval.origin.clone()>
                            <span class="lockmark" class:plain=!secure>{icon(if secure { "lock" } else { "alert" })}</span>
                            <span class="row-text">
                                <span class="host"><span class="scheme">{scheme}</span>{host}</span>
                                <Show when=move || !secure><span class="insecure">"通信が暗号化されていません"</span></Show>
                            </span>
                        </dd>
                    </div>
                    <div>
                        <dt>{label}</dt>
                        <dd>
                            <span class=avatar_class aria-hidden="true">{letter}</span>
                            <span class="row-text"><strong>{approval.title}</strong><span>{username}</span></span>
                        </dd>
                    </div>
                    <Show when=move || from_agent>
                        <div>
                            <dt>"依頼元"</dt>
                            <dd>
                                <span class="chip">{icon("bot")}</span>
                                <span class="row-text"><strong>{agent.clone()}</strong><span>"AI が名乗った名前です"</span></span>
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
                    <span class="left" aria-live="off">{move || format!("あと {} 秒で自動的に拒否", left.get())}</span>
                </p>
                <div class="countdown" aria-hidden="true"></div>
                <div class="inline">
                    <button node_ref=deny on:click=move |_| answer(false)>"拒否"<kbd>"esc"</kbd></button>
                    <button class="primary" on:click=move |_| answer(true)>{go}</button>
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
        pairing: RwSignal::new(None),
        shared: RwSignal::new(false),
        backup: RwSignal::new(String::new()),
        backup_found: RwSignal::new(false),
        cloud: RwSignal::new(None),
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
                    if ctx.pairing.get_untracked() != status.pairing {
                        ctx.pairing.set(status.pairing);
                    }
                    ctx.shared.set(status.mode == "shared");
                    if ctx.backup.get_untracked() != status.backup {
                        ctx.backup.set(status.backup.clone());
                    }
                    ctx.backup_found.set(status.backup_found);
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
                        (Screen::List | Screen::Edit(_), _) if !status.unlocked => ctx.go(Screen::Locked),
                        _ => {}
                    }
                }
                Err(e) => ctx.error.set(Some(e)),
            }
        })
    };
    refresh();
    set_interval(refresh, Duration::from_secs(1));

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
    // Esc で、ひとつ前の画面（または通知）に戻る。編集中の内容を失わないよう、編集画面では使わない。
    window_event_listener(leptos::ev::keydown, move |ev| {
        if ev.key() != "Escape" || ctx.approval.get_untracked().is_some() {
            return;
        }
        if ctx.error.get_untracked().is_some() {
            ctx.error.set(None);
            return;
        }
        match ctx.screen.get_untracked() {
            Screen::Settings => ctx.go(Screen::List),
            Screen::Recover => ctx.go(Screen::Locked),
            Screen::Restore => ctx.go(Screen::Setup),
            _ => {}
        }
    });

    view! {
        <main>
            // 確認を出している間は、背後の画面をキーボードや読み上げから操作できないようにする。
            <div class="content" inert=move || ctx.approval.get().is_some()>
            {move || match ctx.screen.get() {
                Screen::Loading => view! { <div class="spinner"></div> }.into_any(),
                Screen::Setup => view! { <Setup /> }.into_any(),
                Screen::Pairing => view! { <PairingScreen /> }.into_any(),
                Screen::Restore => view! { <Restore /> }.into_any(),
                Screen::Shares(info) => view! { <Shares info /> }.into_any(),
                Screen::Locked => view! { <Locked /> }.into_any(),
                Screen::Recover => view! { <Recover /> }.into_any(),
                Screen::List => view! { <List /> }.into_any(),
                Screen::Settings => view! { <Settings /> }.into_any(),
                Screen::Edit(item) => view! { <Edit item /> }.into_any(),
            }}
            </div>
            <div class="toasts">
                <Show when=move || ctx.error.get().is_some()>
                    <div class="toast error" role="alert">
                        {icon("alert")}
                        <span>{move || ctx.error.get()}</span>
                        <button aria-label="閉じる" on:click=move |_| ctx.error.set(None)>{icon("x")}</button>
                    </div>
                </Show>
                <Show when=move || ctx.notice.get().is_some()>
                    <div class="toast notice" role="status">
                        {icon("check")}
                        <span>{move || ctx.notice.get()}</span>
                    </div>
                </Show>
            </div>
            {move || ctx.approval.get().map(|approval| view! { <Approve approval /> })}
            <footer>"開発版・未監査。実際の認証情報は入れないでください。"</footer>
        </main>
    }
}

fn main() {
    console_error_panic_hook::set_once();
    leptos::mount::mount_to_body(App);
}
