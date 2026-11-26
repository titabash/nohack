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
}

impl Ctx {
    fn go(self, screen: Screen) {
        self.error.set(None);
        self.notice.set(None);
        self.screen.set(screen);
    }

    /// 復旧断片の画面へ進む。控えるものがなければ、そのまま一覧へ進む。
    fn show_recovery(self, info: RecoveryInfo) {
        if info.manual.is_empty() {
            self.go(Screen::List);
            let places = info.stored_in.join("、");
            self.notice.set(Some(format!(
                "復旧の準備ができました（保存先: {places}）。控えるものはありません。iCloud キーチェーンが有効になっていることを、システム設定で確かめてください。"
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
) -> impl IntoView {
    view! {
        <label class="field">
            <span>{label}</span>
            <input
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

#[component]
fn Setup() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let create = move |_| ctx.run("create_vault", NoArgs {}, move |info: RecoveryInfo| ctx.show_recovery(info));
    let share = move |_| ctx.run("shared_start", NoArgs {}, move |_: ()| ctx.go(Screen::Pairing));
    view! {
        <div class="panel">
            <h1>"Vault を作成"</h1>
            <p class="hint">
                "ロック解除は Touch ID、使えないときは Mac のログインパスワードで行います。アプリ専用のパスワードはありません。運営元は復元できません。"
            </p>
            <Show when=move || ctx.backup_found.get()>
                <div class="choice">
                    <strong>"バックアップから復元する"</strong>
                    <span>"以前の端末のバックアップが見つかりました。項目をこの Mac に復元します。"</span>
                    <button class="primary" on:click=move |_| ctx.go(Screen::Restore)>"復元する"</button>
                </div>
            </Show>
            <div class="choice">
                <strong>"複数の端末で使う"</strong>
                <span>
                    "鍵を端末に分けて持ちます。パスワードを開くには、もう 1 台の端末の協力が必要です。1 台を乗っ取られても、パスワードをまとめて奪われません。"
                </span>
                <button class="primary" disabled=move || ctx.busy.get() on:click=share>"複数の端末で始める"</button>
            </div>
            <div class="choice">
                <strong>"この Mac だけで使う"</strong>
                <span>"この Mac の Secure Enclave だけで守ります。解錠中にこの Mac を乗っ取られると、全項目を読まれます。"</span>
                <button disabled=move || ctx.busy.get() on:click=create>"この Mac だけで始める"</button>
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
    let cancel = move |_| ctx.run("shared_cancel", NoArgs {}, move |_: ()| ctx.go(Screen::Setup));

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
            <h1>"端末をつなぐ"</h1>
            {move || match pairing() {
                None => view! { <p class="hint">"準備しています…"</p> }.into_any(),
                // 他の端末から構成が届いている: 確認コードを確かめて承認する
                Some(Pairing { proposal: Some(r), .. }) => view! {
                    <p class="hint">
                        "他の端末から構成が届きました。下の確認コードが、全員の端末で同じであることを確かめてください。違っていたら拒否してください。"
                    </p>
                    {roster("確認コード", r)}
                    <div class="inline">
                        <button disabled=move || ctx.busy.get() on:click=reject>"拒否"</button>
                        <button class="primary" disabled=move || ctx.busy.get() on:click=accept>"承認"</button>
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
                        fallback=|| view! { <p class="hint">"構成を作った端末で鍵が作成されるのを待っています…"</p> }
                    >
                        <button class="primary" disabled=move || ctx.busy.get() on:click=create>
                            {move || if ctx.busy.get() { "鍵を作成しています…" } else { "鍵を作成" }}
                        </button>
                    </Show>
                }
                .into_any()
                }
                // まだ何も決まっていない: コードを交換する
                Some(p) => view! {
                    <p class="hint">
                        "1. 各端末でこの画面を開き、それぞれのコードをコピーします。2. どれか 1 台に、他の端末のコードを貼り付けて構成を作ります。"
                    </p>
                    <div class="share">
                        <span>"この端末のコード"</span>
                        <code class="code">{p.code}</code>
                    </div>
                    <button disabled=move || ctx.busy.get() on:click=copy>"この端末のコードをコピー"</button>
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
                }
                .into_any(),
            }}
            <button class="link" type="button" on:click=cancel>"取りやめる"</button>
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
            <h1>"復旧断片を控えてください"</h1>
            <p class="hint">
                {if stored.is_empty() {
                    format!("下の {count} 個を控えてください。")
                } else {
                    format!("復旧断片の 1 個は「{stored}」に保存しました。残りの {count} 個を控えてください。")
                }}
                "端末を失ったときは、ここに出ている断片で復旧します。別々の場所に保管してください。この画面を閉じると二度と表示できません。"
            </p>
            {info
                .manual
                .into_iter()
                .enumerate()
                .map(|(i, share)| {
                    view! {
                        <div class="share">
                            <span>{format!("断片 {}", i + 1)}</span>
                            <code>{share}</code>
                        </div>
                    }
                })
                .collect_view()}
            <label class="check">
                <input type="checkbox" on:change:target=move |ev| confirmed.set(ev.target().checked()) />
                <span>"全て控えて、別々の場所に保管します"</span>
            </label>
            <button class="primary" disabled=move || !confirmed.get() on:click=move |_| ctx.go(Screen::List)>
                "続ける"
            </button>
        </div>
    }
}

#[component]
fn Locked() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let unlock = move |_| ctx.run("unlock", NoArgs {}, move |_: ()| ctx.go(Screen::List));
    view! {
        <div class="panel">
            <h1>"ロック中"</h1>
            <p class="hint">"Touch ID、または Mac のログインパスワードで解除します。"</p>
            <button class="primary" disabled=move || ctx.busy.get() on:click=unlock>
                {move || if ctx.busy.get() { "本人確認を待っています…" } else { "ロック解除" }}
            </button>
            <Show when=move || !ctx.shared.get()>
                <button class="link" type="button" on:click=move |_| ctx.go(Screen::Recover)>
                    "復旧断片で復旧する"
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
            <h1>"復旧"</h1>
            <p class="hint">
                "復旧断片で Vault を開き直し、この Mac の新しい鍵に結び付けます。完了すると古い断片は使えなくなり、新しい断片が発行されます。"
            </p>
            <Field label="復旧断片（1 個目）" value=first placeholder="nhr1-…" />
            <Field label="復旧断片（2 個目。この Mac に保存した断片が残っていれば不要）" value=second placeholder="nhr1-…" />
            <button class="primary" type="submit" disabled=move || ctx.busy.get()>"復旧する"</button>
            <button class="link" type="button" on:click=move |_| ctx.go(Screen::Locked)>"戻る"</button>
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
            <h1>"バックアップから復元"</h1>
            <p class="hint">
                "バックアップと復旧断片で、項目をこの Mac に復元します。復旧断片が iCloud キーチェーンなどに保存されていれば、何も入力せずに「復元する」を押してください。"
            </p>
            <Field label="復旧断片（控えている場合）" value=first placeholder="nhr1-…" />
            <Field label="復旧断片（2 個目）" value=second placeholder="nhr1-…" />
            <button class="primary" type="submit" disabled=move || ctx.busy.get()>"復元する"</button>
            <button class="link" type="button" on:click=move |_| ctx.go(Screen::Setup)>"戻る"</button>
        </form>
    }
}

#[derive(Clone, Copy, PartialEq, Deserialize)]
struct GoogleStatus {
    configured: bool,
    connected: bool,
}

/// 復旧の守りを強くする案内。Google の接続が設定されたビルドで、単独の Vault のときだけ出す。
#[component]
fn RecoveryStrength() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let google = RwSignal::new(None::<GoogleStatus>);
    let refresh = move || {
        spawn_local(async move {
            if let Ok(status) = invoke::<GoogleStatus>("google_status", &NoArgs {}).await {
                google.set(Some(status));
            }
        })
    };
    refresh();
    let connect = move |_| {
        ctx.notice.set(Some("ブラウザが開きます。Google アカウントでサインインし、アクセスを許可してください。".into()));
        ctx.run("google_connect", NoArgs {}, move |info: RecoveryInfo| {
            ctx.show_recovery(info);
            refresh();
        });
    };
    let disconnect = move |_| {
        ctx.run("google_disconnect", NoArgs {}, move |info: RecoveryInfo| {
            ctx.show_recovery(info);
            refresh();
        });
    };
    view! {
        {move || match google.get() {
            Some(GoogleStatus { configured: true, connected: false }) if !ctx.shared.get() => view! {
                <div class="choice">
                    <span>
                        "復旧の守りを強くできます。Google アカウントを接続すると、復旧断片を Apple と Google に分けて保存し、どちらか片方を破られても開けなくなります。"
                    </span>
                    <button disabled=move || ctx.busy.get() on:click=connect>"Google アカウントを接続"</button>
                </div>
            }
            .into_any(),
            Some(GoogleStatus { connected: true, .. }) if !ctx.shared.get() => view! {
                <p class="hint">
                    "復旧: Google アカウントに接続済み "
                    <button class="link" type="button" on:click=disconnect>"接続を解除"</button>
                </p>
            }
            .into_any(),
            _ => ().into_any(),
        }}
    }
}

#[derive(Serialize)]
struct IdArgs {
    id: String,
}

#[component]
fn List() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let items = RwSignal::new(Vec::<Item>::new());
    let query = RwSignal::new(String::new());
    ctx.run("list_items", NoArgs {}, move |list: Vec<Item>| items.set(list));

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

    view! {
        <div class="list">
            <header>
                <input
                    class="search"
                    type="search"
                    placeholder="検索"
                    prop:value=move || query.get()
                    on:input:target=move |ev| query.set(ev.target().value())
                />
                <button title="項目を追加" on:click=move |_| ctx.go(Screen::Edit(None))>"追加"</button>
                <button title="今すぐロック" on:click=lock>"ロック"</button>
            </header>
            <ul>
                {move || {
                    let rows = filtered();
                    if rows.is_empty() {
                        let text = if items.with(Vec::is_empty) { "まだ項目がありません。" } else { "一致する項目がありません。" };
                        return view! { <li class="empty">{text}</li> }.into_any();
                    }
                    rows.into_iter()
                        .map(|item| {
                            let (id, username, edit) = (item.id.clone(), item.username.clone(), item.clone());
                            let copy_password = move |_| {
                                ctx.run("copy_password", IdArgs { id: id.clone() }, move |_: ()| {
                                    ctx.notice.set(Some("パスワードをコピーしました。30 秒後に消去します。".into()))
                                })
                            };
                            let copy_username = move |_| {
                                #[derive(Serialize)]
                                struct Args {
                                    text: String,
                                }
                                ctx.run("copy_text", Args { text: username.clone() }, move |_: ()| {
                                    ctx.notice.set(Some("ユーザー名をコピーしました。".into()))
                                })
                            };
                            view! {
                                <li>
                                    <button class="row" title="編集" on:click=move |_| ctx.go(Screen::Edit(Some(edit.clone())))>
                                        <strong>{item.title}</strong>
                                        <span>{item.username}</span>
                                    </button>
                                    <button title="ユーザー名をコピー" on:click=copy_username>"ID"</button>
                                    <button class="primary" title="パスワードをコピー" on:click=copy_password>"コピー"</button>
                                </li>
                            }
                        })
                        .collect_view()
                        .into_any()
                }}
            </ul>
            <RecoveryStrength />
            {move || match ctx.backup.get().as_str() {
                "ok" => view! { <p class="hint">"バックアップ: 保存済み"</p> }.into_any(),
                "failed" => view! { <p class="banner error">"バックアップを保存できませんでした。"</p> }.into_any(),
                _ => ().into_any(),
            }}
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
            <h1>{if is_existing { "項目を編集" } else { "項目を追加" }}</h1>
            <Field label="題名" value=title />
            <Field label="ユーザー名" value=username />
            <Field label="URL" value=url placeholder="https://" />
            <div class="field">
                <label for="item-password">"パスワード"</label>
                <div class="inline">
                    <input
                        id="item-password"
                        type=move || if show.get() { "text" } else { "password" }
                        autocomplete="off"
                        spellcheck="false"
                        prop:value=move || password.get()
                        on:input:target=move |ev| password.set(ev.target().value())
                    />
                    <button type="button" on:click=move |_| show.update(|s| *s = !*s)>
                        {move || if show.get() { "隠す" } else { "表示" }}
                    </button>
                    <button type="button" on:click=generate>"生成"</button>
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
            <button class="primary" type="submit" disabled=move || ctx.busy.get()>"保存"</button>
            <div class="inline">
                <button type="button" on:click=move |_| ctx.go(Screen::List)>"キャンセル"</button>
                <Show when=move || is_existing>
                    <button class="danger" type="button" on:click=delete.clone()>
                        {move || if confirm_delete.get() { "本当に削除する" } else { "削除" }}
                    </button>
                </Show>
            </div>
        </form>
    }
}

/// ブラウザ拡張への入力の確認。開いている画面の上に重ねて出す。
#[component]
fn Approve(approval: Approval) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let id = approval.id;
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
    view! {
        <div class="overlay" role="alertdialog" aria-labelledby="approve-title">
            <div class="dialog">
                <h1 id="approve-title">"このサイトに入力しますか？"</h1>
                <p class="origin">{approval.origin}</p>
                <div class="share">
                    <span>"入力する項目"</span>
                    <code>{approval.title}" / "{approval.username}</code>
                </div>
                <p class="hint">
                    "ブラウザで自分が選んだ覚えがなければ「拒否」を押してください。30 秒たつと自動で拒否します。"
                </p>
                <div class="inline">
                    <button on:click=move |_| answer(false)>"拒否"</button>
                    <button class="primary" on:click=move |_| answer(true)>"許可して入力"</button>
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

    view! {
        <main>
            // 確認を出している間は、背後の画面をキーボードや読み上げから操作できないようにする。
            <div class="content" inert=move || ctx.approval.get().is_some()>
            <Show when=move || ctx.error.get().is_some()>
                <p class="banner error" role="alert">{move || ctx.error.get()}</p>
            </Show>
            <Show when=move || ctx.notice.get().is_some()>
                <p class="banner notice" role="status">{move || ctx.notice.get()}</p>
            </Show>
            {move || match ctx.screen.get() {
                Screen::Loading => view! { <p class="hint">"読み込み中…"</p> }.into_any(),
                Screen::Setup => view! { <Setup /> }.into_any(),
                Screen::Pairing => view! { <PairingScreen /> }.into_any(),
                Screen::Restore => view! { <Restore /> }.into_any(),
                Screen::Shares(info) => view! { <Shares info /> }.into_any(),
                Screen::Locked => view! { <Locked /> }.into_any(),
                Screen::Recover => view! { <Recover /> }.into_any(),
                Screen::List => view! { <List /> }.into_any(),
                Screen::Edit(item) => view! { <Edit item /> }.into_any(),
            }}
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
