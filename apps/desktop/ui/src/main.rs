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
    exists: bool,
    unlocked: bool,
    approval: Option<Approval>,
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
    /// 復旧断片の表示。控えたことを確かめるまで先へ進めない。
    Shares(Vec<String>),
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
}

impl Ctx {
    fn go(self, screen: Screen) {
        self.error.set(None);
        self.notice.set(None);
        self.screen.set(screen);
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
    let pass = RwSignal::new(String::new());
    let again = RwSignal::new(String::new());
    let submit = move |ev: SubmitEvent| {
        ev.prevent_default();
        if pass.get_untracked() != again.get_untracked() {
            ctx.error.set(Some("パスフレーズが一致しません。".into()));
            return;
        }
        #[derive(Serialize)]
        struct Args {
            passphrase: String,
        }
        ctx.run("create_vault", Args { passphrase: pass.get_untracked() }, move |shares: Vec<String>| {
            ctx.go(Screen::Shares(shares))
        });
    };
    view! {
        <form class="panel" on:submit=submit>
            <h1>"Vault を作成"</h1>
            <p class="hint">
                "パスフレーズを決めてください。Vault はこの Mac の Secure Enclave とパスフレーズの両方がないと開けません。運営元は復元できません。"
            </p>
            <Field label="パスフレーズ（8 文字以上）" value=pass kind="password" />
            <Field label="もう一度" value=again kind="password" />
            <button class="primary" type="submit" disabled=move || ctx.busy.get()>"作成"</button>
        </form>
    }
}

#[component]
fn Shares(shares: Vec<String>) -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let confirmed = RwSignal::new(false);
    view! {
        <div class="panel">
            <h1>"復旧断片を控えてください"</h1>
            <p class="hint">
                "3 個のうち 2 個があれば、この Mac やパスフレーズを失っても Vault を復旧できます。1 個ずつ別の場所に保管してください。この画面を閉じると二度と表示できません。"
            </p>
            {shares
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
                <span>"3 個とも控えて、別々の場所に保管します"</span>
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
    let pass = RwSignal::new(String::new());
    let submit = move |ev: SubmitEvent| {
        ev.prevent_default();
        #[derive(Serialize)]
        struct Args {
            passphrase: String,
        }
        ctx.run("unlock", Args { passphrase: pass.get_untracked() }, move |_: ()| ctx.go(Screen::List));
    };
    view! {
        <form class="panel" on:submit=submit>
            <h1>"ロック中"</h1>
            <Field label="パスフレーズ" value=pass kind="password" />
            <button class="primary" type="submit" disabled=move || ctx.busy.get()>"ロック解除"</button>
            <button class="link" type="button" on:click=move |_| ctx.go(Screen::Recover)>
                "復旧断片で復旧する"
            </button>
        </form>
    }
}

#[component]
fn Recover() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let first = RwSignal::new(String::new());
    let second = RwSignal::new(String::new());
    let pass = RwSignal::new(String::new());
    let again = RwSignal::new(String::new());
    let submit = move |ev: SubmitEvent| {
        ev.prevent_default();
        if pass.get_untracked() != again.get_untracked() {
            ctx.error.set(Some("パスフレーズが一致しません。".into()));
            return;
        }
        #[derive(Serialize)]
        struct Args {
            shares: Vec<String>,
            new_passphrase: String,
        }
        let args = Args {
            shares: vec![first.get_untracked(), second.get_untracked()],
            new_passphrase: pass.get_untracked(),
        };
        ctx.run("recover", args, move |shares: Vec<String>| ctx.go(Screen::Shares(shares)));
    };
    view! {
        <form class="panel" on:submit=submit>
            <h1>"復旧"</h1>
            <p class="hint">
                "復旧断片 2 個と新しいパスフレーズで Vault を開き直します。完了すると古い断片は使えなくなり、新しい断片が発行されます。"
            </p>
            <Field label="復旧断片（1 個目）" value=first placeholder="nhr1-…" />
            <Field label="復旧断片（2 個目）" value=second placeholder="nhr1-…" />
            <Field label="新しいパスフレーズ" value=pass kind="password" />
            <Field label="もう一度" value=again kind="password" />
            <button class="primary" type="submit" disabled=move || ctx.busy.get()>"復旧する"</button>
            <button class="link" type="button" on:click=move |_| ctx.go(Screen::Locked)>"戻る"</button>
        </form>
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
                    match ctx.screen.get_untracked() {
                        Screen::Loading => ctx.go(match (status.exists, status.unlocked) {
                            (false, _) => Screen::Setup,
                            (true, false) => Screen::Locked,
                            (true, true) => Screen::List,
                        }),
                        Screen::List | Screen::Edit(_) if !status.unlocked => ctx.go(Screen::Locked),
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
                Screen::Shares(shares) => view! { <Shares shares /> }.into_any(),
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
