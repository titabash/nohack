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
    /// "fill" | "passkey_create" | "passkey_get"
    #[serde(default)]
    kind: String,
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
            <button class="link back" type="button" on:click=move |_| ctx.go(back.clone())>"‹ 戻る"</button>
            <h1>{title}</h1>
        </div>
    }
}

#[component]
fn Setup() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    let create = move |_| ctx.run("create_vault", NoArgs {}, move |info: RecoveryInfo| ctx.show_recovery(info));
    let share = move |_| ctx.run("shared_start", NoArgs {}, move |_: ()| ctx.go(Screen::Pairing));
    view! {
        <div class="panel">
            <div class="brand">
                <div class="logo" aria-hidden="true">"N"</div>
                <h1>"NoHack へようこそ"</h1>
            </div>
            <p class="hint">
                "運営元にも預けずに守ります。ロック解除は Touch ID（使えないときは Mac のログインパスワード）で、アプリ専用のパスワードはありません。"
            </p>
            <Show when=move || ctx.backup_found.get()>
                <div class="choice">
                    <div class="choice-head">
                        <strong>"バックアップから復元"</strong>
                        <span class="tag">"見つかりました"</span>
                    </div>
                    <span>"以前の端末のバックアップを、この Mac に戻します。"</span>
                    <button class="primary" on:click=move |_| ctx.go(Screen::Restore)>"復元する"</button>
                </div>
            </Show>
            <div class="choice">
                <div class="choice-head">
                    <strong>"この Mac だけで使う"</strong>
                    <span class="tag">"かんたん"</span>
                </div>
                <span>"この Mac の Secure Enclave で守ります。解錠中に Mac を乗っ取られると、全項目を読まれます。"</span>
                <button
                    class:primary=move || !ctx.backup_found.get()
                    disabled=move || ctx.busy.get()
                    on:click=create
                >
                    "この Mac で始める"
                </button>
            </div>
            <div class="choice">
                <div class="choice-head">
                    <strong>"複数の端末で使う"</strong>
                    <span class="tag">"より安全"</span>
                </div>
                <span>"鍵を端末に分けて持ちます。1 台を乗っ取られても、まとめて奪われません。"</span>
                <button disabled=move || ctx.busy.get() on:click=share>"複数の端末で始める"</button>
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
                    <section class="card">
                        <h2>"手順 1　この端末のコードを渡す"</h2>
                        <p class="hint small">"各端末でこの画面を開き、それぞれのコードをコピーして、構成を作る 1 台に送ります。"</p>
                        <code class="code box">{p.code}</code>
                        <button disabled=move || ctx.busy.get() on:click=copy>"この端末のコードをコピー"</button>
                    </section>
                    <section class="card">
                    <h2>"手順 2　構成を作る（1 台だけで行う）"</h2>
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
    let button = NodeRef::<leptos::html::Button>::new();
    button.on_load(|el| {
        let _ = el.focus();
    });
    view! {
        <div class="panel center">
            <div class="lock-icon" aria-hidden="true">"🔒"</div>
            <h1>"NoHack はロック中です"</h1>
            <p class="hint">"Touch ID、または Mac のログインパスワードで解除します。"</p>
            <button node_ref=button class="primary big" disabled=move || ctx.busy.get() on:click=unlock>
                {move || if ctx.busy.get() { "本人確認を待っています…" } else { "ロックを解除" }}
            </button>
            <Show when=move || !ctx.shared.get()>
                <button class="link" type="button" on:click=move |_| ctx.go(Screen::Recover)>
                    "解除できないときは、復旧断片で復旧する"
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
                "復旧断片で Vault を開き直し、この Mac の新しい鍵に結び付けます。完了すると古い断片は使えなくなり、新しい断片が発行されます。"
            </p>
            <Field label="復旧断片（1 個目）" value=first placeholder="nhr1-…" focus=true />
            <Field label="復旧断片（2 個目。この Mac に保存した断片が残っていれば不要）" value=second placeholder="nhr1-…" />
            <button class="primary big" type="submit" disabled=move || ctx.busy.get()>"復旧する"</button>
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
                "バックアップと復旧断片で、項目をこの Mac に復元します。復旧断片が iCloud キーチェーンなどに保存されていれば、何も入力せずに「復元する」を押してください。"
            </p>
            <Field label="復旧断片（控えている場合）" value=first placeholder="nhr1-…" />
            <Field label="復旧断片（2 個目）" value=second placeholder="nhr1-…" />
            <button class="primary big" type="submit" disabled=move || ctx.busy.get()>"復元する"</button>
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
                        <h2>"復旧の守り"</h2>
                        <p class="hint">"複数の端末で使っているため、鍵は端末に分かれています。クラウドのアカウントは使いません。"</p>
                    </section>
                }
                .into_any();
            }
            let (connected, offered, clouds) = cloud_summary(&found);
            let level = if clouds >= 2 {
                view! { <p class="ok">"強化: 別々の会社に分けて保存しています。どちらか 1 社を破られても開けません。"</p> }.into_any()
            } else if clouds == 1 {
                view! { <p class="hint">"標準: 1 つのクラウドに保存しています。もう 1 社のアカウントを足すと、より安全になります。"</p> }.into_any()
            } else {
                view! { <p class="hint">"クラウドには保存していません。足りない分は、控えた復旧断片で復旧します。"</p> }.into_any()
            };
            view! {
                <section class="card">
                    <h2>"復旧の守り"</h2>
                    {level}
                    {found.apple.then(|| view! { <p class="hint small">"iCloud キーチェーン: 使えます"</p> })}
                    {connected.into_iter().map(|account| {
                        let label = format!("{}: 接続済み", account.name);
                        view! {
                            <div class="status-line">
                                <span class="small">{label}</span>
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

#[component]
fn Settings() -> impl IntoView {
    let ctx = expect_context::<Ctx>();
    ctx.refresh_cloud();
    view! {
        <div class="panel">
            <PageHead title="設定" back=Screen::List />
            <RecoveryStrength />
            <section class="card">
                <h2>"バックアップ"</h2>
                {move || match ctx.backup.get().as_str() {
                    "ok" => view! { <p class="ok">"最新の状態を保存しています。"</p> }.into_any(),
                    "failed" => view! { <p class="banner error">"バックアップを保存できませんでした。"</p> }.into_any(),
                    _ => view! { <p class="hint">"保存先がないため、バックアップは作っていません。"</p> }.into_any(),
                }}
            </section>
            <section class="card">
                <h2>"この端末"</h2>
                <p class="hint">
                    {move || if ctx.shared.get() {
                        "複数の端末で使うモードです。"
                    } else {
                        "この Mac だけで使うモードです。"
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
                <input
                    node_ref=search
                    class="search"
                    type="search"
                    placeholder="検索"
                    aria-label="項目を検索"
                    prop:value=move || query.get()
                    on:input:target=move |ev| query.set(ev.target().value())
                    on:keydown=on_enter
                />
                <button class="icon primary" aria-label="項目を追加" title="項目を追加" on:click=add>"＋"</button>
                <button class="icon" aria-label="今すぐロック" title="今すぐロック" on:click=lock>"🔒"</button>
                <button class="icon" aria-label="設定" title="設定" on:click=move |_| ctx.go(Screen::Settings)>"⚙"</button>
            </header>
            {move || {
                let q = query.get();
                if q.is_empty() {
                    return ().into_any();
                }
                filtered().into_iter().next().map(|first| {
                    view! { <p class="hint small">{format!("Enter で「{}」のパスワードをコピー", first.title)}</p> }
                }).into_any()
            }}
            <ul>
                {move || {
                    let rows = filtered();
                    if rows.is_empty() {
                        if !loaded.get() {
                            return view! { <li class="empty">"読み込み中…"</li> }.into_any();
                        }
                        if items.with(Vec::is_empty) {
                            return view! {
                                <li class="empty">
                                    <div class="art" aria-hidden="true">"🗝"</div>
                                    <strong>"まだ項目がありません"</strong>
                                    <span>"ログイン情報を追加すると、ここに並びます。"</span>
                                    <button class="primary" on:click=add>"最初の項目を追加"</button>
                                </li>
                            }
                            .into_any();
                        }
                        return view! { <li class="empty"><strong>"一致する項目がありません"</strong></li> }.into_any();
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
                                    <div class=class aria-hidden="true">{letter}</div>
                                    <button class="row" title="開いて編集" on:click=move |_| ctx.go(Screen::Edit(Some(edit.clone())))>
                                        <strong>{item.title}</strong>
                                        <span>{if has_username { item.username } else { "ユーザー名なし".to_string() }}</span>
                                    </button>
                                    <button
                                        class="act square"
                                        title="ユーザー名をコピー"
                                        aria-label="ユーザー名をコピー"
                                        disabled=!has_username
                                        on:click=copy_username
                                    >
                                        "👤"
                                    </button>
                                    <button class="act primary" title="パスワードをコピー" on:click=move |_| copy_password(id.clone())>
                                        "パスワード"
                                    </button>
                                </li>
                            }
                        })
                        .collect_view()
                        .into_any()
                }}
            </ul>
            {move || can_strengthen(ctx).then(|| view! {
                <button class="nudge" on:click=move |_| ctx.go(Screen::Settings)>
                    <span>"復旧の守りを強くできます"</span>
                    <span aria-hidden="true">"›"</span>
                </button>
            })}
            {move || (ctx.backup.get() == "failed").then(|| view! {
                <p class="banner error">"バックアップを保存できませんでした。設定で確かめてください。"</p>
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
                <div class="inline">
                    <input
                        id="item-password"
                        type=move || if show.get() { "text" } else { "password" }
                        autocomplete="off"
                        spellcheck="false"
                        prop:value=move || password.get()
                        on:input:target=move |ev| password.set(ev.target().value())
                    />
                    <button type="button" aria-pressed=move || show.get().to_string() on:click=move |_| show.update(|s| *s = !*s)>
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
            <div class="actions">
                <button class="primary big" type="submit" disabled=move || ctx.busy.get()>"保存"</button>
                <div class="inline">
                    <button type="button" on:click=move |_| ctx.go(Screen::List)>"キャンセル"</button>
                    <Show when=move || is_existing>
                        <button class="danger" class:armed=move || confirm_delete.get() type="button" on:click=delete.clone()>
                            {move || if confirm_delete.get() { "もう一度押すと削除します" } else { "削除" }}
                        </button>
                    </Show>
                </div>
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
    let (heading, label, go) = match approval.kind.as_str() {
        "passkey_create" => ("このサイトのパスキーを作りますか？", "作成するパスキー", "許可して作成"),
        "passkey_get" => ("このサイトにパスキーでログインしますか？", "使うパスキー", "許可してログイン"),
        _ => ("このサイトに入力しますか？", "入力する項目", "許可して入力"),
    };
    view! {
        <div class="overlay" role="alertdialog" aria-labelledby="approve-title">
            <div class="dialog">
                <h1 id="approve-title">{heading}</h1>
                <p class="origin">{approval.origin}</p>
                <div class="share">
                    <span>{label}</span>
                    <code>{approval.title}" / "{approval.username}</code>
                </div>
                <p class="hint">
                    "ブラウザで自分が選んだ覚えがなければ「拒否」を押してください。30 秒たつと自動で拒否します。"
                </p>
                <div class="countdown" aria-hidden="true"></div>
                <div class="inline">
                    <button node_ref=deny on:click=move |_| answer(false)>"拒否"</button>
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
                Screen::Loading => view! { <p class="hint">"読み込み中…"</p> }.into_any(),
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
                        <span>{move || ctx.error.get()}</span>
                        <button class="x" aria-label="閉じる" on:click=move |_| ctx.error.set(None)>"×"</button>
                    </div>
                </Show>
                <Show when=move || ctx.notice.get().is_some()>
                    <div class="toast notice" role="status">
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
