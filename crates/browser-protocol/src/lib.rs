//! ブラウザ拡張とデスクトップアプリの間の通信形式。
//!
//! 経路: 拡張 ⇄（Native Messaging）⇄ 仲介プログラム ⇄（Unix ソケット）⇄ デスクトップアプリ
//!
//! - 拡張と仲介プログラムは Vault にも鍵にも触れない。中継するだけ。
//! - どの項目を返すかはデスクトップアプリが決める。ページのオリジンと項目の URL の
//!   オリジンが完全に一致し、Vault が解錠中のときだけ認証情報を返す。
//! - 呼び出し元の拡張の識別子は Chrome が仲介プログラムに渡す値を使う。拡張の自己申告は使わない。
//!
//! この crate は Vault に依存しない。仲介プログラムに余計な権限とコードを持たせないため。

#![forbid(unsafe_code)]

use std::io::{self, BufRead, Read, Write};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

/// Native Messaging のホスト名。拡張とホストのマニフェストで一致させる。
pub const HOST_NAME: &str = "com.moontechnica.nohack";
/// デスクトップアプリの識別子。データ置き場の場所を決める。
/// 配布版は、ビルドのときに `NOHACK_APP_IDENTIFIER=com.moontechnica.nohack` を渡す（リリースの CI が渡す）。
/// デスクトップアプリの `tauri.release.conf.json` の identifier と同じでなければならない。
pub const APP_IDENTIFIER: &str = match option_env!("NOHACK_APP_IDENTIFIER") {
    Some(id) => id,
    None => "com.moontechnica.nohack.dev",
};
/// 開発用の拡張の識別子（`extension/manifest.json` の `key` から決まる）。
pub const DEV_EXTENSION_ID: &str = "hegckmhilbokehmpffklegbddlknokfo";
const SOCKET_NAME: &str = "bridge.sock";
/// 利用者がコマンドを直接実行したときの呼び出し元の名前。拡張の中継は拡張のオリジンを、
/// MCP の窓口はエージェントの名前を付けるので、この名前にはならない。
pub const CLI_CALLER: &str = "cli";
/// 1 メッセージの上限。Chrome 側の上限（ホスト→拡張 1MB）より十分小さくする。
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;

/// 拡張が送る要求。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Request {
    Status,
    /// この端末の利用者のコマンド（`nohack-mcp create-vault`）からの依頼: Vault がなければ作る。
    /// 呼び出し元が [`CLI_CALLER`] のときだけ受ける。あるときは何もしない（上書きしない）。
    CreateVault,
    /// このオリジンに一致する項目の一覧（パスワードは含まない）。
    Query { origin: String },
    /// 1 項目の認証情報。項目のオリジンが `origin` と一致するときだけ返る。
    Fill { id: String, origin: String },
    /// パスキーを作る。バイト列は base64url（パディングなし）。
    /// `origin` は拡張がブラウザの報告から取った値。`rp_id` はページの申告なので、アプリが `origin` と照らして確かめる。
    PasskeyCreate {
        origin: String,
        rp_id: String,
        challenge: String,
        user_name: String,
        user_display: String,
        user_handle: String,
        /// すでに持っているパスキーの資格情報 ID（excludeCredentials）。
        exclude: Vec<String>,
    },
    /// パスキーでログインする（署名する）。
    PasskeyGet { origin: String, rp_id: String, challenge: String, allow: Vec<String> },
    /// AI エージェントの窓口（MCP サーバー）からの依頼: いま開いているページが求めているもの
    /// （ユーザー名・パスワード・確認コードのどれか）を入力する。
    /// どのサイトか、何を求めているかは、アプリがブラウザに聞いて決める。エージェントの言い分は使わない。
    /// 応答に認証情報は含めない。入力はアプリ（または拡張）が行う。
    AgentFill {
        via: AgentBrowser,
        /// 候補が複数あったときに選んだ項目。
        #[serde(default)]
        item: Option<String>,
        /// 使うアカウントのユーザー名（利用者がエージェントに伝えたもの）。そのサイトの項目のうち、
        /// ユーザー名が一致するものを使う。エージェントが項目の一覧を見なくても選べるようにするため。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        /// 古いアプリのための欄で、常に真を送る（欄がないと、古いアプリは「送信しない」と読み、秘密をページに残す）。
        /// いまのアプリは読まず、必ず送信する。
        #[serde(default)]
        submit: bool,
        /// エージェントが申告した、このログインで何をするか（承認画面に出す）。整えてから使う: `tidy_purpose`。
        #[serde(default)]
        purpose: String,
    },
    /// AI エージェントの窓口からの依頼: エージェントが動かしているページで、パスキーを使えるようにする。
    /// 署名はアプリが行い、ページに返るのは署名だけ。秘密鍵はブラウザにもエージェントにも渡らない。
    AgentPasskey {
        via: AgentBrowser,
        /// エージェントが申告した、何のためにパスキーを使うか。
        #[serde(default)]
        purpose: String,
    },
    /// AI エージェントの窓口からの依頼: いま開いている登録フォームで、新しいアカウントを作る。
    /// パスワードはアプリが作り、Vault に保存してから入力して送信する。応答にパスワードは含めない。
    AgentSignUp {
        via: AgentBrowser,
        /// 新しいアカウントのユーザー名（メールアドレスなど）。利用者がエージェントに伝えたもの。
        username: String,
        /// サイトが画面に書いているパスワードの決まり。省くと、入力欄の指定だけに合わせる。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        max_length: Option<u32>,
        /// 使える記号。空の文字列なら、記号を使わない。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        symbols: Option<String>,
        /// エージェントが申告した、何のためにアカウントを作るか。
        #[serde(default)]
        purpose: String,
    },
    /// AI エージェントの窓口からの依頼: いま開いている設定画面の QR コード（か文字のキー）を読んで、
    /// 2 段階認証を保存済みの項目に登録し、確認コードを入れて送信する。応答にキーもコードも含めない。
    AgentTwoFactor {
        via: AgentBrowser,
        /// 候補が複数あったときに選んだ項目。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        item: Option<String>,
        /// 登録するアカウントのユーザー名。そのサイトの項目が 1 つなら、省ける。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        username: Option<String>,
        #[serde(default)]
        purpose: String,
    },
    /// 拡張が、エージェントの依頼による作業を待つ。作業が来るか、しばらく経つと返る。
    AgentWait,
    /// 拡張が、作業の結果を返す。
    AgentResult {
        job: u64,
        #[serde(default)]
        origin: Option<String>,
        #[serde(default)]
        tab: Option<i64>,
        #[serde(default)]
        outcome: Option<String>,
        /// 登録フォームのパスワード欄の決まり（"locate_new" の答え）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        hints: Option<PasswordHints>,
        /// 2 段階認証の設定画面から読み取ったもの（"locate_setup" の答え）。
        #[serde(default, skip_serializing_if = "Option::is_none")]
        setup: Option<TwoFactorPage>,
    },
}

/// 2 段階認証の設定画面から読み取ったもの。ページの申告。
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TwoFactorPage {
    /// otpauth:// のリンクか、画面に出ている文字のキー。
    #[serde(default)]
    pub keys: Vec<String>,
    /// QR コードらしい画像。
    #[serde(default)]
    pub images: Vec<QrImage>,
    /// 確認コードを入れる欄があるか。
    #[serde(default)]
    pub code: bool,
}

/// キーが入っているので、中身は出さない。
impl std::fmt::Debug for TwoFactorPage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "TwoFactorPage({} keys, {} images, code: {})", self.keys.len(), self.images.len(), self.code)
    }
}

/// 白黒の画像。`bits` は 1 画素 1 ビット（1 が黒、行の区切りなし）の 16 進。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrImage {
    pub width: u32,
    pub height: u32,
    pub bits: String,
}

/// 登録フォームのパスワード欄に書かれている決まり。ページの申告。
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasswordHints {
    #[serde(default)]
    pub min: Option<u32>,
    #[serde(default)]
    pub max: Option<u32>,
    /// `passwordrules` 属性。
    #[serde(default)]
    pub rules: String,
}

/// エージェントが動かしているブラウザへの届き方。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum AgentBrowser {
    /// NoHack の拡張を入れたブラウザ。前面のタブが対象。
    Extension,
    /// 拡張のないブラウザ。デバッグ接続（CDP）で届ける。`endpoint` はこの端末の中だけ。
    Cdp {
        /// 省くと、この端末でデバッグ接続を受け付けているブラウザを探す。
        #[serde(default)]
        endpoint: Option<String>,
        /// 対象のページ（ID か、URL の先頭）。省くと、ログイン欄のあるページを探す。
        #[serde(default)]
        target: Option<String>,
    },
    /// おまかせ。デバッグ接続を受け付けているブラウザにログイン画面があればそれ、なければ拡張のあるブラウザ。
    Auto,
}

/// エージェントの窓口が名乗る呼び出し元の先頭。後ろに、エージェントが名乗った名前が続く。
pub const AGENT_CALLER_PREFIX: &str = "agent:";

/// エージェントが申告した作業の説明の、最大の長さ（文字数）。
pub const MAX_PURPOSE_CHARS: usize = 200;

/// エージェントの説明を、画面に出せる形に整える。制御文字・書字方向の切り替え・ゼロ幅の文字を除き、
/// 空白をまとめ、長すぎれば切って「…」を付ける。説明は AI の申告で、確かめる手段はない。
pub fn tidy_purpose(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .filter(|c| !c.is_control() && !invisible(*c))
        .collect();
    let joined = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if joined.chars().count() <= MAX_PURPOSE_CHARS {
        return joined;
    }
    let mut cut: String = joined.chars().take(MAX_PURPOSE_CHARS - 1).collect();
    cut.push('…');
    cut
}

/// 見えない文字や、書字方向を変える文字。承認の画面に出す文字列から除く
/// （見た目と中身が食い違う表示や、空に見える表示を作らせないため）。
fn invisible(c: char) -> bool {
    matches!(
        c,
        '\u{00AD}' | '\u{061C}' | '\u{115F}' | '\u{1160}' | '\u{180E}' | '\u{2800}' | '\u{3164}' | '\u{FFA0}' | '\u{FEFF}'
            | '\u{200B}'..='\u{200F}'
            | '\u{202A}'..='\u{202E}'
            | '\u{2060}'..='\u{2069}'
            | '\u{E0000}'..='\u{E007F}'
    )
}

/// エージェントが伝えた、新しいアカウントのユーザー名の、最大の長さ（文字数）。
pub const MAX_USERNAME_CHARS: usize = 254;

/// 新しいアカウントのユーザー名を確かめる。承認の画面に出て、Vault に保存されるので、
/// 空のもの・長すぎるもの・見えない文字や制御文字を含むものは受け付けない（黙って直すと、フォームの値と食い違う）。
pub fn checked_username(name: &str) -> Option<String> {
    let name = name.trim();
    let fits = !name.is_empty() && name.chars().count() <= MAX_USERNAME_CHARS;
    (fits && !name.chars().any(|c| c.is_control() || invisible(c))).then(|| name.to_owned())
}

/// エージェントが名乗った名前の、最大の長さ（文字数）。
pub const MAX_AGENT_NAME_CHARS: usize = 40;

/// エージェントが名乗った名前を、承認の画面と記録に出せる形に整える。短い無難な文字（英数字と空白・`.`・`_`・`-`）だけにする。
/// 名前は自己申告で、確かめる手段はない。窓口（MCP）を通さずに直接つないだ相手の名前も、アプリの側でここを通す。
pub fn tidy_agent_name(name: &str) -> String {
    let kept: String =
        name.chars().filter(|c| c.is_ascii_alphanumeric() || matches!(c, ' ' | '.' | '_' | '-')).take(MAX_AGENT_NAME_CHARS).collect();
    if kept.trim().is_empty() { "unknown".into() } else { kept.trim().to_owned() }
}

/// ユーザー名を、どのアカウントかの手がかりだけ残して伏せる（`taro@example.com` → `t•••@example.com`）。
/// 利用者が許可する前にエージェントへ返す候補に使う。保存しているアカウントの名前を、そのまま教えないため。
pub fn mask_username(username: &str) -> String {
    let (name, domain) = match username.rsplit_once('@') {
        Some((name, domain)) if !name.is_empty() => (name, Some(domain)),
        _ => (username, None),
    };
    let first: String = name.chars().take(1).collect();
    match (name.is_empty(), domain) {
        (true, _) => String::new(),
        (false, Some(domain)) => format!("{first}•••@{domain}"),
        (false, None) => format!("{first}•••"),
    }
}

/// 仲介プログラムがデスクトップアプリへ送る形。`caller` は Chrome が渡した呼び出し元。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Envelope {
    pub caller: String,
    pub request: Request,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MatchedItem {
    pub id: String,
    pub title: String,
    pub username: String,
    /// 同梱しているサービスのロゴ。なければ None。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub brand: Option<BrandMark>,
    /// サイトから取ったアイコン（data:image/png の URL）。なければ空。
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub icon: String,
}

/// サービスのロゴ。path は 24×24 の SVG の d 属性、色は #RRGGBB。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BrandMark {
    pub path: String,
    pub fg: String,
    pub bg: String,
}

/// デバッグ接続の先で開いているページ。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AgentPage {
    pub id: String,
    pub url: String,
    /// ブラウザを自動で探したときの、そのページがあるブラウザの接続先。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endpoint: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// デスクトップアプリが起動していない、または応答しない。
    Unavailable,
    /// 呼び出し元の拡張が許可されていない。
    NotAllowed,
    Locked,
    /// Vault がまだ作られていない。
    NoVault,
    /// 自動入力の対象にできないページ（https 以外など）。
    UnsupportedPage,
    /// 項目がない、またはこのページのものではない。区別しない。
    NotFound,
    /// 利用者が許可しなかった（端末での承認では、時間切れも含む）。
    Denied,
    /// 確認の画面を出したが、利用者が時間内に答えなかった。断られたわけではない。
    NoAnswer,
    /// 別の確認が出ている最中。少し待てば頼み直せる。
    Busy,
    BadRequest,
    /// このサイトに、すでに同じ利用者のパスキーがある（excludeCredentials に当たった）。
    Excluded,
    /// エージェントのブラウザに届かない（拡張がつながっていない、デバッグ接続に入れない）。
    NoBrowser,
    /// ページに、入力できる欄（ユーザー名・パスワード・確認コード）がない。
    NoField,
    /// この項目には、確認コード（2FA）の設定が保存されていない。
    NoCode,
    /// 待っている間に、ページが別の場所へ移った。
    Navigated,
    /// このサイトの、このユーザー名のログイン情報が、すでに保存されている。
    AccountExists,
    /// 登録フォームに、まだ埋まっていない必須の欄がある。
    FormIncomplete,
    /// 登録フォームに、頼まれたものと違うユーザー名（メールアドレス）が入っている。
    OtherUsername,
    /// ページに、読み取れる 2 段階認証の QR コードやキーがない（または、どれか決められない）。
    NoSetup,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum Response {
    Status { exists: bool, unlocked: bool },
    /// Vault を作った（`created` が偽なら、すでにあったので何もしていない）。
    /// `stored_in` は復旧断片の預け先の名前、`recovery` は復旧の備えの状態。断片そのものは含まない。
    VaultCreated { created: bool, stored_in: Vec<String>, recovery: String },
    Items { items: Vec<MatchedItem> },
    Credentials { username: String, password: String },
    /// パスキーを作った。ページに返す値（すべて base64url）。
    PasskeyCreated { credential_id: String, client_data_json: String, attestation_object: String },
    /// パスキーで署名した。ページに返す値（すべて base64url）。
    PasskeyAsserted {
        credential_id: String,
        user_handle: String,
        client_data_json: String,
        authenticator_data: String,
        signature: String,
    },
    /// エージェントの依頼で入力した。`step` は "username" | "password" | "code"、`outcome` は "submitted" | "filled"。
    AgentFilled { origin: String, title: String, username: String, step: String, outcome: String },
    /// エージェントの依頼で、エージェントが見ていない別のタブでログインを最後まで進めた。
    /// `steps` は入力したもの（順に）。`outcome` は "signed_in"（サイトが何も求めなくなった）|
    /// "still_asking"（同じものをもう一度求められた）| "needs_code"（確認コードを求められたが、設定が保存されていない）|
    /// "unknown"（送信はしたが、そのあとのページを読めなかった）。
    AgentSignedIn { origin: String, title: String, username: String, steps: Vec<String>, outcome: String },
    /// エージェントの依頼で、登録フォームに新しいパスワードを入れて送信した。ログイン情報は保存してある。
    /// `outcome` は "submitted"（ページが先へ進んだ）| "still_here"（送信したが、登録フォームがまだ出ている）|
    /// "not_submitted"（送信できなかった）。
    AgentSignedUp { origin: String, title: String, username: String, outcome: String },
    /// エージェントの依頼で、2 段階認証のキーを項目に保存した。`outcome` は "submitted"（確認コードを送信して、
    /// 欄が消えた）| "still_here"（送信したが、欄がまだ出ている）| "not_submitted"（送信できなかった）|
    /// "saved"（保存だけした。コードの欄がまだない）。
    AgentTwoFactor { origin: String, title: String, username: String, outcome: String },
    /// エージェントのページで、パスキーの依頼を受け付けている。`seconds` の間だけ。
    AgentWatching { origin: String, seconds: u64 },
    /// このページに使える項目が複数ある。エージェントが 1 つ選んで、もう一度頼む。
    AgentChoose { origin: String, items: Vec<MatchedItem> },
    /// デバッグ接続の先にページが複数ある。エージェントが 1 つ選んで、もう一度頼む。
    AgentPages { pages: Vec<AgentPage> },
    /// 拡張への作業。`action` は "locate"（前面のタブの場所を答える）| "fill"（入力する）|
    /// "isolate"（`tab` と同じログイン画面を別のタブで開く）| "settle"（送信のあと、`tab` が落ち着くのを待つ）|
    /// "finish"（別のタブ `tab` を閉じる。`carry` なら、エージェントのタブ `other` をその行き先へ進める）。
    AgentJob {
        job: u64,
        action: String,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        tab: Option<i64>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        origin: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        username: Option<String>,
        #[serde(skip_serializing_if = "Option::is_none", default)]
        password: Option<String>,
        /// 確認コード（2FA）。
        #[serde(skip_serializing_if = "Option::is_none", default)]
        code: Option<String>,
        #[serde(default)]
        submit: bool,
        /// "finish" で、エージェントのタブ。
        #[serde(skip_serializing_if = "Option::is_none", default)]
        other: Option<i64>,
        #[serde(default)]
        carry: bool,
    },
    /// 拡張への作業は、いまは無い。
    AgentIdle,
    Error { code: ErrorCode },
}

impl Response {
    pub fn error(code: ErrorCode) -> Self {
        Self::Error { code }
    }
}

/// 拡張の識別子から、Chrome が仲介プログラムに渡す呼び出し元の文字列を作る。
pub fn extension_origin(extension_id: &str) -> String {
    format!("chrome-extension://{extension_id}/")
}

/// デスクトップアプリのデータ置き場。`NOHACK_DATA_DIR` があればそれを使う。
pub fn data_dir() -> Option<PathBuf> {
    if let Some(dir) = std::env::var_os("NOHACK_DATA_DIR") {
        return Some(PathBuf::from(dir));
    }
    // デスクトップアプリ（Tauri）のデータ置き場と同じ場所にする。
    #[cfg(windows)]
    return Some(PathBuf::from(std::env::var_os("APPDATA")?).join(APP_IDENTIFIER));
    #[cfg(not(windows))]
    {
        let home = PathBuf::from(std::env::var_os("HOME")?);
        #[cfg(target_os = "macos")]
        return Some(home.join("Library/Application Support").join(APP_IDENTIFIER));
        #[cfg(not(target_os = "macos"))]
        return Some(home.join(".local/share").join(APP_IDENTIFIER));
    }
}

pub fn socket_path() -> Option<PathBuf> {
    Some(data_dir()?.join(SOCKET_NAME))
}

/// 自動入力の照合に使うオリジン（`https://example.com` の形）。
///
/// https だけを対象にする。http は自分の端末（localhost）に限る。
/// 照合は完全一致で、サブドメインや似た名前を同じものとして扱わない。
/// フィッシング対策の要なので、緩めるときは慎重に。
pub fn web_origin(input: &str) -> Option<String> {
    let input = input.trim();
    if input.is_empty() {
        return None;
    }
    // 利用者が "github.com" のように書いた場合は https とみなす。
    let with_scheme = if input.contains("://") { input.to_owned() } else { format!("https://{input}") };
    let url = url::Url::parse(&with_scheme).ok()?;
    if !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    let host = url.host()?;
    let local = match &host {
        url::Host::Domain(d) => *d == "localhost",
        url::Host::Ipv4(ip) => ip.is_loopback(),
        url::Host::Ipv6(ip) => ip.is_loopback(),
    };
    match url.scheme() {
        "https" => {}
        "http" if local => {}
        _ => return None,
    }
    Some(url.origin().ascii_serialization())
}

const B64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// base64url（パディングなし）に符号化する。
pub fn b64url_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().enumerate().fold(0u32, |acc, (i, b)| acc | (u32::from(*b) << (16 - 8 * i)));
        for i in 0..=chunk.len() {
            out.push(char::from(B64URL[((n >> (18 - 6 * i)) & 63) as usize]));
        }
    }
    out
}

/// base64url（パディングなし）を厳密に復号する。他の文字や、余りビットが 0 でないものは受け付けない。
pub fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let v = B64URL.iter().position(|&x| x == c)? as u32;
        acc = (acc << 6) | v;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (acc == 0).then_some(out)
}

/// clientDataJSON を作る。ブラウザが作るものと同じ形（type / challenge / origin / crossOrigin）。
/// 作るのはアプリで、`origin` は検証済みの値、`challenge` は base64url として確かめた値だけを入れる。
pub fn client_data_json(kind: ClientDataKind, challenge: &str, origin: &str) -> Option<String> {
    b64url_decode(challenge)?;
    if web_origin(origin).as_deref() != Some(origin) {
        return None;
    }
    let kind = match kind {
        ClientDataKind::Create => "webauthn.create",
        ClientDataKind::Get => "webauthn.get",
    };
    Some(format!(r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{origin}","crossOrigin":false}}"#))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClientDataKind {
    Create,
    Get,
}

#[derive(Debug, thiserror::Error)]
pub enum FrameError {
    #[error("stream closed")]
    Closed,
    #[error("message is larger than {MAX_MESSAGE_BYTES} bytes")]
    TooLarge,
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid json: {0}")]
    Json(#[from] serde_json::Error),
}

/// Native Messaging の 1 メッセージを読む（長さ 4 バイト + JSON）。
pub fn read_native_message(reader: &mut impl Read) -> Result<Vec<u8>, FrameError> {
    let mut len = [0u8; 4];
    match reader.read_exact(&mut len) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Err(FrameError::Closed),
        Err(e) => return Err(e.into()),
    }
    let len = u32::from_ne_bytes(len) as usize;
    if len > MAX_MESSAGE_BYTES {
        return Err(FrameError::TooLarge);
    }
    let mut body = vec![0u8; len];
    reader.read_exact(&mut body)?;
    Ok(body)
}

pub fn write_native_message(writer: &mut impl Write, value: &impl Serialize) -> Result<(), FrameError> {
    let body = serde_json::to_vec(value)?;
    if body.len() > MAX_MESSAGE_BYTES {
        return Err(FrameError::TooLarge);
    }
    writer.write_all(&(body.len() as u32).to_ne_bytes())?;
    writer.write_all(&body)?;
    writer.flush()?;
    Ok(())
}

/// ソケット上の 1 メッセージを読む（改行区切りの JSON）。上限を超える行は読み切らずに拒否する。
pub fn read_line_message(reader: &mut impl io::BufRead) -> Result<Vec<u8>, FrameError> {
    let mut line = Vec::new();
    let read = reader.take(MAX_MESSAGE_BYTES as u64 + 1).read_until(b'\n', &mut line)?;
    if read == 0 {
        return Err(FrameError::Closed);
    }
    if line.last() != Some(&b'\n') {
        return Err(if line.len() > MAX_MESSAGE_BYTES { FrameError::TooLarge } else { FrameError::Closed });
    }
    line.pop();
    Ok(line)
}

pub fn write_line_message(writer: &mut impl Write, value: &impl Serialize) -> Result<(), FrameError> {
    let mut body = serde_json::to_vec(value)?;
    body.push(b'\n');
    writer.write_all(&body)?;
    writer.flush()?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn purposes_are_tidied() {
        assert_eq!(tidy_purpose("  GitHub の\nIssue に\t返信する  "), "GitHub の Issue に 返信する");
        assert_eq!(tidy_purpose("a\u{202E}b\u{200B}c\u{0007}d"), "abcd");
        let long = "あ".repeat(500);
        let tidy = tidy_purpose(&long);
        assert_eq!(tidy.chars().count(), MAX_PURPOSE_CHARS);
        assert!(tidy.ends_with('…'));
        assert_eq!(tidy_purpose(""), "");
        // 見えない文字だけの説明は、空として扱う。
        assert_eq!(tidy_purpose("\u{3164}\u{2800}\u{00AD}\u{E0041}\u{061C}"), "");
        assert_eq!(tidy_agent_name("Claude\n<b>Code</b> — \u{202e}x"), "ClaudebCodeb  x");
        assert_eq!(tidy_agent_name(&"a".repeat(500)).len(), MAX_AGENT_NAME_CHARS);
        assert_eq!(tidy_agent_name(" \n "), "unknown");
        assert_eq!(mask_username("taro@example.com"), "t•••@example.com");
        assert_eq!(mask_username("太郎"), "太•••");
        assert_eq!(mask_username(""), "");
    }
    use std::io::Cursor;

    #[test]
    fn origins_are_normalized() {
        assert_eq!(web_origin("https://github.com/login?x=1").as_deref(), Some("https://github.com"));
        assert_eq!(web_origin("github.com").as_deref(), Some("https://github.com"));
        assert_eq!(web_origin(" HTTPS://GitHub.com:443/ ").as_deref(), Some("https://github.com"));
        assert_eq!(web_origin("https://example.com:8443").as_deref(), Some("https://example.com:8443"));
        assert_eq!(web_origin("http://localhost:3000/app").as_deref(), Some("http://localhost:3000"));
        assert_eq!(web_origin("http://127.0.0.1:8080").as_deref(), Some("http://127.0.0.1:8080"));
        // 国際化ドメインは Punycode に正規化される（見た目が似た文字を別物として扱う）
        assert_eq!(web_origin("https://bücher.example").as_deref(), Some("https://xn--bcher-kva.example"));
    }

    #[test]
    fn unsafe_or_unsupported_pages_have_no_origin() {
        for input in [
            "",
            "http://example.com",
            "ftp://example.com",
            "file:///etc/passwd",
            "chrome://settings",
            "javascript:alert(1)",
            "data:text/html,hi",
            "https://user:pass@example.com",
            "https://",
            "about:blank",
        ] {
            assert_eq!(web_origin(input), None, "{input}");
        }
    }

    #[test]
    fn lookalikes_do_not_match() {
        let real = web_origin("https://github.com").unwrap();
        for fake in [
            "https://github.com.evil.example",
            "https://evil.example/github.com",
            "https://login.github.com",
            "https://github.com:8443",
            "https://github.com@evil.example",
            "https://gíthub.com",
            "http://localhost",
        ] {
            assert_ne!(web_origin(fake), Some(real.clone()), "{fake}");
        }
    }

    #[test]
    fn requests_use_the_wire_names_the_extension_sends() {
        let q: Request = serde_json::from_str(r#"{"type":"query","origin":"https://a.example"}"#).unwrap();
        assert_eq!(q, Request::Query { origin: "https://a.example".into() });
        let f: Request = serde_json::from_str(r#"{"type":"fill","id":"abc","origin":"https://a.example"}"#).unwrap();
        assert_eq!(f, Request::Fill { id: "abc".into(), origin: "https://a.example".into() });
        assert!(serde_json::from_str::<Request>(r#"{"type":"dump_all"}"#).is_err());
        assert_eq!(
            serde_json::to_string(&Response::error(ErrorCode::Locked)).unwrap(),
            r#"{"type":"error","code":"locked"}"#
        );
    }

    #[test]
    fn base64url_round_trips_and_is_strict() {
        for bytes in [&b""[..], b"f", b"fo", b"foo", b"foob", b"fooba", b"foobar", &[0xfb, 0xff, 0xfe]] {
            assert_eq!(b64url_decode(&b64url_encode(bytes)).unwrap(), bytes);
        }
        assert_eq!(b64url_encode(b"foobar"), "Zm9vYmFy");
        assert_eq!(b64url_encode(&[0xfb, 0xff, 0xfe]), "-__-");
        // パディング、標準の記号、空白、余りビットが 0 でないもの、長さが 4n+1 のものは受け付けない
        for bad in ["Zg==", "a+b/", "Zm9v YmFy", "Zh", "Z", "Zm9vY"] {
            assert_eq!(b64url_decode(bad), None, "{bad}");
        }
    }

    #[test]
    fn client_data_has_the_browser_shape() {
        let json = client_data_json(ClientDataKind::Get, "Zm9vYmFy", "https://example.com").unwrap();
        assert_eq!(json, r#"{"type":"webauthn.get","challenge":"Zm9vYmFy","origin":"https://example.com","crossOrigin":false}"#);
        let value: serde_json::Value = serde_json::from_str(&json).unwrap();
        assert_eq!(value["origin"], "https://example.com");
        // 引用符などを含むチャレンジや、正規化されていないオリジンでは作らない
        assert_eq!(client_data_json(ClientDataKind::Get, "a\"b", "https://example.com"), None);
        assert_eq!(client_data_json(ClientDataKind::Create, "Zm9v", "https://Example.com/"), None);
        assert_eq!(client_data_json(ClientDataKind::Create, "Zm9v", "https://a.example\",\"x\":\""), None);
    }

    #[test]
    fn passkey_requests_use_the_wire_names() {
        let r: Request = serde_json::from_str(
            r#"{"type":"passkey_get","origin":"https://a.example","rp_id":"a.example","challenge":"Zm9v","allow":[]}"#,
        )
        .unwrap();
        assert!(matches!(r, Request::PasskeyGet { .. }));
        assert_eq!(serde_json::to_string(&Response::error(ErrorCode::Excluded)).unwrap(), r#"{"type":"error","code":"excluded"}"#);
    }

    #[test]
    fn native_framing_round_trips_and_limits_size() {
        let mut buf = Vec::new();
        write_native_message(&mut buf, &Request::Status).unwrap();
        let mut cursor = Cursor::new(buf);
        assert_eq!(read_native_message(&mut cursor).unwrap(), br#"{"type":"status"}"#);
        assert!(matches!(read_native_message(&mut cursor), Err(FrameError::Closed)));

        let mut huge = ((MAX_MESSAGE_BYTES + 1) as u32).to_ne_bytes().to_vec();
        huge.extend_from_slice(b"{}");
        assert!(matches!(read_native_message(&mut Cursor::new(huge)), Err(FrameError::TooLarge)));
    }

    #[test]
    fn line_framing_round_trips_and_limits_size() {
        let mut buf = Vec::new();
        write_line_message(&mut buf, &Request::Status).unwrap();
        write_line_message(&mut buf, &Request::Status).unwrap();
        let mut cursor = Cursor::new(buf);
        assert_eq!(read_line_message(&mut cursor).unwrap(), br#"{"type":"status"}"#);
        assert_eq!(read_line_message(&mut cursor).unwrap(), br#"{"type":"status"}"#);
        assert!(matches!(read_line_message(&mut cursor), Err(FrameError::Closed)));

        let endless = vec![b'a'; MAX_MESSAGE_BYTES * 2];
        assert!(matches!(read_line_message(&mut Cursor::new(endless)), Err(FrameError::TooLarge)));
        assert!(matches!(read_line_message(&mut Cursor::new(b"partial".to_vec())), Err(FrameError::Closed)));
    }
}
