//! 他のパスワードマネージャーやブラウザの書き出しファイルを読み、NoHack の項目に直す。
//!
//! - 形式は中身から判断する（ファイル名や利用者の選択に頼らない）。CSV は見出しの列名で、
//!   どの製品の書き出しかと、どの列が何かを決める。知らない列は無視する。
//! - 対応: Chrome・Edge・Brave など（Google パスワードマネージャー）、Firefox、Safari・
//!   Apple のパスワード、1Password（1PUX・CSV）、Bitwarden（暗号化していない JSON・CSV）、
//!   LastPass、Dashlane（CSV・zip）、Proton Pass（CSV・JSON・zip）、KeePassXC（CSV）、
//!   NordPass、そのほか見出しに「パスワード」の列がある CSV。
//! - ここでは保存しない。読んだ結果を返し、画面で見せてから、アプリが保存する。
//! - 通信しない。ファイルの中身はこの端末の外に出さない。
//! - 秘密を含む値は [`ItemInput`] に入れ、使い終わったら消える（Drop で消す）。

use std::collections::BTreeSet;
use std::io::{Cursor, Read};

use serde::Serialize;
use serde_json::Value;
use vault_core::ItemInput;
use zeroize::{Zeroize, Zeroizing};

/// 読み込むファイルの大きさの上限。これより大きいものは、書き出しファイルではないとみなす。
pub const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;
/// zip を開いたときの、中身の大きさの上限（zip 爆弾を防ぐ）。
const MAX_UNZIPPED_BYTES: u64 = 256 * 1024 * 1024;

/// 書き出し元。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    /// Chrome・Edge・Brave など、Google パスワードマネージャーの形式。
    Chrome,
    Firefox,
    /// Safari と、Apple の「パスワード」アプリ。
    Apple,
    OnePassword,
    Bitwarden,
    LastPass,
    Dashlane,
    ProtonPass,
    KeePassXc,
    NordPass,
    /// どの製品か分からないが、名前・URL・ユーザー名・パスワードの列が読めた CSV。
    Csv,
    /// OS の仕組み（FIDO Credential Exchange）で、ほかのアプリから直接受け取ったもの。
    Exchange,
}

impl Source {
    /// 画面に出す名前。
    pub fn label(self) -> &'static str {
        match self {
            Source::Chrome => "Chrome / Edge / Brave",
            Source::Firefox => "Firefox",
            Source::Apple => i18n::tr!("Apple のパスワード / Safari", "Apple Passwords / Safari"),
            Source::OnePassword => "1Password",
            Source::Bitwarden => "Bitwarden",
            Source::LastPass => "LastPass",
            Source::Dashlane => "Dashlane",
            Source::ProtonPass => "Proton Pass",
            Source::KeePassXc => "KeePassXC",
            Source::NordPass => "NordPass",
            Source::Csv => "CSV",
            Source::Exchange => i18n::tr!("ほかのアプリ", "another app"),
        }
    }
}

/// 読めなかった理由。
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum ImportError {
    #[error("{0}")]
    Unsupported(String),
    #[error("{0}")]
    Encrypted(String),
    #[error("{0}")]
    TooLarge(String),
    #[error("{0}")]
    Broken(String),
}

/// 読んだ結果。
pub struct Parsed {
    pub source: Source,
    /// 画面に出す書き出し元の名前（直接受け取ったときは、書き出したアプリの名前）。
    pub label: String,
    pub items: Vec<Incoming>,
    /// 読み飛ばした行（カード・住所など、ログイン情報でもメモでもないもの、中身のない行）。
    pub skipped: usize,
    /// ファイルの中での重複（同じサイト・ユーザー名・パスワード）として、1 つにまとめた数。
    pub merged: usize,
}

/// 取り込む 1 件。パスキーは、直接受け取ったとき（CXF）や Bitwarden の JSON にだけある。
pub struct Incoming {
    pub item: ItemInput,
    pub passkeys: Vec<passkey::Passkey>,
}

impl Incoming {
    fn plain(items: Vec<ItemInput>) -> Vec<Incoming> {
        items.into_iter().map(|item| Incoming { item, passkeys: Vec::new() }).collect()
    }
}

/// 書き出しファイルを読む。`bytes` は呼び出し側で使い終わったら消すこと。
pub fn parse(bytes: &[u8]) -> Result<Parsed, ImportError> {
    if bytes.len() > MAX_FILE_BYTES {
        return Err(ImportError::TooLarge(
            i18n::tr!("ファイルが大きすぎます。書き出しファイルを選んでください。", "The file is too large. Choose an export file.").into(),
        ));
    }
    let mut label = None;
    let (source, items, skipped) = if bytes.starts_with(b"PK\x03\x04") {
        let (source, items, skipped) = parse_zip(bytes)?;
        (source, Incoming::plain(items), skipped)
    } else {
        let text = text_of(bytes);
        let trimmed = text.trim_start();
        if trimmed.starts_with('{') || trimmed.starts_with('[') {
            let (source, items, skipped, name) = parse_json_full(&text)?;
            label = name;
            (source, items, skipped)
        } else {
            let (source, items, skipped) = parse_csv(&unwrap_html(&text))?;
            (source, Incoming::plain(items), skipped)
        }
    };
    let total = items.len();
    let items = dedup(items);
    let merged = total - items.len();
    let label = label.filter(|l| !l.trim().is_empty()).unwrap_or_else(|| source.label().to_string());
    if items.is_empty() {
        return Err(ImportError::Unsupported(
            i18n::tr!("取り込める項目がありませんでした。", "There was nothing to import in this file.").into(),
        ));
    }
    Ok(Parsed { source, label, items, skipped, merged })
}

/// 既にある項目と同じものか判断するための鍵（サイトの名前とユーザー名）。
/// パスワードまで同じなら同じ項目とみなすのは、呼び出し側で比べる。
pub fn site_key(url: &str, username: &str) -> String {
    format!("{}\u{1f}{}", host_of(url), username.trim().to_lowercase())
}

/// URL のホスト名（小文字、先頭の www. を除く）。URL でなければ、そのまま小文字にする。
pub fn host_of(url: &str) -> String {
    let url = url.trim();
    let parsed = url::Url::parse(url).or_else(|_| url::Url::parse(&format!("https://{url}")));
    let host = parsed.ok().and_then(|u| u.host_str().map(str::to_lowercase)).unwrap_or_else(|| url.to_lowercase());
    host.strip_prefix("www.").map(str::to_owned).unwrap_or(host)
}

// ---- 文字と重複 ----

/// UTF-8（先頭の BOM を除く）として読む。UTF-16 の BOM があれば UTF-16 として読む。
fn text_of(bytes: &[u8]) -> Zeroizing<String> {
    let text = if let Some(rest) = bytes.strip_prefix(b"\xEF\xBB\xBF") {
        String::from_utf8_lossy(rest).into_owned()
    } else if let Some(rest) = bytes.strip_prefix(b"\xFF\xFE") {
        let units: Vec<u16> = rest.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    } else if let Some(rest) = bytes.strip_prefix(b"\xFE\xFF") {
        let units: Vec<u16> = rest.chunks_exact(2).map(|c| u16::from_be_bytes([c[0], c[1]])).collect();
        String::from_utf16_lossy(&units)
    } else {
        String::from_utf8_lossy(bytes).into_owned()
    };
    Zeroizing::new(text)
}

/// 同じ内容（題名以外のすべて）の項目を 1 つにまとめる。
fn dedup(items: Vec<Incoming>) -> Vec<Incoming> {
    let mut seen = BTreeSet::new();
    items
        .into_iter()
        .filter(|Incoming { item, passkeys }| {
            // パスキーのある項目は、まとめない（どのパスキーも失わないため）。
            if !passkeys.is_empty() {
                return true;
            }
            let mut key = Zeroizing::new(format!(
                "{}\u{1f}{}\u{1f}{}\u{1f}{}\u{1f}{}",
                site_key(&item.url, &item.username),
                item.password,
                item.totp,
                item.notes,
                if item.url.is_empty() && item.username.is_empty() { item.title.as_str() } else { "" },
            ));
            let fresh = !seen.contains(key.as_str());
            if fresh {
                seen.insert(std::mem::take(&mut *key));
            }
            fresh
        })
        .collect()
}

/// 1 件の項目を作る。中身（パスワード・メモ・確認コード）がなければ None。
fn item(title: &str, url: &str, username: &str, password: &str, notes: &str, totp: &str) -> Option<ItemInput> {
    let (url, username, password, totp) = (url.trim(), username.trim(), password, totp.trim());
    let mut notes = Zeroizing::new(notes.trim().to_string());
    // 読めない確認コードの設定は、捨てずにメモに残す（ログインのときに初めて気づくことにしない）。
    let totp = if totp.is_empty() || totp::Totp::parse(totp).is_ok() {
        totp
    } else {
        append_note(&mut notes, i18n::tr!("確認コード（2FA）の設定", "2FA setup"), totp);
        ""
    };
    // パスワードがなくても、ユーザー名があればログイン情報として残す（パスキーだけのサイトなど）。
    if password.is_empty() && notes.is_empty() && totp.is_empty() && username.is_empty() {
        return None;
    }
    let title = match title.trim() {
        // Android アプリの記録（android://…@パッケージ名/）は、パッケージ名を題名にする。
        "" if url.starts_with("android://") => url.rsplit('@').next().unwrap_or(url).trim_end_matches('/').to_string(),
        "" if !url.is_empty() => host_of(url),
        "" if !username.is_empty() => username.to_string(),
        "" => i18n::tr!("名前のない項目", "Untitled item").to_string(),
        t => t.to_string(),
    };
    Some(ItemInput {
        title,
        url: url.to_string(),
        username: username.to_string(),
        password: password.to_string(),
        notes: std::mem::take(&mut *notes),
        totp: totp.to_string(),
    })
}

/// メモの後ろに「名前: 値」を足す（追加の URL や独自の欄を失わないため）。
fn append_note(notes: &mut String, label: &str, value: &str) {
    let value = value.trim();
    if value.is_empty() {
        return;
    }
    if !notes.is_empty() {
        notes.push('\n');
    }
    if label.is_empty() {
        notes.push_str(value);
    } else {
        notes.push_str(label);
        notes.push_str(": ");
        notes.push_str(value);
    }
}

// ---- CSV ----

/// LastPass は、CSV を HTML の <pre> に入れて出すことがある。中身を取り出し、文字参照を戻す。
fn unwrap_html(text: &str) -> Zeroizing<String> {
    let lower = text.to_ascii_lowercase();
    let Some(start) = lower.find("<pre") else { return Zeroizing::new(text.to_string()) };
    let Some(open_end) = lower[start..].find('>').map(|i| start + i + 1) else { return Zeroizing::new(text.to_string()) };
    let end = lower[open_end..].find("</pre>").map_or(text.len(), |i| open_end + i);
    Zeroizing::new(
        text[open_end..end].replace("&lt;", "<").replace("&gt;", ">").replace("&quot;", "\"").replace("&#39;", "'").replace("&#039;", "'").replace("&amp;", "&"),
    )
}

/// 見出しの列名を比べやすくする（小文字、記号と空白を除く）。
fn norm(header: &str) -> String {
    header.trim_start_matches('\u{feff}').chars().filter(|c| c.is_alphanumeric()).flat_map(char::to_lowercase).collect()
}

/// 列の役割。
#[derive(Default)]
struct Columns {
    title: Option<usize>,
    url: Option<usize>,
    username: Option<usize>,
    email: Option<usize>,
    password: Option<usize>,
    notes: Option<usize>,
    totp: Option<usize>,
    kind: Option<usize>,
    /// 追加の URL（NordPass の additional_urls など）。メモに残す。
    more_urls: Option<usize>,
    /// Bitwarden の独自の欄（"名前: 値" の行）。メモに残す。
    fields: Option<usize>,
}

fn find(headers: &[String], names: &[&str]) -> Option<usize> {
    names.iter().find_map(|name| headers.iter().position(|h| h == name))
}

fn detect_csv(headers: &[String]) -> Source {
    let has = |name: &str| headers.iter().any(|h| h == name);
    if has("loginuri") && has("loginpassword") {
        Source::Bitwarden
    } else if has("httprealm") || has("formactionorigin") {
        Source::Firefox
    } else if has("grouping") && has("extra") {
        Source::LastPass
    } else if has("username2") || has("otpsecret") && has("category") {
        Source::Dashlane
    } else if has("vault") && (has("createtime") || has("modifytime")) {
        Source::ProtonPass
    } else if has("group") && (has("lastmodified") || has("icon")) {
        Source::KeePassXc
    } else if has("additionalurls") || has("cardholdername") {
        Source::NordPass
    } else if has("archived") || has("favorite") && has("tags") {
        Source::OnePassword
    } else if has("otpauth") {
        Source::Apple
    } else if headers.len() >= 4 && has("name") && has("url") && has("password") && (has("note") || headers.len() == 4) {
        Source::Chrome
    } else {
        Source::Csv
    }
}

fn parse_csv(text: &str) -> Result<(Source, Vec<ItemInput>, usize), ImportError> {
    let not_csv = || {
        ImportError::Unsupported(
            i18n::tr!(
                "この形式は読めません。パスワードマネージャーやブラウザから書き出した CSV・JSON・1PUX・zip を選んでください。",
                "This file format isn't supported. Choose a CSV, JSON, 1PUX or zip exported from a password manager or browser."
            )
            .into(),
        )
    };
    let mut reader = csv::ReaderBuilder::new().flexible(true).has_headers(true).from_reader(text.as_bytes());
    let headers: Vec<String> = reader.headers().map_err(|_| not_csv())?.iter().map(norm).collect();
    let columns = Columns {
        title: find(&headers, &["title", "name", "displayname", "itemname"]),
        url: find(&headers, &["url", "loginuri", "website", "uri", "urls", "loginurl", "address", "hostname"]),
        username: find(&headers, &["username", "loginusername", "login", "user", "userid"]),
        email: find(&headers, &["email", "emailaddress"]),
        password: find(&headers, &["password", "loginpassword", "pass"]),
        notes: find(&headers, &["notes", "note", "extra", "comments", "comment"]),
        totp: find(&headers, &["otpauth", "totp", "logintotp", "otpsecret", "otpurl", "otp", "onetimepassword", "twofactorsecret"]),
        kind: find(&headers, &["type"]),
        more_urls: find(&headers, &["additionalurls"]),
        fields: find(&headers, &["fields"]),
    };
    // パスワードの列がなくても、題名とメモの列があれば、メモとして読む（Dashlane の securenotes.csv など）。
    if columns.password.is_none() && (columns.title.is_none() || columns.notes.is_none()) {
        return Err(not_csv());
    }
    let source = detect_csv(&headers);
    let (mut items, mut skipped) = (Vec::new(), 0);
    for record in reader.records() {
        let Ok(record) = record else {
            skipped += 1;
            continue;
        };
        let get = |i: Option<usize>| i.and_then(|i| record.get(i)).unwrap_or("");
        if record.iter().all(|v| v.trim().is_empty()) {
            continue;
        }
        let kind = get(columns.kind).trim().to_lowercase();
        // Bitwarden・Proton Pass は種類の列を持つ。ログイン情報とメモだけを取り込む。
        if !kind.is_empty() && !matches!(kind.as_str(), "login" | "note" | "securenote" | "password") {
            skipped += 1;
            continue;
        }
        // Bitwarden（","）と Proton Pass（", "）は、1 つの欄に複数の URL を入れる。
        let mut urls = get(columns.url).split(',').map(str::trim).filter(|u| !u.is_empty());
        let mut url = urls.next().unwrap_or("").to_string();
        let other_urls = urls.collect::<Vec<_>>().join(" ");
        // LastPass は、安全なメモを URL「http://sn」で表す。
        if source == Source::LastPass && url.trim() == "http://sn" {
            url.clear();
        }
        // Firefox は、自分のアカウントの記録も書き出す。
        if source == Source::Firefox && url.starts_with("chrome://") {
            skipped += 1;
            continue;
        }
        let username = match get(columns.username) {
            "" => get(columns.email),
            u => u,
        };
        let mut notes = Zeroizing::new(get(columns.notes).to_string());
        if columns.username.is_some() && !get(columns.email).is_empty() && get(columns.email) != username {
            append_note(&mut notes, i18n::tr!("メールアドレス", "Email"), get(columns.email));
        }
        append_note(&mut notes, i18n::tr!("ほかの URL", "Other URLs"), &other_urls);
        append_note(&mut notes, i18n::tr!("ほかの URL", "Other URLs"), get(columns.more_urls));
        append_note(&mut notes, "", get(columns.fields));
        let password = Zeroizing::new(get(columns.password).to_string());
        match item(get(columns.title), &url, username, &password, &notes, get(columns.totp)) {
            Some(item) => items.push(item),
            None => skipped += 1,
        }
    }
    Ok((source, items, skipped))
}

// ---- JSON ----

fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v.get(key).and_then(Value::as_str).unwrap_or("")
}

/// JSON を読む。CXF（直接の受け取り）なら、書き出したアプリの名前も返す。
fn parse_json_full(text: &str) -> Result<(Source, Vec<Incoming>, usize, Option<String>), ImportError> {
    let broken = || ImportError::Broken(i18n::tr!("ファイルを読めません（JSON が壊れています）。", "Couldn't read the file (the JSON is damaged).").into());
    let mut root: Value = serde_json::from_str(text).map_err(|_| broken())?;
    if cxf::looks_like(&root) {
        let name = cxf::exporter(&root);
        let (items, skipped) = cxf::parse(&root);
        wipe_json(&mut root);
        return Ok((Source::Exchange, items, skipped, Some(name)));
    }
    wipe_json(&mut root);
    let (source, items, skipped) = parse_json(text)?;
    Ok((source, Incoming::plain(items), skipped, None))
}

fn parse_json(text: &str) -> Result<(Source, Vec<ItemInput>, usize), ImportError> {
    let broken = || ImportError::Broken(i18n::tr!("ファイルを読めません（JSON が壊れています）。", "Couldn't read the file (the JSON is damaged).").into());
    let mut root: Value = serde_json::from_str(text).map_err(|_| broken())?;
    let result = if root.get("encrypted").and_then(Value::as_bool) == Some(true) {
        Err(ImportError::Encrypted(
            i18n::tr!(
                "暗号化された書き出しは読めません。Bitwarden で「.json」（暗号化なし）か「.csv」を選んで書き出し直してください。",
                "Encrypted exports can't be read. In Bitwarden, export again as \".json\" (not encrypted) or \".csv\"."
            )
            .into(),
        ))
    } else if root.get("items").is_some_and(Value::is_array) {
        Ok(parse_bitwarden(&root))
    } else if root.get("vaults").is_some_and(Value::is_object) {
        Ok(parse_proton(&root))
    } else if root.get("accounts").is_some_and(Value::is_array) {
        Ok(parse_1pux(&root))
    } else {
        Err(ImportError::Unsupported(i18n::tr!("この JSON の形式は読めません。", "This JSON format isn't supported.").into()))
    };
    wipe_json(&mut root);
    result
}

/// JSON の中の文字列を消す（秘密を含むため）。
fn wipe_json(v: &mut Value) {
    match v {
        Value::String(s) => s.zeroize(),
        Value::Array(a) => a.iter_mut().for_each(wipe_json),
        Value::Object(o) => o.values_mut().for_each(wipe_json),
        _ => {}
    }
}

/// Bitwarden の暗号化していない JSON。
fn parse_bitwarden(root: &Value) -> (Source, Vec<ItemInput>, usize) {
    let (mut items, mut skipped) = (Vec::new(), 0);
    for it in root["items"].as_array().into_iter().flatten() {
        // 1: ログイン、2: 安全なメモ。カード・ID・SSH 鍵は読み飛ばす。
        let kind = it.get("type").and_then(Value::as_u64).unwrap_or(0);
        if kind != 1 && kind != 2 {
            skipped += 1;
            continue;
        }
        let login = it.get("login").unwrap_or(&Value::Null);
        let uris: Vec<&str> = login.get("uris").and_then(Value::as_array).into_iter().flatten().map(|u| s(u, "uri")).filter(|u| !u.is_empty()).collect();
        let mut notes = Zeroizing::new(s(it, "notes").to_string());
        append_note(&mut notes, i18n::tr!("ほかの URL", "Other URLs"), &uris.iter().skip(1).copied().collect::<Vec<_>>().join(" "));
        for field in it.get("fields").and_then(Value::as_array).into_iter().flatten() {
            append_note(&mut notes, s(field, "name"), s(field, "value"));
        }
        match item(s(it, "name"), uris.first().copied().unwrap_or(""), s(login, "username"), s(login, "password"), &notes, s(login, "totp")) {
            Some(item) => items.push(item),
            None => skipped += 1,
        }
    }
    (Source::Bitwarden, items, skipped)
}

/// Proton Pass の JSON（zip の中の data.json、または暗号化していない JSON）。
fn parse_proton(root: &Value) -> (Source, Vec<ItemInput>, usize) {
    let (mut items, mut skipped) = (Vec::new(), 0);
    for vault in root["vaults"].as_object().into_iter().flat_map(|v| v.values()) {
        for it in vault.get("items").and_then(Value::as_array).into_iter().flatten() {
            // state 2 はごみ箱。
            if it.get("state").and_then(Value::as_u64) == Some(2) {
                continue;
            }
            let data = it.get("data").unwrap_or(&Value::Null);
            let meta = data.get("metadata").unwrap_or(&Value::Null);
            let content = data.get("content").unwrap_or(&Value::Null);
            let kind = s(data, "type");
            if kind != "login" && kind != "note" {
                skipped += 1;
                continue;
            }
            let urls: Vec<&str> = content.get("urls").and_then(Value::as_array).into_iter().flatten().filter_map(Value::as_str).collect();
            let username = match s(content, "itemUsername") {
                "" => s(content, "itemEmail"),
                u => u,
            };
            let mut notes = Zeroizing::new(s(meta, "note").to_string());
            if !s(content, "itemUsername").is_empty() {
                append_note(&mut notes, i18n::tr!("メールアドレス", "Email"), s(content, "itemEmail"));
            }
            append_note(&mut notes, i18n::tr!("ほかの URL", "Other URLs"), &urls.iter().skip(1).copied().collect::<Vec<_>>().join(" "));
            for field in data.get("extraFields").and_then(Value::as_array).into_iter().flatten() {
                let value = field.get("data").map(|d| s(d, "content")).unwrap_or("");
                append_note(&mut notes, s(field, "fieldName"), value);
            }
            match item(s(meta, "name"), urls.first().copied().unwrap_or(""), username, s(content, "password"), &notes, s(content, "totpUri")) {
                Some(item) => items.push(item),
                None => skipped += 1,
            }
        }
    }
    (Source::ProtonPass, items, skipped)
}

/// 1Password の 1PUX（zip の中の export.data）。
fn parse_1pux(root: &Value) -> (Source, Vec<ItemInput>, usize) {
    let (mut items, mut skipped) = (Vec::new(), 0);
    let vaults = root["accounts"].as_array().into_iter().flatten().flat_map(|a| a.get("vaults").and_then(Value::as_array).into_iter().flatten());
    for vault in vaults {
        for it in vault.get("items").and_then(Value::as_array).into_iter().flatten() {
            if s(it, "state") == "trashed" {
                continue;
            }
            // 001: ログイン、003: 安全なメモ、005: パスワード。それ以外（カード・ID など）は読み飛ばす。
            let category = s(it, "categoryUuid");
            if !matches!(category, "001" | "003" | "005") {
                skipped += 1;
                continue;
            }
            let overview = it.get("overview").unwrap_or(&Value::Null);
            let details = it.get("details").unwrap_or(&Value::Null);
            let (mut username, mut password) = ("", s(details, "password"));
            for field in details.get("loginFields").and_then(Value::as_array).into_iter().flatten() {
                match s(field, "designation") {
                    "username" if username.is_empty() => username = s(field, "value"),
                    "password" if password.is_empty() => password = s(field, "value"),
                    _ => {}
                }
            }
            let mut urls: Vec<&str> = overview.get("urls").and_then(Value::as_array).into_iter().flatten().map(|u| s(u, "url")).filter(|u| !u.is_empty()).collect();
            let main_url = match s(overview, "url") {
                "" => urls.first().copied().unwrap_or(""),
                u => u,
            };
            urls.retain(|u| *u != main_url);
            let mut notes = Zeroizing::new(s(details, "notesPlain").to_string());
            append_note(&mut notes, i18n::tr!("ほかの URL", "Other URLs"), &urls.join(" "));
            let mut totp = "";
            for field in details.get("sections").and_then(Value::as_array).into_iter().flatten().flat_map(|sec| sec.get("fields").and_then(Value::as_array).into_iter().flatten()) {
                let value = field.get("value").unwrap_or(&Value::Null);
                if let Some(code) = value.get("totp").and_then(Value::as_str) {
                    if totp.is_empty() {
                        totp = code;
                        continue;
                    }
                }
                // 独自の欄は、文字・隠した文字・URL・メールなど、文字列の値だけをメモに残す。
                if let Some(text) = value.as_object().and_then(|o| o.values().find_map(Value::as_str)) {
                    append_note(&mut notes, s(field, "title"), text);
                }
            }
            match item(s(overview, "title"), main_url, username, password, &notes, totp) {
                Some(item) => items.push(item),
                None => skipped += 1,
            }
        }
    }
    (Source::OnePassword, items, skipped)
}

// ---- zip ----

fn parse_zip(bytes: &[u8]) -> Result<(Source, Vec<ItemInput>, usize), ImportError> {
    let broken = || ImportError::Broken(i18n::tr!("zip ファイルを開けません。", "Couldn't open the zip file.").into());
    let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).map_err(|_| broken())?;
    let names: Vec<String> = archive.file_names().filter_map(|n| n.ok().map(|n| n.into_owned())).collect();
    // 1PUX は export.data、Proton Pass は data.json、Dashlane は credentials.csv を持つ。
    let pick = names
        .iter()
        .find(|n| n.ends_with("export.data"))
        .or_else(|| names.iter().find(|n| n.ends_with("data.json")))
        .or_else(|| names.iter().find(|n| n.ends_with("credentials.csv")))
        .or_else(|| names.iter().find(|n| n.to_lowercase().ends_with(".json")))
        .or_else(|| names.iter().find(|n| n.to_lowercase().ends_with(".csv")))
        .cloned()
        .ok_or_else(|| ImportError::Unsupported(i18n::tr!("zip の中に、読めるファイルがありません。", "The zip has no file that can be read.").into()))?;
    // Dashlane は、ログイン情報（credentials.csv）とメモ（securenotes.csv）を分けて入れる。
    if pick.ends_with("credentials.csv") {
        let (source, mut items, mut skipped) = read_zip_csv(&mut archive, &pick)?;
        if let Some(notes) = names.iter().find(|n| n.ends_with("securenotes.csv")).cloned() {
            if let Ok((_, more, more_skipped)) = read_zip_csv(&mut archive, &notes) {
                items.extend(more);
                skipped += more_skipped;
            }
        }
        return Ok((if source == Source::Csv { Source::Dashlane } else { source }, items, skipped));
    }
    let text = read_zip_entry(&mut archive, &pick)?;
    let (source, items, skipped) = if pick.to_lowercase().ends_with(".csv") { parse_csv(&text)? } else { parse_json(&text)? };
    // Dashlane の zip の CSV は、見出しから Dashlane と分かる。
    Ok((source, items, skipped))
}

fn read_zip_entry(archive: &mut zip::ZipArchive<Cursor<&[u8]>>, name: &str) -> Result<Zeroizing<String>, ImportError> {
    let broken = || ImportError::Broken(i18n::tr!("zip ファイルを開けません。", "Couldn't open the zip file.").into());
    let mut entry = archive.by_name(name).map_err(|_| broken())?;
    if entry.encrypted() {
        return Err(ImportError::Encrypted(
            i18n::tr!("パスワード付きの zip は読めません。暗号化しないで書き出し直してください。", "Password-protected zips can't be read. Export again without encryption.").into(),
        ));
    }
    if entry.size() > MAX_UNZIPPED_BYTES {
        return Err(ImportError::TooLarge(i18n::tr!("zip の中身が大きすぎます。", "The zip's contents are too large.").into()));
    }
    let mut inner = Zeroizing::new(Vec::new());
    entry.by_ref().take(MAX_UNZIPPED_BYTES).read_to_end(&mut inner).map_err(|_| broken())?;
    Ok(text_of(&inner))
}

fn read_zip_csv(archive: &mut zip::ZipArchive<Cursor<&[u8]>>, name: &str) -> Result<(Source, Vec<ItemInput>, usize), ImportError> {
    parse_csv(&read_zip_entry(archive, name)?)
}

mod cxf;
pub mod merge;

#[cfg(test)]
mod tests;
