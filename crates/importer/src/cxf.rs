//! FIDO Credential Exchange Format（CXF 1.0）を読む。
//!
//! iOS / macOS 26 の ASCredentialImportManager と、Android の Credential Exchange が渡す JSON。
//! パスワード・パスキー（秘密鍵ごと）・確認コード（2FA）・メモを受け取る。カードや住所などは読み飛ばす。
//! 鍵の名前は仕様（`username`・`credentialId` など）に加えて、別の書き方（`userName` など）も受け付ける。

use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use serde_json::Value;
use zeroize::Zeroizing;

use crate::{append_note, item, Incoming};

/// CXF の JSON か（最上位に accounts の配列があり、書き出し元の識別子がある）。
pub(crate) fn looks_like(root: &Value) -> bool {
    root.get("accounts").is_some_and(Value::is_array)
        && ["exporterRpId", "exporterRelyingPartyIdentifier", "exporterDisplayName"].iter().any(|k| root.get(*k).is_some())
}

/// 書き出し元の名前（「Bitwarden」など）。
pub(crate) fn exporter(root: &Value) -> String {
    text(root, &["exporterDisplayName", "exporterRpId", "exporterRelyingPartyIdentifier"]).to_string()
}

/// 項目と、読み飛ばした数。
pub(crate) fn parse(root: &Value) -> (Vec<Incoming>, usize) {
    let mut out = Vec::new();
    let mut skipped = 0;
    for account in root.get("accounts").and_then(Value::as_array).into_iter().flatten() {
        for entry in account.get("items").and_then(Value::as_array).into_iter().flatten() {
            match read_item(entry) {
                Some(found) => out.push(found),
                None => skipped += 1,
            }
        }
    }
    (out, skipped)
}

fn read_item(entry: &Value) -> Option<Incoming> {
    let title = text(entry, &["title"]);
    let urls: Vec<String> = entry
        .get("scope")
        .and_then(|s| s.get("urls"))
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .filter_map(|u| u.as_str().map(str::to_owned))
        .filter(|u| !u.trim().is_empty())
        .collect();
    let android = entry
        .get("scope")
        .and_then(|s| s.get("androidApps"))
        .and_then(Value::as_array)
        .and_then(|apps| apps.first())
        .map(|app| text(app, &["bundleId", "bundleID", "packageName"]).to_string())
        .unwrap_or_default();
    let created = number(entry, &["creationAt", "created"]);

    let (mut username, mut password) = (String::new(), Zeroizing::new(String::new()));
    let mut totp = Zeroizing::new(String::new());
    let mut notes = Zeroizing::new(String::new());
    let mut passkeys = Vec::new();
    let mut rp_for_url = String::new();

    for credential in entry.get("credentials").and_then(Value::as_array).into_iter().flatten() {
        match kind(credential).as_str() {
            "basic-auth" | "basicauth" => {
                if password.is_empty() {
                    username = field(credential, &["username", "userName"]).to_string();
                    *password = field(credential, &["password"]).to_string();
                } else {
                    // 2 つ目以降のパスワードは、なくさないようにメモへ。
                    let extra = format!("{} / {}", field(credential, &["username", "userName"]), field(credential, &["password"]));
                    append_note(&mut notes, i18n::tr!("ほかのログイン情報", "Other sign-in"), &extra);
                }
            }
            "passkey" => {
                if let Some(p) = read_passkey(credential, created) {
                    if username.is_empty() {
                        username = p.user_name.clone();
                    }
                    if rp_for_url.is_empty() {
                        rp_for_url = p.rp_id.clone();
                    }
                    passkeys.push(p);
                }
            }
            "totp" => {
                if totp.is_empty() {
                    *totp = totp_uri(credential, title);
                }
            }
            "note" => append_note(&mut notes, "", field(credential, &["content", "note"])),
            "custom-fields" | "customfields" => {
                for f in credential.get("fields").and_then(Value::as_array).into_iter().flatten() {
                    let label = text(f, &["label"]);
                    append_note(&mut notes, if label.is_empty() { i18n::tr!("項目", "Field") } else { label }, &value_of(f));
                }
            }
            _ => {}
        }
    }

    let url = urls
        .first()
        .cloned()
        .or_else(|| (!rp_for_url.is_empty()).then(|| format!("https://{rp_for_url}")))
        .or_else(|| (!android.is_empty()).then(|| format!("android://{android}")))
        .unwrap_or_default();
    if urls.len() > 1 {
        append_note(&mut notes, i18n::tr!("ほかの URL", "Other URLs"), &urls[1..].join(" "));
    }
    let title = if title.trim().is_empty() && !android.is_empty() && url.starts_with("android://") { android.as_str() } else { title };
    let found = match item(title, &url, &username, &password, &notes, &totp) {
        Some(found) => found,
        // パスキーだけで、ユーザー名もない項目。
        None if !passkeys.is_empty() => vault_core::ItemInput {
            title: if title.trim().is_empty() { crate::host_of(&url) } else { title.trim().to_string() },
            username: username.clone(),
            url: url.clone(),
            password: String::new(),
            notes: String::new(),
            totp: String::new(),
        },
        None => return None,
    };
    Some(Incoming { item: found, passkeys })
}

fn read_passkey(c: &Value, created: u64) -> Option<passkey::Passkey> {
    let credential_id = bytes(text(c, &["credentialId", "credentialID"]))?;
    let key = Zeroizing::new(bytes(text(c, &["key", "privateKey"]))?);
    let user_handle = bytes(text(c, &["userHandle"])).unwrap_or_default();
    let user_name = text(c, &["username", "userName"]);
    let display = text(c, &["userDisplayName", "displayName"]);
    passkey::Passkey::import(&credential_id, text(c, &["rpId", "relyingPartyIdentifier"]), &user_handle, user_name, display, &key, created).ok()
}

/// otpauth:// の URI を作る。
fn totp_uri(c: &Value, title: &str) -> String {
    let secret = text(c, &["secret"]).replace(['=', ' '], "");
    if secret.is_empty() {
        return String::new();
    }
    // 仕様では Base32。base64url で来たら Base32 に直す。
    let secret = if secret.chars().all(|ch| ch.is_ascii_uppercase() || ('2'..='7').contains(&ch)) {
        secret
    } else if let Some(raw) = bytes(&secret) {
        base32(&raw)
    } else {
        secret.to_uppercase()
    };
    let issuer = text(c, &["issuer"]);
    let label = match (issuer.is_empty(), text(c, &["username", "userName"])) {
        (false, user) if !user.is_empty() => format!("{issuer}:{user}"),
        (false, _) => issuer.to_string(),
        (true, user) if !user.is_empty() => user.to_string(),
        _ => title.to_string(),
    };
    let mut uri = format!("otpauth://totp/{}?secret={secret}", url::form_urlencoded::byte_serialize(label.as_bytes()).collect::<String>().replace('+', "%20"));
    if let Some(period) = c.get("period").and_then(Value::as_u64) {
        uri.push_str(&format!("&period={period}"));
    }
    if let Some(digits) = c.get("digits").and_then(Value::as_u64) {
        uri.push_str(&format!("&digits={digits}"));
    }
    let algorithm = text(c, &["algorithm"]).to_ascii_uppercase();
    if !algorithm.is_empty() {
        uri.push_str(&format!("&algorithm={algorithm}"));
    }
    if !issuer.is_empty() {
        uri.push_str(&format!("&issuer={}", url::form_urlencoded::byte_serialize(issuer.as_bytes()).collect::<String>()));
    }
    uri
}

fn base32(data: &[u8]) -> String {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let mut out = String::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    for &b in data {
        buffer = (buffer << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            out.push(ALPHABET[((buffer >> (bits - 5)) & 31) as usize] as char);
            bits -= 5;
        }
    }
    if bits > 0 {
        out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// 資格情報の種類（"basic-auth" など）。Swift の Codable が入れ子で書く形（{"basicAuthentication": {...}}）は呼び出し側で平らにする。
fn kind(c: &Value) -> String {
    text(c, &["type"]).to_ascii_lowercase()
}

/// 編集可能な欄（{"fieldType": "...", "value": "..."}）か、ただの文字列。
fn field<'a>(v: &'a Value, keys: &[&str]) -> &'a str {
    keys.iter().find_map(|k| v.get(*k)).map_or("", |f| f.get("value").and_then(Value::as_str).or_else(|| f.as_str()).unwrap_or(""))
}

fn value_of(f: &Value) -> String {
    match f.get("value") {
        Some(Value::String(s)) => s.clone(),
        Some(Value::Number(n)) => n.to_string(),
        Some(Value::Bool(b)) => b.to_string(),
        _ => String::new(),
    }
}

fn text<'a>(v: &'a Value, keys: &[&str]) -> &'a str {
    keys.iter().find_map(|k| v.get(*k).and_then(Value::as_str)).unwrap_or("")
}

fn number(v: &Value, keys: &[&str]) -> u64 {
    keys.iter().find_map(|k| v.get(*k).and_then(Value::as_u64)).unwrap_or(0)
}

/// base64url（仕様）か、標準の base64。
fn bytes(s: &str) -> Option<Vec<u8>> {
    let s = s.trim().trim_end_matches('=');
    if s.is_empty() {
        return None;
    }
    URL_SAFE_NO_PAD.decode(s).ok().or_else(|| STANDARD.decode(format!("{s}{}", "=".repeat((4 - s.len() % 4) % 4))).ok())
}
