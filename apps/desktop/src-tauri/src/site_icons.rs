//! 項目のアイコン。
//!
//! - よく使うサービスは、同梱のロゴ（brand-icons）を出す。通信はしない。
//! - それ以外は、そのサイト自身から favicon を 1 回だけ取り、作り直した PNG を Vault に暗号化して持つ。
//!   他社のアイコン用サービスは使わない（保存しているサイトの一覧が渡らないように）。

use std::collections::HashSet;
use std::io::Read;
use std::sync::Mutex;
use std::time::Duration;

use serde::Serialize;
use vault_core::ItemSummary;

/// 画面に渡す項目。ItemSummary に、ロゴとアイコンを足したもの。
#[derive(Serialize)]
pub struct ItemView {
    pub id: String,
    pub title: String,
    pub username: String,
    pub url: String,
    pub has_totp: bool,
    pub has_passkey: bool,
    pub updated_at: u64,
    pub brand: Option<Brand>,
    /// サイトから取ったアイコン（data: の URL）。なければ空。
    pub icon: String,
}

/// 同梱のロゴ。path は 24×24 の SVG の d 属性。
#[derive(Serialize, Clone)]
pub struct Brand {
    pub path: String,
    pub fg: String,
    pub bg: String,
}

pub fn brand(url: &str) -> Option<Brand> {
    brand_icons::lookup(url).map(|b| Brand { path: b.path, fg: b.fg, bg: b.bg })
}

pub fn data_url(png: &[u8]) -> String {
    if png.is_empty() {
        String::new()
    } else {
        format!("data:image/png;base64,{}", base64(png))
    }
}

pub fn view(item: ItemSummary) -> ItemView {
    ItemView {
        brand: brand(&item.url),
        icon: data_url(&item.icon),
        id: item.id.clone(),
        title: item.title.clone(),
        username: item.username.clone(),
        url: item.url.clone(),
        has_totp: item.has_totp,
        has_passkey: item.has_passkey,
        updated_at: item.updated_at,
    }
}

/// アイコンを取りに行くべき項目か（ロゴがなく、まだアイコンもない）。
pub fn wants_icon(item: &ItemSummary) -> bool {
    item.icon.is_empty() && brand_icons::lookup(&item.url).is_none() && site_icon::home_page(&item.url).is_some()
}

/// この起動の間に、もう試したサイト。取れなかったサイトに何度も行かない。
static TRIED: Mutex<Option<HashSet<String>>> = Mutex::new(None);

/// まだ試していなければ印を付けて true。
pub fn first_try(home: &str) -> bool {
    let mut tried = TRIED.lock().unwrap_or_else(|e| e.into_inner());
    tried.get_or_insert_with(HashSet::new).insert(home.to_string())
}

/// サイトのアイコンを取り、作り直した PNG を返す。取れなければ None。
pub fn fetch(url: &str) -> Option<Vec<u8>> {
    let home = site_icon::home_page(url)?;
    let _ = rustls::crypto::ring::default_provider().install_default();
    let client = reqwest::blocking::Client::builder()
        .timeout(Duration::from_secs(8))
        .user_agent("Mozilla/5.0 NoHack")
        // 転送は https のあいだだけ、5 回まで。
        .redirect(reqwest::redirect::Policy::custom(|attempt| {
            if attempt.previous().len() >= 5 || attempt.url().scheme() != "https" {
                attempt.stop()
            } else {
                attempt.follow()
            }
        }))
        .https_only(true)
        .build()
        .ok()?;
    let (page, html) = match get(&client, &home) {
        Some((final_url, body)) => (final_url, String::from_utf8_lossy(&body).into_owned()),
        // ページが開けなくても、決まった場所は試す。
        None => (home.clone(), String::new()),
    };
    site_icon::candidates(&page, &html).into_iter().find_map(|candidate| get(&client, &candidate).and_then(|(_, body)| site_icon::sanitize(&body)))
}

fn get(client: &reqwest::blocking::Client, url: &str) -> Option<(String, Vec<u8>)> {
    let response = client.get(url).send().ok()?;
    if !response.status().is_success() {
        return None;
    }
    let final_url = response.url().to_string();
    let mut body = Vec::new();
    response.take(site_icon::MAX_BYTES as u64 + 1).read_to_end(&mut body).ok()?;
    (body.len() <= site_icon::MAX_BYTES).then_some((final_url, body))
}

fn base64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = (chunk[0] as u32) << 16 | (*chunk.get(1).unwrap_or(&0) as u32) << 8 | *chunk.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(T[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 実際のサイトから取る（通信するので普段は走らせない）: cargo test -p desktop live_fetch -- --ignored
    #[test]
    #[ignore]
    fn live_fetch() {
        for url in ["https://www.wikipedia.org/", "https://www.rakuten-bank.co.jp/", "https://slack.com/"] {
            let png = fetch(url);
            eprintln!("{url}: {:?} bytes", png.as_ref().map(Vec::len));
            let png = png.expect("icon");
            assert!(png.starts_with(b"\x89PNG") && png.len() <= vault_core::MAX_ICON_BYTES);
            if let Ok(dir) = std::env::var("NOHACK_ICON_DUMP") {
                let name = url.trim_start_matches("https://").trim_end_matches('/').replace('/', "_");
                std::fs::write(format!("{dir}/{name}.png"), &png).unwrap();
            }
        }
    }

    #[test]
    fn base64_matches_the_standard() {
        assert_eq!(base64(b""), "");
        assert_eq!(base64(b"f"), "Zg==");
        assert_eq!(base64(b"fo"), "Zm8=");
        assert_eq!(base64(b"foo"), "Zm9v");
        assert_eq!(base64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn known_services_get_a_logo_and_no_fetch() {
        assert!(brand("https://github.com").is_some());
        let item = ItemSummary {
            id: "1".into(),
            title: "GitHub".into(),
            username: String::new(),
            url: "https://github.com".into(),
            has_totp: false,
            has_passkey: false,
            icon: Vec::new(),
            updated_at: 0,
        };
        assert!(!wants_icon(&item));
        let other = ItemSummary { url: "https://intranet".into(), ..item };
        assert!(!wants_icon(&other));
    }
}
