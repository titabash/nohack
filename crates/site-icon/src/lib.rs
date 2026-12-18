//! サイトのアイコン（favicon）を、安全な小さい PNG に作り直す。
//!
//! - 取り先は、そのサイト自身だけ（他社のアイコン用サービスは使わない）。通信は各アプリが行う。
//! - 受け取ったバイト列はそのまま描かない。画素に戻してから 64×64 の PNG に作り直す。
//!   SVG は読まない（スクリプトや外部参照を含みうるため）。
//! - 大きすぎる画像は、開く前に断る。

use std::io::Cursor;

use image::{imageops::FilterType, DynamicImage, ImageFormat, ImageReader, Limits};

/// 作り直した PNG の一辺。
pub const SIZE: u32 = 64;
/// 取ってきてよい大きさの上限（ページ・画像とも）。
pub const MAX_BYTES: usize = 512 * 1024;

/// 取ってきた画像を確かめ、64×64 の PNG にする。画像でない・壊れている・大きすぎるときは None。
pub fn sanitize(bytes: &[u8]) -> Option<Vec<u8>> {
    if bytes.is_empty() || bytes.len() > MAX_BYTES {
        return None;
    }
    let format = image::guess_format(bytes).ok()?;
    if !matches!(format, ImageFormat::Png | ImageFormat::Ico | ImageFormat::Jpeg | ImageFormat::Gif | ImageFormat::WebP | ImageFormat::Bmp) {
        return None;
    }
    let mut reader = ImageReader::with_format(Cursor::new(bytes), format);
    let mut limits = Limits::default();
    limits.max_image_width = Some(1024);
    limits.max_image_height = Some(1024);
    limits.max_alloc = Some(16 * 1024 * 1024);
    reader.limits(limits);
    let image = reader.decode().ok()?;
    if image.width() < 16 || image.height() < 16 {
        return None;
    }
    // 正方形に収める（余白は透明）。
    let fitted = image.resize(SIZE, SIZE, FilterType::Lanczos3).to_rgba8();
    let mut canvas = image::RgbaImage::new(SIZE, SIZE);
    let x = (SIZE - fitted.width()) / 2;
    let y = (SIZE - fitted.height()) / 2;
    image::imageops::overlay(&mut canvas, &fitted, x as i64, y as i64);
    let mut out = Vec::new();
    DynamicImage::ImageRgba8(canvas).write_to(&mut Cursor::new(&mut out), ImageFormat::Png).ok()?;
    Some(out)
}

/// 見出しに出すサイト名。登録ドメイン（`accounts.google.com` → `google.com`、
/// `a.b.example.co.jp` → `example.co.jp`）。偽サイトを見分ける決め手になる部分だけを大きく見せるため。
/// ホスト名が取れないとき、IP アドレス、公開サフィックスそのものはホスト名（または元の文字列）を返す。
pub fn site_name(url: &str) -> String {
    let trimmed = url.trim();
    let rest = trimmed.split_once("://").map_or(trimmed, |(_, r)| r);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h);
    let host = if host.starts_with('[') { host } else { host.split(':').next().unwrap_or("") };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return trimmed.to_string();
    }
    if host.starts_with('[') || host.parse::<std::net::Ipv4Addr>().is_ok() {
        return host;
    }
    psl::domain_str(&host).map(str::to_string).unwrap_or(host)
}

/// 項目の URL から、アイコンを探しに行くページ（そのサイトの最上位）を作る。https だけ。
pub fn home_page(url: &str) -> Option<String> {
    let url = url.trim();
    let (scheme, rest) = url.split_once("://").unwrap_or(("https", url));
    // https か http（http は https に上げて取りに行く）だけ。
    if !(scheme.eq_ignore_ascii_case("https") || scheme.eq_ignore_ascii_case("http")) {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    let host = authority.rsplit_once('@').map_or(authority, |(_, h)| h).to_ascii_lowercase();
    let name = host.split(':').next().unwrap_or("");
    // 手元や社内の名前（ドットのない名前・IP アドレス）には取りに行かない。
    if !name.contains('.') || name.parse::<std::net::IpAddr>().is_ok() || name.ends_with(".local") || name.ends_with(".internal") {
        return None;
    }
    Some(format!("https://{host}/"))
}

/// ページの HTML から、アイコンの候補の URL を、よさそうな順に返す。https の URL だけ。
/// 最後に、決まった場所（/apple-touch-icon.png、/favicon.ico）を足す。
pub fn candidates(page_url: &str, html: &str) -> Vec<String> {
    let Some(origin) = origin_of(page_url) else { return Vec::new() };
    // 文字の途中では切らない（多バイト文字のページで落ちないように）。
    let mut end = html.len().min(MAX_BYTES);
    while !html.is_char_boundary(end) {
        end -= 1;
    }
    let head = &html[..end];
    let mut found: Vec<(i32, String)> = Vec::new();
    let lower = head.to_ascii_lowercase();
    let mut at = 0;
    while let Some(start) = lower[at..].find("<link") {
        let start = at + start;
        let end = lower[start..].find('>').map_or(lower.len(), |e| start + e);
        let tag = &head[start..end];
        let tag_lower = &lower[start..end];
        at = end;
        let Some(rel) = attr(tag, tag_lower, "rel") else { continue };
        let rel = rel.to_ascii_lowercase();
        let score = if rel.contains("apple-touch-icon") {
            3
        } else if rel.split_whitespace().any(|r| r == "icon") {
            2
        } else {
            continue;
        };
        let Some(href) = attr(tag, tag_lower, "href") else { continue };
        let kind = attr(tag, tag_lower, "type").unwrap_or_default().to_ascii_lowercase();
        if kind.contains("svg") || href.to_ascii_lowercase().ends_with(".svg") || href.starts_with("data:") {
            continue;
        }
        // 大きい画像を先に試す。
        let size = attr(tag, tag_lower, "sizes").and_then(|s| s.split('x').next().and_then(|n| n.trim().parse::<i32>().ok())).unwrap_or(0);
        if let Some(url) = resolve(&origin, &href) {
            found.push((score * 1000 + size.min(512), url));
        }
    }
    found.sort_by_key(|f| std::cmp::Reverse(f.0));
    let mut out: Vec<String> = Vec::new();
    for url in found.into_iter().map(|(_, u)| u).chain([format!("{origin}/apple-touch-icon.png"), format!("{origin}/favicon.ico")]) {
        if !out.contains(&url) {
            out.push(url);
        }
        if out.len() >= 6 {
            break;
        }
    }
    out
}

fn origin_of(url: &str) -> Option<String> {
    let (scheme, rest) = url.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let authority = rest.split(['/', '?', '#']).next()?;
    (!authority.is_empty()).then(|| format!("https://{}", authority.to_ascii_lowercase()))
}

fn resolve(origin: &str, href: &str) -> Option<String> {
    let href = href.trim();
    let url = if let Some(rest) = href.strip_prefix("//") {
        format!("https://{rest}")
    } else if href.contains("://") {
        href.to_string()
    } else if href.starts_with('/') {
        format!("{origin}{href}")
    } else {
        format!("{origin}/{href}")
    };
    // https だけ。改行などの混じった値は使わない。
    (url.starts_with("https://") && !url.chars().any(|c| c.is_control() || c == ' ')).then_some(url)
}

/// 属性の値を取り出す（引用符あり・なしの両方）。
fn attr(tag: &str, tag_lower: &str, name: &str) -> Option<String> {
    let mut at = 0;
    while let Some(pos) = tag_lower[at..].find(name) {
        let pos = at + pos;
        at = pos + name.len();
        let before = tag_lower[..pos].chars().last();
        if !before.is_some_and(|c| c.is_whitespace()) {
            continue;
        }
        let rest = tag[at..].trim_start();
        let Some(rest) = rest.strip_prefix('=') else { continue };
        let rest = rest.trim_start();
        let value = match rest.chars().next()? {
            q @ ('"' | '\'') => rest[1..].split(q).next()?,
            _ => rest.split(|c: char| c.is_whitespace() || c == '>').next()?,
        };
        return Some(value.replace("&amp;", "&"));
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn site_name_is_the_registrable_domain() {
        assert_eq!(site_name("https://accounts.google.com/signin"), "google.com");
        assert_eq!(site_name("https://accounts.very-long-subdomain.example-company.co.jp/login"), "example-company.co.jp");
        assert_eq!(site_name("https://github.com"), "github.com");
        assert_eq!(site_name("https://user@Login.Example.COM:8443/x"), "example.com");
        assert_eq!(site_name("https://foo.github.io/"), "foo.github.io");
        assert_eq!(site_name("http://192.168.0.1:8080/"), "192.168.0.1");
        assert_eq!(site_name("https://intranet/"), "intranet");
        assert_eq!(site_name(""), "");
    }

    fn png(w: u32, h: u32) -> Vec<u8> {
        let img = image::RgbaImage::from_pixel(w, h, image::Rgba([10, 200, 120, 255]));
        let mut out = Vec::new();
        DynamicImage::ImageRgba8(img).write_to(&mut Cursor::new(&mut out), ImageFormat::Png).unwrap();
        out
    }

    #[test]
    fn rebuilds_images_as_small_png() {
        let out = sanitize(&png(180, 120)).unwrap();
        let back = image::load_from_memory(&out).unwrap();
        assert_eq!((back.width(), back.height()), (SIZE, SIZE));
        assert_eq!(image::guess_format(&out).unwrap(), ImageFormat::Png);
    }

    #[test]
    fn refuses_non_images_svg_and_oversized() {
        assert!(sanitize(b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>").is_none());
        assert!(sanitize(b"<!doctype html><html></html>").is_none());
        assert!(sanitize(&[]).is_none());
        assert!(sanitize(&vec![0u8; MAX_BYTES + 1]).is_none());
        assert!(sanitize(&png(4000, 4000)).is_none());
        assert!(sanitize(&png(8, 8)).is_none());
    }

    #[test]
    fn home_page_only_for_public_https_sites() {
        assert_eq!(home_page("https://github.com/login").as_deref(), Some("https://github.com/"));
        assert_eq!(home_page("github.com").as_deref(), Some("https://github.com/"));
        assert_eq!(home_page("http://example.com/x").as_deref(), Some("https://example.com/"));
        assert!(home_page("https://intranet/").is_none());
        assert!(home_page("https://192.168.1.10/").is_none());
        assert!(home_page("https://printer.local/").is_none());
        assert!(home_page("ftp://example.com/").is_none());
        assert!(home_page("").is_none());
    }

    #[test]
    fn finds_icons_in_html() {
        let html = r#"<html><head>
            <link rel="icon" type="image/svg+xml" href="/icon.svg">
            <link rel="icon" href="/favicon-32.png" sizes="32x32">
            <LINK REL='apple-touch-icon' HREF='https://cdn.example.net/touch.png' sizes='180x180'>
            <link rel="stylesheet" href="/a.css">
            <link rel="icon" href="http://insecure.example/x.png">
            <link rel="shortcut icon" href="//static.example.com/fav.ico">
        </head></html>"#;
        let got = candidates("https://example.com/", html);
        assert_eq!(got[0], "https://cdn.example.net/touch.png");
        assert!(got.contains(&"https://example.com/favicon-32.png".to_string()));
        assert!(got.contains(&"https://static.example.com/fav.ico".to_string()));
        assert!(!got.iter().any(|u| u.ends_with(".svg") || u.starts_with("http://") || u.ends_with(".css")));
        assert_eq!(got.last().unwrap(), "https://example.com/favicon.ico");
    }

    #[test]
    fn falls_back_to_well_known_paths() {
        assert_eq!(candidates("https://example.com/", ""), vec!["https://example.com/apple-touch-icon.png", "https://example.com/favicon.ico"]);
        assert!(candidates("http://example.com/", "").is_empty());
    }
}
