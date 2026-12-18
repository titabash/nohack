//! よく使うサービスのロゴ（Simple Icons から選んだもの）を、項目の URL から引く。
//!
//! ロゴはアプリに同梱しているので、引くときに通信はしない。どのサイトに登録しているかは外に出ない。
//! 色は、暗い画面の上で見えるように整えてから返す（暗すぎるブランド色は明るい字にする）。

mod data;

/// 同梱しているロゴ 1 つ。
pub struct Brand {
    pub slug: &'static str,
    pub title: &'static str,
    /// ブランドの色（# なしの 6 桁）。
    pub hex: &'static str,
    /// 24×24 の SVG の path（d 属性）。
    pub path: &'static str,
    /// このロゴを出すサイト。サブドメインにも当たる。
    pub domains: &'static [&'static str],
}

/// 画面に出すロゴ。色は「#RRGGBB」。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrandIcon {
    pub slug: String,
    pub title: String,
    /// 24×24 の SVG の path。
    pub path: String,
    /// ロゴの色。
    pub fg: String,
    /// ロゴを置く箱の色。
    pub bg: String,
}

/// URL（またはホスト名）からロゴを引く。一番長く一致したサイトのものを返す。
pub fn lookup(url: &str) -> Option<BrandIcon> {
    let host = host_of(url)?;
    let mut best: Option<(&Brand, usize)> = None;
    for brand in data::BRANDS {
        for domain in brand.domains {
            let hit = host == *domain || host.strip_suffix(domain).is_some_and(|rest| rest.ends_with('.'));
            if hit && best.is_none_or(|(_, len)| domain.len() > len) {
                best = Some((brand, domain.len()));
            }
        }
    }
    best.map(|(brand, _)| icon(brand))
}

/// 同梱しているロゴの数。
pub fn count() -> usize {
    data::BRANDS.len()
}

fn icon(brand: &Brand) -> BrandIcon {
    let rgb = parse_hex(brand.hex).unwrap_or((0xe9, 0xee, 0xf0));
    // 画面の面（#0F1314）にブランド色を 18% 混ぜた箱。暗すぎる色は、明るい字と灰色の箱にする。
    let (fg, bg) = if luminance(rgb) < 0.08 {
        ((0xe9, 0xee, 0xf0), (0x1f, 0x26, 0x29))
    } else {
        (rgb, mix(rgb, (0x0f, 0x13, 0x14), 0.18))
    };
    BrandIcon { slug: brand.slug.into(), title: brand.title.into(), path: brand.path.into(), fg: to_hex(fg), bg: to_hex(bg) }
}

/// 「https://www.Example.com:443/login」→「example.com」。
fn host_of(url: &str) -> Option<String> {
    let url = url.trim();
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let authority = rest.split(['/', '?', '#']).next()?;
    let authority = authority.rsplit_once('@').map_or(authority, |(_, host)| host);
    let host = if authority.starts_with('[') { authority } else { authority.split(':').next()? };
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    let host = host.strip_prefix("www.").map(str::to_string).unwrap_or(host);
    (!host.is_empty()).then_some(host)
}

fn parse_hex(hex: &str) -> Option<(u8, u8, u8)> {
    let v = u32::from_str_radix(hex, 16).ok()?;
    (hex.len() == 6).then_some(((v >> 16) as u8, (v >> 8) as u8, v as u8))
}

fn luminance((r, g, b): (u8, u8, u8)) -> f64 {
    let c = |v: u8| {
        let v = v as f64 / 255.0;
        if v <= 0.03928 { v / 12.92 } else { ((v + 0.055) / 1.055).powf(2.4) }
    };
    0.2126 * c(r) + 0.7152 * c(g) + 0.0722 * c(b)
}

fn mix(a: (u8, u8, u8), b: (u8, u8, u8), t: f64) -> (u8, u8, u8) {
    let m = |x: u8, y: u8| (x as f64 * t + y as f64 * (1.0 - t)).round() as u8;
    (m(a.0, b.0), m(a.1, b.1), m(a.2, b.2))
}

fn to_hex((r, g, b): (u8, u8, u8)) -> String {
    format!("#{r:02X}{g:02X}{b:02X}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn finds_by_host_and_subdomain() {
        assert_eq!(lookup("https://github.com/login").unwrap().slug, "github");
        assert_eq!(lookup("https://www.GitHub.com").unwrap().slug, "github");
        assert_eq!(lookup("gist.github.com").unwrap().slug, "github");
        assert_eq!(lookup("https://user:pw@github.com:443/x").unwrap().slug, "github");
    }

    #[test]
    fn prefers_the_longest_match() {
        assert_eq!(lookup("https://mail.google.com").unwrap().slug, "gmail");
        assert_eq!(lookup("https://accounts.google.com").unwrap().slug, "google");
    }

    #[test]
    fn does_not_match_lookalikes() {
        assert!(lookup("https://github.com.evil.example").is_none());
        assert!(lookup("https://notgithub.com").is_none());
        assert!(lookup("").is_none());
        assert!(lookup("https://intranet.example").is_none());
    }

    #[test]
    fn dark_brands_get_a_light_glyph() {
        let github = lookup("github.com").unwrap();
        assert_eq!(github.fg, "#E9EEF0");
        let spotify = lookup("spotify.com").unwrap();
        assert_eq!(spotify.fg, "#1ED760");
        assert!(spotify.bg.starts_with('#') && spotify.bg.len() == 7);
    }

    #[test]
    fn every_brand_is_well_formed() {
        assert!(count() > 100);
        for brand in data::BRANDS {
            assert!(parse_hex(brand.hex).is_some(), "{}", brand.slug);
            assert!(!brand.path.is_empty() && !brand.domains.is_empty(), "{}", brand.slug);
            for domain in brand.domains {
                assert_eq!(*domain, domain.to_ascii_lowercase(), "{}", brand.slug);
                assert!(!domain.contains('/'), "{}", brand.slug);
            }
        }
    }
}
