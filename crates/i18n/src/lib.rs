//! 表示言語。アプリが起動時に端末の言語を渡し（`set_language`）、文言は `tr!("日本語", "English")` で選ぶ。
//!
//! 文言を呼ぶ場所に対で書くのは、意味と訳を離さないため。言語を足すときは `Lang` と `tr!` を広げる。

use std::sync::atomic::{AtomicU8, Ordering};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Lang {
    Ja,
    En,
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

/// BCP 47 の言語タグ（"ja-JP"、"en"、"ja_JP.UTF-8" など）から決める。日本語以外は英語。
pub fn parse(tag: &str) -> Lang {
    let primary = tag.trim().split(['-', '_', '.']).next().unwrap_or("").to_ascii_lowercase();
    if primary == "ja" {
        Lang::Ja
    } else {
        Lang::En
    }
}

pub fn set_language(tag: &str) {
    set(parse(tag));
}

pub fn set(lang: Lang) {
    CURRENT.store(if lang == Lang::Ja { 1 } else { 2 }, Ordering::Relaxed);
}

/// いまの言語。まだ決まっていなければ、環境変数（LANG など）から決める。
pub fn current() -> Lang {
    match CURRENT.load(Ordering::Relaxed) {
        1 => Lang::Ja,
        2 => Lang::En,
        _ => {
            let lang = from_env();
            set(lang);
            lang
        }
    }
}

pub fn is_ja() -> bool {
    current() == Lang::Ja
}

/// いまの言語の BCP 47 タグ。
pub fn tag() -> &'static str {
    if is_ja() {
        "ja"
    } else {
        "en"
    }
}

fn from_env() -> Lang {
    #[cfg(not(target_arch = "wasm32"))]
    for key in ["LC_ALL", "LC_MESSAGES", "LANG", "LANGUAGE"] {
        if let Ok(value) = std::env::var(key) {
            if !value.is_empty() && value != "C" && value != "POSIX" {
                return parse(&value);
            }
        }
    }
    Lang::En
}

/// `tr!("日本語", "English")`。`format!` と同じ引数も取れる: `tr!("{n} 件", "{n} items", n = 3)`。
#[macro_export]
macro_rules! tr {
    ($ja:literal, $en:literal $(,)?) => {
        if $crate::is_ja() { $ja } else { $en }
    };
    ($ja:literal, $en:literal, $($arg:tt)+) => {
        if $crate::is_ja() { format!($ja, $($arg)+) } else { format!($en, $($arg)+) }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tags_are_read() {
        assert_eq!(parse("ja-JP"), Lang::Ja);
        assert_eq!(parse("ja_JP.UTF-8"), Lang::Ja);
        assert_eq!(parse("JA"), Lang::Ja);
        assert_eq!(parse("en-US"), Lang::En);
        assert_eq!(parse("fr"), Lang::En);
        assert_eq!(parse(""), Lang::En);
    }

    #[test]
    fn the_macro_picks_and_formats() {
        set(Lang::Ja);
        assert_eq!(tr!("はい", "Yes"), "はい");
        assert_eq!(tr!("{n} 件", "{n} items", n = 3), "3 件");
        set(Lang::En);
        assert_eq!(tr!("はい", "Yes"), "Yes");
        assert_eq!(tr!("{n} 件", "{n} items", n = 3), "3 items");
        assert_eq!(tag(), "en");
    }
}
