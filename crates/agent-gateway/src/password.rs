//! 新しいアカウントのパスワードを作る。
//!
//! 長さと使える文字は、ページの入力欄の指定（`maxlength`・`minlength`・`passwordrules`）に合わせる。
//! サイトが欄に書いていない決まり（「記号は使えません」など）は、エージェントが画面を読んで伝えられる。
//! エージェントの指定で弱くできる限度は決めておく（[`AGENT_FLOOR`] 文字より短くはしない）。

use browser_protocol::PasswordHints;
use rand_core::{CryptoRng, RngCore};
use zeroize::Zeroizing;

const UPPER: &str = "ABCDEFGHJKLMNPQRSTUVWXYZ";
const LOWER: &str = "abcdefghijkmnopqrstuvwxyz";
const DIGIT: &str = "23456789";
/// 多くのサイトが受け付ける記号。
const SYMBOL: &str = "!@#$%*-_?";

const LENGTH: usize = 20;
const LONGEST: usize = 64;
/// サイトがこれより短いものしか受け付けないなら、作らない。
const SITE_FLOOR: usize = 6;
/// エージェントの指定で短くできる限度。
const AGENT_FLOOR: usize = 12;

/// エージェントが画面から読み取った決まり。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Asked {
    pub max_length: Option<u32>,
    /// 使える記号。空なら、記号を使わない。
    pub symbols: Option<String>,
}

/// パスワードの決まり: 長さと、1 文字は入れる文字の種類。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    length: usize,
    shortest: usize,
    longest: usize,
    classes: Vec<Vec<char>>,
}

/// `passwordrules` 属性（`minlength: 8; required: lower; allowed: [-_];`）から読み取ったもの。
#[derive(Default)]
struct Rules {
    min: Option<usize>,
    max: Option<usize>,
    /// 使える文字の種類。指定がなければ None。
    classes: Option<Classes>,
}

#[derive(Default)]
struct Classes {
    upper: bool,
    lower: bool,
    digit: bool,
    symbols: String,
}

fn parse(rules: &str) -> Rules {
    let mut found = Rules::default();
    // 角かっこの中の「;」や「,」は区切りではない。
    let split = |text: &str, separator: char| -> Vec<String> {
        let (mut parts, mut inside) = (vec![String::new()], false);
        for c in text.chars() {
            match c {
                '[' if !inside => inside = true,
                ']' if inside => inside = false,
                c if c == separator && !inside => {
                    parts.push(String::new());
                    continue;
                }
                _ => {}
            }
            if let Some(last) = parts.last_mut() {
                last.push(c);
            }
        }
        parts
    };
    for rule in split(rules, ';') {
        let Some((name, value)) = rule.split_once(':') else { continue };
        let value = value.trim();
        match name.trim().to_ascii_lowercase().as_str() {
            "minlength" => found.min = value.parse().ok(),
            "maxlength" => found.max = value.parse().ok(),
            "required" | "allowed" => {
                let classes = found.classes.get_or_insert_with(Classes::default);
                for class in split(value, ',') {
                    let class = class.trim();
                    match class.to_ascii_lowercase().as_str() {
                        "upper" => classes.upper = true,
                        "lower" => classes.lower = true,
                        "digit" => classes.digit = true,
                        "special" => classes.symbols.push_str(SYMBOL),
                        "ascii-printable" | "unicode" => {
                            (classes.upper, classes.lower, classes.digit) = (true, true, true);
                            classes.symbols.push_str(SYMBOL);
                        }
                        _ => classes.symbols.extend(class.trim_start_matches('[').trim_end_matches(']').chars().filter(char::is_ascii_punctuation)),
                    }
                }
            }
            _ => {}
        }
    }
    found
}

fn symbols(text: &str) -> Vec<char> {
    let mut symbols: Vec<char> = text.chars().filter(char::is_ascii_punctuation).collect();
    symbols.sort_unstable();
    symbols.dedup();
    symbols
}

impl Policy {
    /// ページの指定とエージェントの指定から決める。安全な長さにできないサイトなら None。
    pub fn new(hints: &PasswordHints, asked: &Asked) -> Option<Self> {
        let rules = parse(&hints.rules);
        let site_max = [hints.max.map(|n| n as usize), rules.max].into_iter().flatten().min().unwrap_or(LONGEST).min(LONGEST);
        if site_max < SITE_FLOOR {
            return None;
        }
        let shortest = [hints.min.map(|n| n as usize), rules.min].into_iter().flatten().max().unwrap_or(0).min(site_max);
        let agent_max = asked.max_length.map_or(LONGEST, |n| (n as usize).max(AGENT_FLOOR));
        let longest = site_max.min(agent_max).max(shortest);
        let classes = rules.classes.unwrap_or(Classes { upper: true, lower: true, digit: true, symbols: SYMBOL.into() });
        let marks = symbols(asked.symbols.as_deref().unwrap_or(&classes.symbols));
        let mut all: Vec<Vec<char>> = [(classes.upper, UPPER), (classes.lower, LOWER), (classes.digit, DIGIT)]
            .into_iter()
            .filter(|(used, _)| *used)
            .map(|(_, set)| set.chars().collect())
            .collect();
        // 文字の種類が分からない指定（記号だけ、など）は、ふつうの英数字を足す。
        if all.is_empty() {
            all = [UPPER, LOWER, DIGIT].iter().map(|set| set.chars().collect()).collect();
        }
        if !marks.is_empty() {
            all.push(marks);
        }
        Some(Self { length: LENGTH.clamp(shortest, longest), shortest, longest, classes: all })
    }

    /// 前に作ったものが、いまの決まりにも合っているか。
    pub fn accepts(&self, password: &str) -> bool {
        let length = password.chars().count();
        (self.shortest..=self.longest).contains(&length)
            && password.chars().all(|c| self.classes.iter().any(|set| set.contains(&c)))
            && self.classes.iter().all(|set| password.chars().any(|c| set.contains(&c)))
    }

    /// 偏りのない乱数で作る。どの種類の文字も、1 つは入る。
    pub fn generate(&self, rng: &mut (impl RngCore + CryptoRng)) -> Zeroizing<String> {
        let all: Vec<char> = self.classes.concat();
        // どれかの種類が入らなかったら、全体を作り直す（場所を決めて入れると、偏りが出る）。
        loop {
            let password: Zeroizing<String> = Zeroizing::new((0..self.length).map(|_| all[below(rng, all.len())]).collect());
            if self.accepts(&password) {
                return password;
            }
        }
    }
}

/// 0 以上 `limit` 未満の、偏りのない乱数。`limit` は 256 以下。
fn below(rng: &mut (impl RngCore + CryptoRng), limit: usize) -> usize {
    let usable = 256 - 256 % limit;
    loop {
        let mut byte = [0u8; 1];
        rng.fill_bytes(&mut byte);
        // 割り切れない分は捨てる（剰余の偏りを避ける）。
        if usize::from(byte[0]) < usable {
            return usize::from(byte[0]) % limit;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    fn hints(min: Option<u32>, max: Option<u32>, rules: &str) -> PasswordHints {
        PasswordHints { min, max, rules: rules.into() }
    }

    fn make(hints: &PasswordHints, asked: &Asked) -> String {
        let policy = Policy::new(hints, asked).unwrap();
        let password = policy.generate(&mut OsRng);
        assert!(policy.accepts(&password));
        password.to_string()
    }

    #[test]
    fn an_ordinary_form_gets_a_long_mixed_password() {
        let password = make(&hints(None, None, ""), &Asked::default());
        assert_eq!(password.len(), LENGTH);
        for set in [UPPER, LOWER, DIGIT, SYMBOL] {
            assert!(password.chars().any(|c| set.contains(c)));
        }
        assert_ne!(password, make(&hints(None, None, ""), &Asked::default()));
    }

    #[test]
    fn the_limits_on_the_field_are_kept() {
        assert_eq!(make(&hints(Some(8), Some(12), ""), &Asked::default()).len(), 12);
        assert_eq!(make(&hints(Some(30), None, ""), &Asked::default()).len(), 30);
        // 安全な長さにできないサイトでは作らない。
        assert!(Policy::new(&hints(None, Some(4), ""), &Asked::default()).is_none());
    }

    #[test]
    fn password_rules_choose_the_characters() {
        let rules = "minlength: 8; maxlength: 16; required: lower; required: digit; allowed: [;-];";
        for _ in 0..50 {
            let password = make(&hints(None, None, rules), &Asked::default());
            assert_eq!(password.len(), 16);
            assert!(password.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == ';' || c == '-'));
        }
    }

    #[test]
    fn an_agent_can_adjust_but_not_weaken_much() {
        let asked = Asked { max_length: Some(4), symbols: Some(String::new()) };
        let password = make(&hints(None, None, ""), &asked);
        assert_eq!(password.len(), AGENT_FLOOR);
        assert!(password.chars().all(|c| c.is_ascii_alphanumeric()));
        let asked = Asked { max_length: None, symbols: Some("_ あ".into()) };
        assert!(make(&hints(None, None, ""), &asked).chars().all(|c| c.is_ascii_alphanumeric() || c == '_'));
    }

    #[test]
    fn a_password_that_breaks_new_rules_is_not_reused() {
        let first = make(&hints(None, None, ""), &Asked::default());
        assert!(Policy::new(&hints(None, None, ""), &Asked::default()).unwrap().accepts(&first));
        let plain = Asked { max_length: None, symbols: Some(String::new()) };
        assert!(!Policy::new(&hints(None, None, ""), &plain).unwrap().accepts(&first));
        assert!(!Policy::new(&hints(None, Some(12), ""), &Asked::default()).unwrap().accepts(&first));
    }
}
