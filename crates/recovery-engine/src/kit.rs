//! 復旧断片を文章の中から拾う処理と、「復旧の備えがまだ」という印。
//!
//! 以前の版は、預け先のない復旧断片を「復旧キット」（1 つのテキスト）にまとめて、利用者に保存して
//! もらっていた。いまは利用者に何も保存させない（断片は、パソコン・登録したスマートフォン・クラウドに
//! 分けて置く）。それでも、以前の版で保存したキットを復旧に使えるように、文章から断片を拾う
//! [`find_shares`] は残してある。キットの文章を作る [`text`] は、デスクトップアプリではもう使わない
//! （読み取りの検査と、まだ移行していない画面のために残している）。
//!
//! 預け先が足りずに断片を置き切れなかったことは、ここで覚えておく（[`mark_pending`]）。印がある間は、
//! 端末を失うと復旧できないことを画面で知らせる。預け先がそろって置き直せたら消す。

use std::path::{Path, PathBuf};

use zeroize::Zeroizing;

use crate::{RecoveryShare, SHARE_PREFIX};

/// 「置き切れなかった復旧断片がある」ことを覚えておくファイル。中身はない
/// （名前は、利用者が断片を控えていた頃のまま）。
const PENDING_FILE: &str = "kit-pending";

fn pending_path(data_dir: &Path) -> PathBuf {
    data_dir.join(PENDING_FILE)
}

/// 復旧断片を置き切れなかった（預け先が足りない）。
pub fn mark_pending(data_dir: &Path) {
    let _ = std::fs::write(pending_path(data_dir), b"");
}

/// 復旧断片を、すべて預け先に置けた。
pub fn clear_pending(data_dir: &Path) {
    let _ = std::fs::remove_file(pending_path(data_dir));
}

/// 置き切れなかった断片があるか。真の間は、端末を失うと復旧できないことを画面で知らせる。
pub fn is_pending(data_dir: &Path) -> bool {
    pending_path(data_dir).exists()
}

/// 文章の中から、復旧断片だけを拾う。キットの文章や、改行や空白が混じった貼り付けをそのまま渡せる。
///
/// 書き間違いのある断片（チェックサムが合わないもの）は拾わない。同じ断片は 1 回だけ返す。
pub fn find_shares(text: &str) -> Vec<Zeroizing<String>> {
    // 「nhr1-番号-64 桁-8 桁」の形を、前後に何が続いていても長さで切り出す。1 行の入力欄に貼ると
    // 改行が消えて、断片の直後に次の文章がつながるため。
    let mut found: Vec<Zeroizing<String>> = Vec::new();
    let mut rest = text;
    while let Some(start) = rest.find(SHARE_PREFIX) {
        let from = &rest[start..];
        rest = &from[SHARE_PREFIX.len()..];
        let Some(len) = share_len(from) else { continue };
        let candidate = &from[..len];
        if RecoveryShare::decode(candidate).is_ok() && !found.iter().any(|f| f.as_str() == candidate) {
            found.push(Zeroizing::new(candidate.to_owned()));
        }
    }
    found
}

/// `text` の先頭が断片の形なら、その長さ（バイト数）。
fn share_len(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut at = SHARE_PREFIX.len();
    let dash = |at: usize| bytes.get(at) == Some(&b'-');
    let run = |at: usize, ok: fn(&u8) -> bool| bytes[at.min(bytes.len())..].iter().take_while(|b| ok(b)).count();
    if !dash(at) {
        return None;
    }
    at += 1;
    let digits = run(at, u8::is_ascii_digit);
    if digits == 0 || digits > 3 {
        return None;
    }
    at += digits;
    for hex_len in [64, 8] {
        if !dash(at) || run(at + 1, u8::is_ascii_hexdigit) < hex_len {
            return None;
        }
        at += 1 + hex_len;
    }
    Some(at)
}

/// 以前の版が利用者に保存させていた、復旧キットの文章。デスクトップアプリは、もう作らない。
/// `japanese` が偽なら英語。`stored_in` は、ほかの断片を預けてある先の名前。
///
/// 断片はどれも 1 行に 1 つ、途中で折り返さずに書く（貼り付けたときに [`find_shares`] が拾えるように）。
pub fn text(shares: &[String], stored_in: &[String], japanese: bool) -> Zeroizing<String> {
    let mut places: Vec<&str> = Vec::new();
    for name in stored_in {
        if !places.contains(&name.as_str()) {
            places.push(name);
        }
    }
    let mut out = String::new();
    if japanese {
        out.push_str("NoHack 復旧キット\n\n");
        out.push_str("端末を失ったときや、端末の鍵が使えなくなったときに、Vault を開き直すためのものです。\n");
        out.push_str("このファイルは、他人に見られない場所に保管してください（印刷して金庫に入れる、暗号化した保管先に置くなど）。\n");
        out.push_str("Vault のデータ（端末の中か、バックアップ）と、このキットがそろうと、中身を開けます。\n\n");
        out.push_str("使い方: NoHack の「復旧」または「バックアップから復元」の画面に、このファイルの中身をそのまま貼り付けます。\n\n");
        for (i, share) in shares.iter().enumerate() {
            out.push_str(&format!("復旧断片 {} / {}\n{share}\n\n", i + 1, shares.len()));
        }
        if !places.is_empty() {
            out.push_str(&format!("ほかの断片の預け先: {}\n", places.join("、")));
        }
        out.push_str("復旧鍵を作り直すと（アカウントの接続・解除、復旧の実行など）、このキットは使えなくなります。そのときは新しいキットを保存してください。\n");
    } else {
        out.push_str("NoHack recovery kit\n\n");
        out.push_str("Use this to reopen your vault if you lose your device or its key stops working.\n");
        out.push_str("Keep this file where nobody else can see it (print it and lock it away, or put it in encrypted storage).\n");
        out.push_str("Anyone with your vault data (on the device or in a backup) and this kit can open your vault.\n\n");
        out.push_str("To use it: paste the contents of this file into the Recover or Restore from backup screen in NoHack.\n\n");
        for (i, share) in shares.iter().enumerate() {
            out.push_str(&format!("Recovery share {} of {}\n{share}\n\n", i + 1, shares.len()));
        }
        if !places.is_empty() {
            out.push_str(&format!("Other shares are saved in: {}\n", places.join(", ")));
        }
        out.push_str("Making a new recovery key (connecting or disconnecting an account, or recovering) makes this kit stop working. Save a new kit when that happens.\n");
    }
    Zeroizing::new(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::RecoverySecret as RecoveryKey;
    use rand_core::OsRng;

    fn shares() -> Vec<String> {
        let (key, _) = RecoveryKey::generate(&mut OsRng);
        key.split(2, 3, &mut OsRng).unwrap().iter().map(|s| s.encode().to_string()).collect()
    }

    #[test]
    fn kit_text_round_trips_through_find_shares() {
        let all = shares();
        for japanese in [true, false] {
            let kit = text(&all[1..], &["この端末".into()], japanese);
            let found: Vec<String> = find_shares(&kit).iter().map(|s| s.to_string()).collect();
            assert_eq!(found, all[1..]);
        }
    }

    #[test]
    fn find_shares_ignores_noise_duplicates_and_typos() {
        let all = shares();
        let mut typo = all[1].clone();
        let flipped = if typo.ends_with('0') { '1' } else { '0' };
        typo.pop();
        typo.push(flipped);
        let pasted = format!("  断片: {}\r\n「{}」\n{}\n{typo} nhr1- nhr1-9-zz-00", all[0], all[0], all[2]);
        let found: Vec<String> = find_shares(&pasted).iter().map(|s| s.to_string()).collect();
        assert_eq!(found, vec![all[0].clone(), all[2].clone()]);
        assert!(find_shares("").is_empty());
        // 1 行の入力欄に貼ると改行が消え、断片の前後に文章がつながる。
        let joined = format!("Recovery share 1 of 2{}Recovery share 2 of 2{}feed", all[0], all[2]);
        let found: Vec<String> = find_shares(&joined).iter().map(|s| s.to_string()).collect();
        assert_eq!(found, vec![all[0].clone(), all[2].clone()]);
    }

    #[test]
    fn pending_marker_is_set_and_cleared() {
        let dir = std::env::temp_dir().join(format!("nohack-kit-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        assert!(!is_pending(&dir));
        mark_pending(&dir);
        assert!(is_pending(&dir));
        clear_pending(&dir);
        assert!(!is_pending(&dir));
        clear_pending(&dir);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
