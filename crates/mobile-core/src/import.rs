//! 他のパスワードマネージャーからの移行（スマートフォン）。
//!
//! アプリはファイルを選んで中身を渡し、取り込む前の確認を見せてから、取り込み先（この端末の
//! Vault か、パソコンと共有の Vault）の `import_commit` を呼ぶ。読んだ項目は、保存するか
//! 取りやめるまで、このプロセスのメモリーにだけ置く。

use std::collections::BTreeSet;
use std::sync::Mutex;

use importer::{host_of, site_key, ImportError};
use vault_core::ItemInput;
use zeroize::Zeroize;

use crate::{Item, MobileError};

fn failed(message: &str) -> MobileError {
    MobileError::Failed { detail: message.to_owned() }
}

static PENDING: Mutex<Option<Vec<(ItemInput, bool)>>> = Mutex::new(None);

fn pending() -> std::sync::MutexGuard<'static, Option<Vec<(ItemInput, bool)>>> {
    PENDING.lock().unwrap_or_else(|e| e.into_inner())
}

/// 取り込む前に見せる結果。パスワードは含まない。
#[derive(uniffi::Record)]
pub struct ImportPreview {
    /// 書き出し元の名前（「1Password」など）。
    pub source: String,
    pub total: u32,
    /// 既にある項目と、サイトとユーザー名が同じもの。
    pub duplicates: u32,
    pub skipped: u32,
    pub merged: u32,
    pub with_totp: u32,
    /// 先頭から最大 200 件。
    pub samples: Vec<ImportSample>,
}

#[derive(uniffi::Record)]
pub struct ImportSample {
    pub title: String,
    pub username: String,
    pub host: String,
    pub duplicate: bool,
}

/// 書き出しファイルの中身を読み、取り込み先の今の項目（`existing`）と比べる。
/// 前の確かめ待ちは捨てる。
#[uniffi::export]
pub fn import_preview(mut data: Vec<u8>, existing: Vec<Item>) -> Result<ImportPreview, MobileError> {
    let parsed = importer::parse(&data);
    data.zeroize();
    let parsed = parsed.map_err(|e| match e {
        ImportError::Unsupported(m) | ImportError::Encrypted(m) | ImportError::TooLarge(m) | ImportError::Broken(m) => failed(&m),
    })?;
    let known: BTreeSet<String> = existing.iter().map(|i| site_key(&i.url, &i.username)).collect();
    let items: Vec<(ItemInput, bool)> = parsed
        .items
        .into_iter()
        .map(|item| {
            let duplicate = (!item.url.is_empty() || !item.username.is_empty()) && known.contains(&site_key(&item.url, &item.username));
            (item, duplicate)
        })
        .collect();
    let preview = ImportPreview {
        source: parsed.source.label().to_string(),
        total: items.len() as u32,
        duplicates: items.iter().filter(|(_, d)| *d).count() as u32,
        skipped: parsed.skipped as u32,
        merged: parsed.merged as u32,
        with_totp: items.iter().filter(|(i, _)| !i.totp.is_empty()).count() as u32,
        samples: items
            .iter()
            .take(200)
            .map(|(i, duplicate)| ImportSample { title: i.title.clone(), username: i.username.clone(), host: host_of(&i.url), duplicate: *duplicate })
            .collect(),
    };
    *pending() = Some(items);
    Ok(preview)
}

/// 確かめ待ちを捨てる。
#[uniffi::export]
pub fn import_cancel() {
    pending().take();
}

/// 確かめ待ちの項目を取り出す。
pub(crate) fn take(include_duplicates: bool) -> Result<Vec<ItemInput>, MobileError> {
    let items = pending()
        .take()
        .ok_or_else(|| failed(i18n::tr!("取り込む項目がありません。もう一度ファイルを選んでください。", "Nothing to import. Choose the file again.")))?;
    Ok(items.into_iter().filter(|(_, d)| include_duplicates || !d).map(|(i, _)| i).collect())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn preview_marks_duplicates_and_take_uses_it_once() {
        let existing = vec![Item {
            id: "1".into(),
            title: "GitHub".into(),
            username: "tester".into(),
            url: "https://github.com".into(),
            has_totp: false,
            has_passkey: false,
            icon: Vec::new(),
            brand: None,
        }];
        let data = b"name,url,username,password,note\nGitHub,https://www.github.com/,TESTER,x,\nShop,https://shop.example,a,secret,\n".to_vec();
        let p = import_preview(data, existing).unwrap();
        assert_eq!((p.total, p.duplicates), (2, 1));
        assert!(p.samples[0].duplicate && !p.samples[1].duplicate);
        assert_eq!(take(false).unwrap().len(), 1);
        assert!(take(true).is_err());
    }
}
