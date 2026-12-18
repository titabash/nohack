//! 他のパスワードマネージャーからの移行。
//!
//! 画面がファイルを読み、中身をそのまま渡す（ファイルの場所は受け取らない）。ここで読んで
//! 結果を見せ、利用者が確かめてから保存する。読んだ項目は、保存するか取りやめるまで、この
//! プロセスのメモリーにだけ置く（ディスクにも外にも出さない）。

use std::collections::BTreeSet;
use std::sync::Mutex;

use i18n::tr;
use importer::{host_of, site_key, ImportError, Source};
use serde::Serialize;
use vault_core::{ItemInput, ItemSummary};

/// 確かめ待ちの項目。既にある項目と同じ（サイトとユーザー名が同じ）かどうかの印つき。
struct Pending {
    items: Vec<(ItemInput, bool)>,
}

static PENDING: Mutex<Option<Pending>> = Mutex::new(None);

fn pending() -> std::sync::MutexGuard<'static, Option<Pending>> {
    PENDING.lock().unwrap_or_else(|e| e.into_inner())
}

/// 画面に見せる、読んだ結果。パスワードは含まない。
#[derive(Serialize)]
pub struct Preview {
    pub source: Source,
    pub source_label: &'static str,
    /// 取り込める項目の数（既にある項目を含む）。
    pub total: usize,
    /// 既にある項目と、サイトとユーザー名が同じもの。
    pub duplicates: usize,
    pub skipped: usize,
    pub merged: usize,
    pub with_totp: usize,
    /// 先頭から最大 200 件（題名・ユーザー名・サイト・既にあるか）。
    pub samples: Vec<Sample>,
}

#[derive(Serialize)]
pub struct Sample {
    pub title: String,
    pub username: String,
    pub host: String,
    pub duplicate: bool,
}

fn message(e: ImportError) -> String {
    match e {
        ImportError::Unsupported(m) | ImportError::Encrypted(m) | ImportError::TooLarge(m) | ImportError::Broken(m) => m,
    }
}

/// ファイルの中身を読み、確かめ待ちにする。前の確かめ待ちは捨てる。
pub fn preview(mut data: Vec<u8>, existing: &[ItemSummary]) -> Result<Preview, String> {
    let parsed = importer::parse(&data);
    zeroize::Zeroize::zeroize(&mut data);
    let parsed = parsed.map_err(message)?;
    let known: BTreeSet<String> = existing.iter().map(|i| site_key(&i.url, &i.username)).collect();
    let items: Vec<(ItemInput, bool)> = parsed
        .items
        .into_iter()
        .map(|item| {
            let duplicate = (!item.url.is_empty() || !item.username.is_empty()) && known.contains(&site_key(&item.url, &item.username));
            (item, duplicate)
        })
        .collect();
    let preview = Preview {
        source: parsed.source,
        source_label: parsed.source.label(),
        total: items.len(),
        duplicates: items.iter().filter(|(_, d)| *d).count(),
        skipped: parsed.skipped,
        merged: parsed.merged,
        with_totp: items.iter().filter(|(i, _)| !i.totp.is_empty()).count(),
        samples: items
            .iter()
            .take(200)
            .map(|(i, duplicate)| Sample { title: i.title.clone(), username: i.username.clone(), host: host_of(&i.url), duplicate: *duplicate })
            .collect(),
    };
    *pending() = Some(Pending { items });
    Ok(preview)
}

/// 確かめ待ちの項目を取り出す（取り出したら確かめ待ちは空になる）。`include_duplicates` が
/// false なら、既にある項目と同じものは除く。
pub fn take(include_duplicates: bool) -> Result<Vec<ItemInput>, String> {
    let Some(pending) = pending().take() else {
        return Err(tr!("取り込む項目がありません。もう一度ファイルを選んでください。", "Nothing to import. Choose the file again.").into());
    };
    Ok(pending.items.into_iter().filter(|(_, d)| include_duplicates || !d).map(|(i, _)| i).collect())
}

/// 確かめ待ちを捨てる。
pub fn cancel() {
    pending().take();
}
