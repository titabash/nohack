//! 他のパスワードマネージャーからの移行。
//!
//! 画面がファイルを読み、中身をそのまま渡す（ファイルの場所は受け取らない）。ここで読んで、
//! Vault の今の項目と突き合わせ（[`importer::merge`]）、結果を見せ、利用者が確かめてから保存する。
//! 読んだ項目は、保存するか取りやめるまで、このプロセスのメモリーにだけ置く（ディスクにも外にも出さない）。

use std::sync::Mutex;

use i18n::tr;
use importer::merge::{self, Current, Planned, Summary};
use importer::{ImportError, Source};
use serde::Serialize;

static PENDING: Mutex<Option<Vec<Planned>>> = Mutex::new(None);

fn pending() -> std::sync::MutexGuard<'static, Option<Vec<Planned>>> {
    PENDING.lock().unwrap_or_else(|e| e.into_inner())
}

/// 画面に見せる、読んだ結果。パスワードは含まない。
#[derive(Serialize)]
pub struct Preview {
    pub source: Source,
    pub source_label: String,
    pub skipped: usize,
    pub merged: usize,
    /// 取り込み先でパスキーを保存できない（パソコンと共有の Vault）。
    pub passkeys_unsupported: bool,
    #[serde(flatten)]
    pub summary: Summary,
}

fn message(e: ImportError) -> String {
    match e {
        ImportError::Unsupported(m) | ImportError::Encrypted(m) | ImportError::TooLarge(m) | ImportError::Broken(m) => m,
    }
}

/// ファイルの中身を読み、`current`（取り込み先の今の項目）と突き合わせて確かめ待ちにする。
/// 前の確かめ待ちは捨てる。
pub fn preview(mut data: Vec<u8>, current: &[Current], passkeys_supported: bool) -> Result<Preview, String> {
    let parsed = importer::parse(&data);
    zeroize::Zeroize::zeroize(&mut data);
    let parsed = parsed.map_err(message)?;
    let planned = merge::plan(current, parsed.items, &parsed.label);
    let preview = Preview {
        source: parsed.source,
        source_label: parsed.label,
        skipped: parsed.skipped,
        merged: parsed.merged,
        passkeys_unsupported: !passkeys_supported && planned.iter().any(|p| !p.passkeys.is_empty()),
        summary: merge::summarize(&planned),
    };
    *pending() = Some(planned);
    Ok(preview)
}

/// 確かめ待ちを取り出す（取り出したら確かめ待ちは空になる）。
pub fn take() -> Result<Vec<Planned>, String> {
    pending()
        .take()
        .ok_or_else(|| tr!("取り込む項目がありません。もう一度ファイルを選んでください。", "Nothing to import. Choose the file again.").into())
}

/// 確かめ待ちを捨てる。
pub fn cancel() {
    pending().take();
}
