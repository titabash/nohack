//! 他のパスワードマネージャーからの移行（スマートフォン）。
//!
//! 2 つの入り口がある。どちらも同じ確認画面（[`ImportPreview`]）と保存（`import_commit`）に流れる。
//! - 書き出しファイル: アプリがファイルを選んで中身を渡す。
//! - OS の仕組みでの直接の受け取り（iOS 26 の ASCredentialImportManager、Android の Credential Exchange）:
//!   アプリが受け取ったデータを CXF の JSON にして渡す。パスキーも秘密鍵ごと受け取る。
//!
//! 取り込み先（この端末の Vault か、パソコンと共有の Vault）の `import_preview` が、今の項目と突き合わせる
//! （[`importer::merge`]）。読んだ項目は、保存するか取りやめるまで、このプロセスのメモリーにだけ置く。

use std::sync::Mutex;

use importer::merge::{self, Choice, Current, Planned, Status};
use importer::ImportError;
use zeroize::Zeroize;

use crate::MobileError;

static PENDING: Mutex<Option<Vec<Planned>>> = Mutex::new(None);

fn pending() -> std::sync::MutexGuard<'static, Option<Vec<Planned>>> {
    PENDING.lock().unwrap_or_else(|e| e.into_inner())
}

fn failed(message: &str) -> MobileError {
    MobileError::Failed { detail: message.to_owned() }
}

/// 取り込む前に見せる結果。パスワードは含まない。
#[derive(uniffi::Record)]
pub struct ImportPreview {
    /// 書き出し元の名前（「1Password」、直接受け取ったときは書き出したアプリの名前）。
    pub source: String,
    /// OS の仕組みで直接受け取ったもの（ファイルではない）。
    pub direct: bool,
    pub total: u32,
    /// 新しい項目。
    pub new_items: u32,
    /// 既にあり、変わらない項目。
    pub same: u32,
    /// 既にある項目に、足りない情報（2FA・メモ・パスキーなど）を足すもの。
    pub update: u32,
    /// 既にある項目とパスワードが違う（共有の Vault では、サイトとユーザー名が同じ）もの。扱いを選ぶ。
    pub conflict: u32,
    pub passkeys: u32,
    pub with_totp: u32,
    /// 取り込み先でパスキーを保存できない（パソコンと共有の Vault）。
    pub passkeys_unsupported: bool,
    pub skipped: u32,
    pub merged: u32,
    /// 先頭から最大 200 件。
    pub samples: Vec<ImportSample>,
}

#[derive(uniffi::Record)]
pub struct ImportSample {
    pub title: String,
    pub username: String,
    pub host: String,
    pub status: ImportStatus,
    pub passkey: bool,
}

#[derive(uniffi::Enum, Clone, Copy, PartialEq, Eq)]
pub enum ImportStatus {
    New,
    Same,
    Update,
    Conflict,
}

/// パスワードが食い違う項目の扱い。
#[derive(uniffi::Enum, Clone, Copy, PartialEq, Eq)]
pub enum ImportChoice {
    /// 取り込んだ方を、別の項目として足す。
    KeepBoth,
    /// 今の項目を、取り込んだ内容にする（前のパスワードはメモに残す）。
    UseImported,
    /// 今の項目をそのままにする。
    KeepCurrent,
}

impl From<ImportChoice> for Choice {
    fn from(c: ImportChoice) -> Self {
        match c {
            ImportChoice::KeepBoth => Choice::KeepBoth,
            ImportChoice::UseImported => Choice::UseImported,
            ImportChoice::KeepCurrent => Choice::KeepCurrent,
        }
    }
}

/// 中身を読み、`current` と突き合わせて確かめ待ちにする。前の確かめ待ちは捨てる。
pub(crate) fn preview(mut data: Vec<u8>, current: &[Current], passkeys_supported: bool) -> Result<ImportPreview, MobileError> {
    let parsed = importer::parse(&data);
    data.zeroize();
    let parsed = parsed.map_err(|e| match e {
        ImportError::Unsupported(m) | ImportError::Encrypted(m) | ImportError::TooLarge(m) | ImportError::Broken(m) => failed(&m),
    })?;
    let planned = merge::plan(current, parsed.items, &parsed.label);
    let s = merge::summarize(&planned);
    let preview = ImportPreview {
        source: parsed.label,
        direct: parsed.source == importer::Source::Exchange,
        total: s.total as u32,
        new_items: s.new as u32,
        same: s.same as u32,
        update: s.update as u32,
        conflict: s.conflict as u32,
        passkeys: s.passkeys as u32,
        with_totp: s.with_totp as u32,
        passkeys_unsupported: !passkeys_supported && s.passkeys > 0,
        skipped: parsed.skipped as u32,
        merged: parsed.merged as u32,
        samples: s
            .samples
            .into_iter()
            .map(|x| ImportSample {
                title: x.title,
                username: x.username,
                host: x.host,
                status: match x.status {
                    Status::New => ImportStatus::New,
                    Status::Same => ImportStatus::Same,
                    Status::Update => ImportStatus::Update,
                    Status::Conflict | Status::Duplicate => ImportStatus::Conflict,
                },
                passkey: x.passkey,
            })
            .collect(),
    };
    *pending() = Some(planned);
    Ok(preview)
}

/// 確かめ待ちを捨てる。
#[uniffi::export]
pub fn import_cancel() {
    pending().take();
}

/// 確かめ待ちを取り出す。
pub(crate) fn take() -> Result<Vec<Planned>, MobileError> {
    pending()
        .take()
        .ok_or_else(|| failed(i18n::tr!("取り込む項目がありません。もう一度ファイルを選んでください。", "Nothing to import. Choose the file again.")))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeroize::Zeroizing;

    #[test]
    fn preview_counts_by_merge_status_and_take_uses_it_once() {
        let current = vec![Current {
            id: "1".into(),
            title: "GitHub".into(),
            username: "tester".into(),
            url: "https://github.com".into(),
            secret: Some(importer::merge::CurrentSecret {
                password: Zeroizing::new("x".into()),
                notes: Zeroizing::new(String::new()),
                totp: Zeroizing::new(String::new()),
                passkey_ids: Vec::new(),
            }),
        }];
        let data = b"name,url,username,password,note\nGitHub,https://www.github.com/,TESTER,y,\nShop,https://shop.example,a,secret,\n".to_vec();
        let p = preview(data, &current, true).unwrap();
        assert_eq!((p.total, p.new_items, p.conflict, p.direct), (2, 1, 1, false));
        assert!(p.samples[0].status == ImportStatus::Conflict && p.samples[1].status == ImportStatus::New);
        assert_eq!(take().unwrap().len(), 2);
        assert!(take().is_err());
    }
}
