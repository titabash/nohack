//! 既に項目がある Vault に取り込むときの、まとめ方（マージ）。
//!
//! 取り込む項目ごとに、同じサイト・ユーザー名の項目が Vault にあるかを見て、次のどれかにする。
//! - 新しい項目（New）: そのまま足す。
//! - 変わらない（Same）: 何もしない。
//! - 足りない情報を足す（Update）: パスワードは同じか片方にしかない。2FA・メモ・パスキー・URL など、
//!   Vault の項目にない情報だけを足す。今ある値は変えない。
//! - 食い違い（Conflict）: どちらにもパスワードがあり、違う。利用者が選ぶ（両方残す・取り込んだ方を使う・今のままにする）。
//!   取り込んだ方を使うときも、前のパスワードはメモに残す。
//! - 中身を比べられない（Duplicate）: パソコンと共有の Vault など、取り込みの前にパスワードを読めないとき。
//!   食い違いと同じく利用者が選ぶ。

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use vault_core::ItemInput;
use zeroize::Zeroizing;

use crate::{append_note, site_key, Incoming};

/// Vault に今ある項目。`secret` は読めないとき（共有の Vault など）None。
pub struct Current {
    pub id: String,
    pub url: String,
    pub username: String,
    pub title: String,
    pub secret: Option<CurrentSecret>,
}

pub struct CurrentSecret {
    pub password: Zeroizing<String>,
    pub notes: Zeroizing<String>,
    pub totp: Zeroizing<String>,
    /// 今あるパスキーの資格情報 ID。
    pub passkey_ids: Vec<Vec<u8>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    New,
    Same,
    Update,
    Conflict,
    Duplicate,
}

/// 食い違い・比べられない項目の扱い。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum Choice {
    /// 取り込んだ方を、別の項目として足す。
    #[default]
    KeepBoth,
    /// Vault の項目を、取り込んだ内容にする（前のパスワードはメモに残す）。
    UseImported,
    /// Vault の項目をそのままにする（取り込まない）。
    KeepCurrent,
}

/// 1 件の取り込みの計画。
pub struct Planned {
    pub status: Status,
    /// 一致した Vault の項目。
    pub target: Option<String>,
    /// 新しい項目として足すときの内容。
    pub add: ItemInput,
    /// Vault の項目を書き換えるときの内容（Update・Conflict・Duplicate）。
    pub replace: Option<ItemInput>,
    /// 足すパスキー（Vault の項目にないものだけ）。
    pub passkeys: Vec<passkey::Passkey>,
}

/// 保存の手順。
pub enum Step<'a> {
    Add(&'a ItemInput, &'a [passkey::Passkey]),
    Update(&'a str, &'a ItemInput, &'a [passkey::Passkey]),
    /// 項目の中身は変えず、パスキーだけ足す。
    AddPasskeys(&'a str, &'a [passkey::Passkey]),
    Skip,
}

impl Planned {
    pub fn step(&self, choice: Choice) -> Step<'_> {
        match (self.status, choice, self.target.as_deref(), self.replace.as_ref()) {
            (Status::New, ..) => Step::Add(&self.add, &self.passkeys),
            (Status::Same, ..) => Step::Skip,
            (Status::Update, _, Some(id), Some(item)) => Step::Update(id, item, &self.passkeys),
            (Status::Conflict | Status::Duplicate, Choice::KeepBoth, ..) => Step::Add(&self.add, &self.passkeys),
            (Status::Conflict | Status::Duplicate, Choice::UseImported, Some(id), Some(item)) => Step::Update(id, item, &self.passkeys),
            // 今のままにするときも、パスキーだけは足す（パスワードと違い、食い違いにならない）。
            (Status::Conflict, Choice::KeepCurrent, Some(id), _) if !self.passkeys.is_empty() => Step::AddPasskeys(id, &self.passkeys),
            _ => Step::Skip,
        }
    }
}

/// 取り込む項目を、Vault の今の項目と突き合わせる。`source` はメモに書く書き出し元の名前。
pub fn plan(current: &[Current], incoming: Vec<Incoming>, source: &str) -> Vec<Planned> {
    let mut by_key: BTreeMap<String, &Current> = BTreeMap::new();
    for c in current {
        if !c.url.is_empty() || !c.username.is_empty() {
            by_key.entry(site_key(&c.url, &c.username)).or_insert(c);
        }
    }
    // 同じ項目に 2 回以上合わさらないようにする（2 件目からは新しい項目にする）。
    let mut used = BTreeSet::new();
    incoming
        .into_iter()
        .map(|Incoming { item, passkeys }| {
            let found = (!item.url.is_empty() || !item.username.is_empty())
                .then(|| by_key.get(&site_key(&item.url, &item.username)).copied())
                .flatten()
                .filter(|c| used.insert(c.id.clone()));
            match found {
                None => Planned { status: Status::New, target: None, add: item, replace: None, passkeys },
                Some(c) => compare(c, item, passkeys, source),
            }
        })
        .collect()
}

fn compare(c: &Current, item: ItemInput, passkeys: Vec<passkey::Passkey>, source: &str) -> Planned {
    let target = Some(c.id.clone());
    let Some(s) = &c.secret else {
        let mut replace = item.clone();
        replace.title = c.title.clone();
        let replace = Some(replace);
        return Planned { status: Status::Duplicate, target, add: item, replace, passkeys };
    };
    let passkeys: Vec<_> = passkeys.into_iter().filter(|p| !s.passkey_ids.contains(&p.credential_id)).collect();

    // 足りない情報を足した内容（今ある値は変えない）。
    let mut notes = Zeroizing::new(s.notes.to_string());
    let new_notes = item.notes.trim();
    if !new_notes.is_empty() && !s.notes.contains(new_notes) {
        append_note(&mut notes, &i18n::tr!("{} から", "From {}").replace("{}", source), new_notes);
    }
    let mut totp = Zeroizing::new(s.totp.to_string());
    if totp.is_empty() {
        *totp = item.totp.clone();
    } else if !item.totp.is_empty() && item.totp.trim() != s.totp.trim() {
        append_note(&mut notes, i18n::tr!("取り込んだ確認コード（2FA）の設定", "Imported 2FA setup"), &item.totp);
    }
    let url = if c.url.is_empty() { item.url.clone() } else { c.url.clone() };
    let username = if c.username.is_empty() { item.username.clone() } else { c.username.clone() };
    let filled = |password: &str, notes: &str| ItemInput {
        title: c.title.clone(),
        username: username.clone(),
        url: url.clone(),
        password: password.to_string(),
        notes: notes.to_string(),
        totp: totp.to_string(),
    };

    let conflict = !s.password.is_empty() && !item.password.is_empty() && *s.password != item.password;
    if conflict {
        let mut with_old = Zeroizing::new(notes.to_string());
        append_note(&mut with_old, i18n::tr!("以前のパスワード", "Previous password"), &s.password);
        let replace = Some(filled(&item.password, &with_old));
        return Planned { status: Status::Conflict, target, add: item, replace, passkeys };
    }
    let password = if s.password.is_empty() { item.password.clone() } else { s.password.to_string() };
    let merged = filled(&password, &notes);
    let changed = *merged.password != **s.password
        || *merged.notes != **s.notes
        || *merged.totp != **s.totp
        || merged.url != c.url
        || merged.username != c.username
        || !passkeys.is_empty();
    if changed {
        Planned { status: Status::Update, target, add: item, replace: Some(merged), passkeys }
    } else {
        Planned { status: Status::Same, target, add: item, replace: None, passkeys }
    }
}

/// 画面に見せる、計画のまとめ。パスワードは含まない。
#[derive(Debug, Serialize)]
pub struct Summary {
    pub total: usize,
    pub new: usize,
    pub same: usize,
    pub update: usize,
    /// 食い違い（パスワードが違う）と、中身を比べられない一致の合計。
    pub conflict: usize,
    /// 受け取るパスキーの数。
    pub passkeys: usize,
    pub with_totp: usize,
    /// 先頭から最大 200 件。
    pub samples: Vec<Sample>,
}

#[derive(Debug, Serialize)]
pub struct Sample {
    pub title: String,
    pub username: String,
    pub host: String,
    pub status: Status,
    pub passkey: bool,
}

pub fn summarize(planned: &[Planned]) -> Summary {
    let count = |s: &[Status]| planned.iter().filter(|p| s.contains(&p.status)).count();
    Summary {
        total: planned.len(),
        new: count(&[Status::New]),
        same: count(&[Status::Same]),
        update: count(&[Status::Update]),
        conflict: count(&[Status::Conflict, Status::Duplicate]),
        passkeys: planned.iter().map(|p| p.passkeys.len()).sum(),
        with_totp: planned.iter().filter(|p| !p.add.totp.is_empty()).count(),
        samples: planned
            .iter()
            .take(200)
            .map(|p| Sample {
                title: p.add.title.clone(),
                username: p.add.username.clone(),
                host: crate::host_of(&p.add.url),
                status: p.status,
                passkey: !p.passkeys.is_empty(),
            })
            .collect(),
    }
}
