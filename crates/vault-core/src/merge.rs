//! 2 台で別々に変えた項目を、どちらの変更も失わずに 1 つにまとめる。
//!
//! 欄ごとに、変えた時刻（[`Stamps`]）の新しいほうを残す。負けたパスワード・確認コードの鍵・メモ・
//! ユーザー名は [`Past`] に残るので、あとから取り出せる。どちらの端末がまとめても同じ結果になる。

use super::*;

/// 時刻が、この端末の時計よりこれ以上先の行は取り込まない（10 年）。壊れた端末や悪意のある端末が、
/// 誰にも上書きできない時刻を付けられないようにする。
pub(crate) const MAX_AHEAD_SECS: u64 = 10 * 366 * 86_400;
/// 以前の値を欄ごとに残す数（メモは長いので少なくする）。
const KEEP: usize = 20;
const KEEP_NOTES: usize = 5;
const MAX_REMOVED_PASSKEYS: usize = 256;

/// 以前の値が、どの欄のものか。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PastField {
    Password,
    Totp,
    Notes,
    Username,
}

impl PastField {
    pub fn name(self) -> &'static str {
        match self {
            Self::Password => "password",
            Self::Totp => "totp",
            Self::Notes => "notes",
            Self::Username => "username",
        }
    }
}

/// 置き換えられた、以前の値。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Past {
    #[zeroize(skip)]
    pub field: PastField,
    pub value: String,
    /// その値が入力された時刻（UNIX ミリ秒）。
    pub at: u64,
}

/// 欄ごとの、最後に変えた時刻（UNIX ミリ秒）。0 は「記録がない」（以前の版で作った項目）。
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, Zeroize)]
#[serde(default)]
pub(crate) struct Stamps {
    title: u64,
    username: u64,
    url: u64,
    icon: u64,
    password: u64,
    notes: u64,
    totp: u64,
}

impl Stamps {
    fn each(&mut self) -> [&mut u64; 7] {
        [&mut self.title, &mut self.username, &mut self.url, &mut self.icon, &mut self.password, &mut self.notes, &mut self.totp]
    }

    pub(crate) fn all(at: u64) -> Self {
        Self { title: at, username: at, url: at, icon: at, password: at, notes: at, totp: at }
    }

    fn latest(mut self) -> u64 {
        self.each().into_iter().map(|s| *s).max().unwrap_or(0)
    }
}

pub(crate) fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

/// 開いた項目 1 件。
pub(crate) struct Item {
    pub meta: MetaPart,
    pub secret: ItemSecret,
}

impl Item {
    /// 開いた行から作る。時刻の記録がない欄は、行の更新時刻で補う。
    pub(crate) fn new(row: &RecordRow, (meta, mut secret): (MetaPart, ItemSecret)) -> Self {
        for stamp in secret.stamps.each().into_iter().filter(|s| **s == 0) {
            *stamp = row.updated_at.saturating_mul(1000);
        }
        Self { meta, secret }
    }

    /// 次の変更に付ける時刻。時計が戻っていても、今ある値より必ず後になる。
    fn next_stamp(&self) -> u64 {
        now_ms().max(self.secret.stamps.latest().saturating_add(1))
    }

    /// 利用者の入力で置き換える。変わった欄だけに新しい時刻を付け、前の値を残す。
    pub(crate) fn edit(&mut self, input: &ItemInput) {
        let at = self.next_stamp();
        let (m, s) = (&mut self.meta, &mut self.secret);
        if !same_site(&m.url, &input.url) && !m.icon.is_empty() {
            (m.icon, s.stamps.icon) = (Vec::new(), at);
        }
        let t = &mut s.stamps;
        for (value, stamp, new, past) in [
            (&mut m.title, &mut t.title, &input.title, None),
            (&mut m.url, &mut t.url, &input.url, None),
            (&mut m.username, &mut t.username, &input.username, Some(PastField::Username)),
            (&mut s.password, &mut t.password, &input.password, Some(PastField::Password)),
            (&mut s.notes, &mut t.notes, &input.notes, Some(PastField::Notes)),
            (&mut s.totp, &mut t.totp, &input.totp, Some(PastField::Totp)),
        ] {
            if value != new {
                let old = std::mem::replace(value, new.clone());
                remember(&mut s.history, past, old, *stamp);
                *stamp = at;
            }
        }
        self.tidy();
    }

    pub(crate) fn set_icon(&mut self, png: &[u8]) {
        self.secret.stamps.icon = self.next_stamp();
        self.meta.icon = png.to_vec();
    }

    pub(crate) fn remove_passkeys(&mut self, gone: impl Fn(&passkey::Passkey) -> bool) {
        let ids: Vec<_> = self.secret.passkeys.iter().filter(|p| gone(p)).map(|p| p.credential_id.clone()).collect();
        self.secret.removed_passkeys.extend(ids);
        self.tidy();
    }

    pub(crate) fn add_passkey(&mut self, passkey: passkey::Passkey) {
        self.remove_passkeys(|p| p.rp_id == passkey.rp_id && p.user_handle == passkey.user_handle);
        self.secret.passkeys.push(passkey);
        self.tidy();
    }

    /// 並びと数をそろえる。同じ変更を持つ端末どうしは、ここで同じ中身になる。
    fn tidy(&mut self) {
        let s = &mut self.secret;
        s.removed_passkeys.sort();
        s.removed_passkeys.dedup();
        let excess = s.removed_passkeys.len().saturating_sub(MAX_REMOVED_PASSKEYS);
        s.removed_passkeys.drain(..excess);
        let removed = std::mem::take(&mut s.removed_passkeys);
        s.passkeys.retain(|p| !removed.contains(&p.credential_id));
        s.removed_passkeys = removed;
        s.passkeys.sort_by(|a, b| (a.created_at, &a.credential_id).cmp(&(b.created_at, &b.credential_id)).then_with(|| {
            let json = |p| Zeroizing::new(serde_json::to_vec::<passkey::Passkey>(p).unwrap_or_default());
            json(a).cmp(&*json(b))
        }));
        s.passkeys.dedup_by(|a, b| a.credential_id == b.credential_id);

        // 同じ値は、いちばん新しい 1 つだけを残す。今の値と同じものは要らない。
        s.history.sort_by(|a, b| (b.at, b.field, &b.value).cmp(&(a.at, a.field, &a.value)));
        let mut kept: Vec<Past> = Vec::new();
        for past in std::mem::take(&mut s.history) {
            let current = match past.field {
                PastField::Password => &s.password,
                PastField::Totp => &s.totp,
                PastField::Notes => &s.notes,
                PastField::Username => &self.meta.username,
            };
            let same = kept.iter().filter(|k| k.field == past.field);
            let room = same.clone().count() < if past.field == PastField::Notes { KEEP_NOTES } else { KEEP };
            if room && *current != past.value && !same.clone().any(|k| k.value == past.value) {
                kept.push(past);
            }
        }
        s.history = kept;
        self.meta.has_totp = !s.totp.is_empty();
        self.meta.has_passkey = !s.passkeys.is_empty();
    }

    /// 2 つの変更をまとめる。引数の順は結果に影響しない。
    pub(crate) fn merge(mut self, mut other: Item) -> Item {
        {
            let (a, b) = (&mut self, &mut other);
            a.secret.history.append(&mut b.secret.history);
            a.secret.removed_passkeys.append(&mut b.secret.removed_passkeys);
            a.secret.passkeys.append(&mut b.secret.passkeys);
            let (s, t) = (&mut a.secret, &mut b.secret);
            if (t.stamps.icon, &b.meta.icon) > (s.stamps.icon, &a.meta.icon) {
                (s.stamps.icon, a.meta.icon) = (t.stamps.icon, std::mem::take(&mut b.meta.icon));
            }
            for (mine, at, theirs, their_at, past) in [
                (&mut a.meta.title, &mut s.stamps.title, &mut b.meta.title, t.stamps.title, None),
                (&mut a.meta.url, &mut s.stamps.url, &mut b.meta.url, t.stamps.url, None),
                (&mut a.meta.username, &mut s.stamps.username, &mut b.meta.username, t.stamps.username, Some(PastField::Username)),
                (&mut s.password, &mut s.stamps.password, &mut t.password, t.stamps.password, Some(PastField::Password)),
                (&mut s.notes, &mut s.stamps.notes, &mut t.notes, t.stamps.notes, Some(PastField::Notes)),
                (&mut s.totp, &mut s.stamps.totp, &mut t.totp, t.stamps.totp, Some(PastField::Totp)),
            ] {
                let mut lost_at = their_at;
                if (their_at, &*theirs) > (*at, &*mine) {
                    std::mem::swap(mine, theirs);
                    lost_at = std::mem::replace(at, their_at);
                }
                if mine != theirs {
                    remember(&mut s.history, past, std::mem::take(theirs), lost_at);
                }
            }
        }
        self.tidy();
        self
    }

    /// 中身が同じかを比べるための形。
    pub(crate) fn content(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(serde_json::to_vec(&(&self.meta, &self.secret)).unwrap_or_default())
    }

    /// 時刻が先すぎないか（[`MAX_AHEAD_SECS`]）。
    pub(crate) fn plausible(&self) -> bool {
        let limit = now().saturating_add(MAX_AHEAD_SECS).saturating_mul(1000);
        self.secret.stamps.latest() <= limit && self.secret.history.iter().all(|p| p.at <= limit)
    }
}

fn remember(history: &mut Vec<Past>, field: Option<PastField>, value: String, at: u64) {
    match field {
        Some(field) if !value.is_empty() => history.push(Past { field, value, at }),
        _ => drop(Zeroizing::new(value)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 時刻の記録がない、以前の版の項目。
    fn old(password: &str, updated_at: u64) -> Item {
        let secret: ItemSecret = serde_json::from_value(serde_json::json!({ "password": password, "notes": "" })).unwrap();
        let meta: MetaPart = serde_json::from_value(serde_json::json!({ "title": "t", "username": "u", "url": "" })).unwrap();
        let row = RecordRow { id: "i".into(), version: 1, key_epoch: 1, deleted: false, meta: vec![], secret: vec![], updated_at };
        Item::new(&row, (meta, secret))
    }

    #[test]
    fn items_from_older_versions_merge_without_loss() {
        for (a, b) in [(old("first", 10), old("second", 20)), (old("second", 20), old("first", 10))] {
            let merged = a.merge(b);
            assert_eq!(merged.secret.password, "second");
            assert_eq!(merged.secret.history.iter().map(|p| (p.field, p.value.as_str(), p.at)).collect::<Vec<_>>(), [(PastField::Password, "first", 10_000)]);
        }
        // 同じ秒の変更でも、順によらず同じ結果になる。
        let (x, y) = (old("a", 10).merge(old("b", 10)), old("b", 10).merge(old("a", 10)));
        assert_eq!(*x.content(), *y.content());
    }

    #[test]
    fn a_change_wins_even_if_the_clock_went_back() {
        let mut item = old("future", now() + 86_400);
        let mut input = ItemInput::default();
        (input.title, input.username, input.password) = ("t".into(), "u".into(), "typed later".into());
        item.edit(&input);
        assert_eq!(item.merge(old("future", now() + 86_400)).secret.password, "typed later");
    }
}
