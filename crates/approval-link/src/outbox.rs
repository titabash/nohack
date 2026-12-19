//! 登録した端末へ渡す復旧断片の、パソコン側の預かり箱。
//!
//! 復旧断片は、利用者に控えさせずに、パソコン・登録した端末・クラウドに分けて置く。端末は
//! 自分から問い合わせてくる（パソコンから端末へは接続しない）ので、端末が取りに来るまでの間、
//! 端末の分をここに置いておく。端末が「封印して保存した」と答えたら、ここの写しは消す。
//!
//! 決めたこと:
//! - 預かる端末は 1 台だけ（[`Outbox::designate`]）。名簿に端末が何台あっても、ほかの端末には渡さない。
//!   預かる端末を替えたら、呼び出し側は復旧鍵を作り直して預け直す（前の端末の断片を無効にする）。
//! - 預け入れは、ひとまとまりで出す。[`Outbox::stage`] で集め、[`Outbox::publish`] で世代を 1 つ進めて
//!   端末に見せる。集めている途中のものは端末に見せない（2 個預けるときに、1 個だけ渡って
//!   受け取り済みになることがないように）。
//! - 世代は、前の値より大きく、かつ時刻（ミリ秒）以上にする。パソコンを替えても（復旧の後）、
//!   端末が持っている世代より小さくならない。
//!
//! 中身は秘密なので、保存は [`SealedSlot`]（パソコンの鍵で封印する実装）に任せる。平文では置かない。
//! 受け取りの返事が来るまでは、このパソコンが端末の分の断片も持っている。その間は、パソコンの
//! 中だけで復旧鍵がそろうことがある（端末がアプリを開けば解消する）。

use std::sync::{Mutex, MutexGuard};

use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::now_ms;
use crate::wire::{Deposit, DepositState, SecretText, MAX_SHARES};

/// 預かり箱の保存先。実装は、中身をこのパソコンの鍵で封印して置くこと。
pub trait SealedSlot: Send + Sync {
    fn load(&self) -> Option<Zeroizing<Vec<u8>>>;
    /// 保存できたら真。
    fn save(&self, bytes: &[u8]) -> bool;
}

#[derive(Serialize, Deserialize, Default)]
struct Saved {
    /// 復旧断片を預かる端末（名簿の id）。
    device_id: Option<String>,
    /// 出した中で、いちばん新しい世代。
    generation: u64,
    /// 端末が受け取ったと答えた世代。
    acked: u64,
    vault_id: String,
    /// 端末に見せている預け入れ（番号と断片）。受け取りの返事で空になる。
    pending: Vec<(u8, SecretText)>,
    /// 集めている途中の預け入れ。端末には見せない。
    staging: Option<Staging>,
}

#[derive(Serialize, Deserialize, Default)]
struct Staging {
    vault_id: String,
    shares: Vec<(u8, SecretText)>,
}

/// 預かり箱の様子。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct OutboxStatus {
    pub device_id: Option<String>,
    pub generation: u64,
    pub acked: u64,
    /// 端末がまだ取りに来ていない断片の数。
    pub pending: usize,
    /// 集めている途中で止まった預け入れがある（途中でアプリが終了した）。預け直しが要る。
    pub unsettled: bool,
}

impl OutboxStatus {
    /// 預かる端末が、いちばん新しい断片を持っている。
    pub fn delivered(&self) -> bool {
        self.device_id.is_some() && self.generation > 0 && self.acked == self.generation && self.pending == 0 && !self.unsettled
    }
}

pub struct Outbox {
    slot: Box<dyn SealedSlot>,
    saved: Mutex<Saved>,
}

impl Outbox {
    /// 保存してあるものを読んで開く。読めなければ空で始める。
    pub fn open(slot: Box<dyn SealedSlot>) -> Self {
        let saved = slot.load().and_then(|bytes| serde_json::from_slice::<Saved>(&bytes).ok()).unwrap_or_default();
        Self { slot, saved: Mutex::new(saved) }
    }

    fn lock(&self) -> MutexGuard<'_, Saved> {
        self.saved.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn save(&self, saved: &Saved) -> bool {
        match serde_json::to_vec(saved) {
            Ok(bytes) => self.slot.save(&Zeroizing::new(bytes)),
            Err(_) => false,
        }
    }

    pub fn status(&self) -> OutboxStatus {
        let s = self.lock();
        OutboxStatus {
            device_id: s.device_id.clone(),
            generation: s.generation,
            acked: s.acked,
            pending: s.pending.len(),
            unsettled: s.staging.is_some(),
        }
    }

    pub fn designated(&self) -> Option<String> {
        self.lock().device_id.clone()
    }

    /// 復旧断片を預かる端末を決める（None なら、どの端末にも預けない）。
    ///
    /// 替えたときは、前の端末宛ての預け入れを捨てる（別の端末に渡さない）。新しい端末は、次の
    /// 預け入れ（[`Outbox::publish`]）まで何も持っていない扱いになる。替わったら真。
    pub fn designate(&self, device_id: Option<&str>) -> bool {
        let mut s = self.lock();
        if s.device_id.as_deref() == device_id {
            return false;
        }
        s.device_id = device_id.map(str::to_owned);
        s.pending.clear();
        s.staging = None;
        s.acked = 0;
        self.save(&s);
        true
    }

    /// 預け入れに断片を足す（まだ端末には見せない）。預かる端末がなければ偽。
    pub fn stage(&self, vault_id: &str, slot: u8, share: &str) -> bool {
        let mut s = self.lock();
        if s.device_id.is_none() || share.is_empty() {
            return false;
        }
        let fresh = Staging { vault_id: vault_id.to_owned(), shares: Vec::new() };
        let staging = match s.staging.take() {
            Some(found) if found.vault_id == vault_id => found,
            _ => fresh,
        };
        let mut shares = staging.shares;
        shares.retain(|(n, _)| *n != slot);
        if shares.len() >= MAX_SHARES {
            s.staging = Some(Staging { vault_id: vault_id.to_owned(), shares });
            return false;
        }
        shares.push((slot, SecretText::new(share)));
        shares.sort_by_key(|(n, _)| *n);
        s.staging = Some(Staging { vault_id: vault_id.to_owned(), shares });
        if self.save(&s) {
            return true;
        }
        // 保存できなかった断片は、預かったことにしない（呼び出し側は、預けられなかったものとして扱う）。
        if let Some(staging) = s.staging.as_mut() {
            staging.shares.retain(|(n, _)| *n != slot);
        }
        false
    }

    /// 集めた預け入れを、新しい世代として端末に見せる。前の預け入れは置き換える。
    /// 集めたものがなければ何もしない。出した世代を返す。
    pub fn publish(&self) -> Option<u64> {
        let mut s = self.lock();
        let staging = s.staging.take()?;
        if staging.shares.is_empty() || s.device_id.is_none() {
            self.save(&s);
            return None;
        }
        s.vault_id = staging.vault_id;
        s.pending = staging.shares;
        s.generation = (s.generation + 1).max(now_ms());
        self.save(&s);
        Some(s.generation)
    }

    /// まだこのパソコンにある断片（集めている途中のものがあればそれ、なければ端末に見せているもの）。
    /// 端末が受け取ったものは、もうここにはない。
    pub fn get(&self, vault_id: &str, slot: u8) -> Option<Zeroizing<String>> {
        let s = self.lock();
        let shares = match &s.staging {
            Some(staging) if staging.vault_id == vault_id => &staging.shares,
            Some(_) => return None,
            None if s.vault_id == vault_id => &s.pending,
            None => return None,
        };
        shares.iter().find(|(n, _)| *n == slot).map(|(_, share)| Zeroizing::new(share.as_str().to_owned()))
    }

    pub fn remove(&self, vault_id: &str, slot: u8) {
        let mut s = self.lock();
        let mut changed = false;
        if let Some(staging) = s.staging.as_mut().filter(|staging| staging.vault_id == vault_id) {
            let before = staging.shares.len();
            staging.shares.retain(|(n, _)| *n != slot);
            changed |= staging.shares.len() != before;
        }
        if s.vault_id == vault_id {
            let before = s.pending.len();
            s.pending.retain(|(n, _)| *n != slot);
            changed |= s.pending.len() != before;
        }
        if changed {
            self.save(&s);
        }
    }

    /// 端末 `device_id` に見せる預け入れ。
    pub fn pending_for(&self, device_id: &str) -> DepositState {
        let s = self.lock();
        if s.device_id.as_deref() != Some(device_id) {
            return DepositState { designated: false, generation: 0, pending: None };
        }
        let pending = (!s.pending.is_empty()).then(|| Deposit {
            vault_id: s.vault_id.clone(),
            generation: s.generation,
            shares: s.pending.iter().map(|(_, share)| share.clone()).collect(),
        });
        DepositState { designated: true, generation: s.generation, pending }
    }

    /// 端末が、`generation` の預け入れを保存したと答えた。手元の写しを消す。
    ///
    /// いちばん新しい世代でなければ偽（その間に預け直した。端末はもう一度尋ねる）。
    /// 同じ返事が 2 度届いても真を返す。
    pub fn acknowledge(&self, device_id: &str, generation: u64) -> bool {
        let mut s = self.lock();
        if s.device_id.as_deref() != Some(device_id) || generation == 0 || generation != s.generation {
            return false;
        }
        if s.acked != generation || !s.pending.is_empty() {
            s.acked = generation;
            s.pending.clear();
            self.save(&s);
        }
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// テスト用の保存先（封印はしない）。
    #[derive(Clone, Default)]
    struct Memory(Arc<Mutex<Option<Vec<u8>>>>, Arc<Mutex<bool>>);

    impl SealedSlot for Memory {
        fn load(&self) -> Option<Zeroizing<Vec<u8>>> {
            self.0.lock().unwrap().clone().map(Zeroizing::new)
        }
        fn save(&self, bytes: &[u8]) -> bool {
            if *self.1.lock().unwrap() {
                return false;
            }
            *self.0.lock().unwrap() = Some(bytes.to_vec());
            true
        }
    }

    fn texts(d: &DepositState) -> Vec<String> {
        d.pending.iter().flat_map(|p| p.shares.iter().map(|s| s.as_str().to_owned())).collect()
    }

    #[test]
    fn a_deposit_is_shown_whole_and_erased_when_acknowledged() {
        let disk = Memory::default();
        let outbox = Outbox::open(Box::new(disk.clone()));
        // 預かる端末がなければ、預けられない。
        assert!(!outbox.stage("v", 0, "a"));
        assert!(outbox.designate(Some("phone")));
        assert!(!outbox.status().delivered());

        // 集めている途中のものは、端末に見せない。
        assert!(outbox.stage("v", 0, "a"));
        assert!(outbox.pending_for("phone").pending.is_none());
        assert!(outbox.status().unsettled);
        assert!(outbox.stage("v", 1, "b"));
        assert_eq!(outbox.get("v", 1).as_deref().map(String::as_str), Some("b"));
        assert_eq!(outbox.get("other", 1), None);
        let generation = outbox.publish().unwrap();
        let shown = outbox.pending_for("phone");
        assert_eq!((shown.designated, shown.generation, texts(&shown)), (true, generation, vec!["a".to_owned(), "b".to_owned()]));
        // ほかの端末には見せない。
        assert_eq!(outbox.pending_for("other"), DepositState { designated: false, generation: 0, pending: None });
        assert!(!outbox.acknowledge("other", generation));
        assert!(!outbox.acknowledge("phone", generation - 1));
        assert!(String::from_utf8(disk.load().unwrap().to_vec()).unwrap().contains("\"a\""), "kept until acknowledged");

        // 起動し直しても、受け取りの返事が来るまで残っている。
        let reopened = Outbox::open(Box::new(disk.clone()));
        assert_eq!(texts(&reopened.pending_for("phone")), ["a", "b"]);
        assert!(reopened.acknowledge("phone", generation));
        assert!(reopened.acknowledge("phone", generation), "a repeated answer is fine");
        assert!(reopened.pending_for("phone").pending.is_none());
        assert_eq!(reopened.get("v", 0), None);
        assert!(reopened.status().delivered());
        let on_disk = String::from_utf8(disk.load().unwrap().to_vec()).unwrap();
        assert!(!on_disk.contains("\"a\"") && !on_disk.contains("\"b\""), "{on_disk}");
    }

    #[test]
    fn a_new_deposit_replaces_the_old_one_with_a_higher_generation() {
        let outbox = Outbox::open(Box::new(Memory::default()));
        outbox.designate(Some("phone"));
        outbox.stage("v", 0, "old-0");
        outbox.stage("v", 1, "old-1");
        let first = outbox.publish().unwrap();
        // 端末が取りに来る前に預け直す（今度は 1 個だけ）。
        outbox.stage("v", 0, "new-0");
        assert_eq!(outbox.get("v", 1), None, "while collecting, only the new shares are visible to the tidy-up");
        let second = outbox.publish().unwrap();
        assert!(second > first);
        assert_eq!(texts(&outbox.pending_for("phone")), ["new-0"]);
        assert!(!outbox.acknowledge("phone", first), "the old generation can no longer be acknowledged");
        assert!(outbox.acknowledge("phone", second));
        // 受け取った後の預け直しも、世代が進む。
        outbox.stage("v", 0, "newer-0");
        let third = outbox.publish().unwrap();
        assert!(third > second);
        assert!(!outbox.status().delivered());
        assert_eq!(outbox.publish(), None, "nothing collected, nothing published");
    }

    #[test]
    fn changing_the_phone_drops_what_was_meant_for_the_old_one() {
        let outbox = Outbox::open(Box::new(Memory::default()));
        outbox.designate(Some("old"));
        outbox.stage("v", 0, "for-old");
        let generation = outbox.publish().unwrap();
        assert!(outbox.designate(Some("new")));
        assert!(!outbox.designate(Some("new")));
        assert!(outbox.pending_for("new").pending.is_none(), "the new phone never gets the old phone's share");
        assert!(!outbox.pending_for("old").designated);
        assert!(!outbox.acknowledge("old", generation));
        assert!(!outbox.status().delivered());
        outbox.designate(None);
        assert!(!outbox.stage("v", 0, "x"));
    }

    #[test]
    fn a_share_that_cannot_be_saved_is_not_accepted() {
        let disk = Memory::default();
        let outbox = Outbox::open(Box::new(disk.clone()));
        outbox.designate(Some("phone"));
        *disk.1.lock().unwrap() = true;
        assert!(!outbox.stage("v", 0, "a"));
    }
}
