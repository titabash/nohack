//! 復旧断片の置き場所。
//!
//! 復旧断片（2-of-3）を利用者に書き写させる代わりに、独立した置き場所へ自動で預ける。
//! 置き場所は差し替えられる: 端末の中、利用者自身のクラウド（Apple、Google）など。
//!
//! 預け方は、使えるクラウドの数で決まる（[`Tier`]）:
//!
//! - クラウドが 2 つ: 端末・Apple・Google に 1 個ずつ。どれか 1 か所を破られても開けない。
//!   端末を失っても、2 つのクラウドから復旧できる。
//! - クラウドが 1 つ: そのクラウドに 2 個、端末に 1 個。端末を失ってもクラウドだけで
//!   復旧できるが、そのクラウドを破られると開かれる（同期されるパスキーと同じ前提）。
//! - クラウドなし: 端末に 1 個。残りの 2 個は利用者が控える。
//!
//! 「クラウドが 2 つ」と数えるのは、提供元（[`Provider`]）が異なる場合だけ。同じ提供元の
//! 置き場所を 2 つ使っても、そのアカウントを破られれば両方とも失うので、1 つと数える。
//!
//! どの場合も、運営元のサーバーには何も置かない。

use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum StoreError {
    /// この環境では使えない（未サインイン、権限なし、未対応の OS など）。
    #[error("this share store is not available here")]
    Unavailable,
    #[error("share store failed: {0}")]
    Failed(String),
}

/// 置き場所の提供元。守りの独立性を判定するのに使う。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Provider {
    /// この端末の中。
    Device,
    Apple,
    Google,
    Microsoft,
}

/// 復旧断片を 1 か所に預ける先。1 つの Vault につき、複数の断片を番号付きで預けられる。
pub trait ShareStore {
    /// 画面に出す名前（「この端末」「iCloud キーチェーン」など）。
    fn label(&self) -> &str;
    /// 提供元。同じ提供元の置き場所は、独立した守りとして数えない。
    fn provider(&self) -> Provider;
    /// いま使えるか。預ける前の確認に使う。
    fn is_available(&self) -> bool;
    fn put(&self, vault_id: &str, slot: u8, share: &str) -> Result<(), StoreError>;
    fn get(&self, vault_id: &str, slot: u8) -> Result<Option<Zeroizing<String>>, StoreError>;
    fn remove(&self, vault_id: &str, slot: u8) -> Result<(), StoreError>;
}

/// 復旧の守りの段階。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    /// 利用者が断片を控える。
    Manual,
    /// クラウド 1 つで復旧できる。
    SingleCloud,
    /// 独立したクラウド 2 つがそろって初めて復旧できる。
    TwoClouds,
}

/// 預けた結果。
#[derive(Debug)]
pub struct Placement {
    pub tier: Tier,
    /// 預けた先の名前（断片 1 個につき 1 つ。同じ先に 2 個預けたら 2 回出る）。
    pub stored_in: Vec<String>,
    /// 預けられず、利用者が控える必要がある断片。
    pub manual: Vec<Zeroizing<String>>,
}

/// 1 つの置き場所の中で、断片を区別するための番号の上限。
const SLOTS: u8 = 2;

/// 断片 3 個を、端末と使えるクラウドに預ける。預けられなかった分は `manual` に残る。
///
/// 途中で失敗した置き場所があれば、その分は利用者が控える側に回す。黙って失うことはしない。
pub fn place(
    vault_id: &str,
    shares: Vec<Zeroizing<String>>,
    device: &dyn ShareStore,
    clouds: &[&dyn ShareStore],
) -> Placement {
    // 使える置き場所のうち、提供元が重ならないものだけを順に選ぶ。
    let mut available: Vec<&dyn ShareStore> = Vec::new();
    for cloud in clouds.iter().copied().filter(|c| c.is_available() && c.provider() != Provider::Device) {
        if !available.iter().any(|chosen| chosen.provider() == cloud.provider()) {
            available.push(cloud);
        }
    }
    // (預け先, 番号) の割り当て。断片の順に対応する。
    let targets: Vec<Option<(&dyn ShareStore, u8)>> = match available.as_slice() {
        [a, b, ..] => vec![Some((device, 0)), Some((*a, 0)), Some((*b, 0))],
        [a] => vec![Some((device, 0)), Some((*a, 0)), Some((*a, 1))],
        [] => vec![Some((device, 0)), None, None],
    };
    let mut stored_in = Vec::new();
    let mut manual = Vec::new();
    let mut cloud_ok = 0;
    for (share, target) in shares.into_iter().zip(targets) {
        match target {
            Some((store, slot)) if store.is_available() && store.put(vault_id, slot, &share).is_ok() => {
                stored_in.push(store.label().to_owned());
                if !std::ptr::addr_eq(store, device) {
                    cloud_ok += 1;
                }
            }
            _ => manual.push(share),
        }
    }
    // 実際に預けられた結果から段階を決める（予定ではなく）。
    let tier = match (available.len(), cloud_ok) {
        (2.., 2) => Tier::TwoClouds,
        (1, 2) => Tier::SingleCloud,
        _ => Tier::Manual,
    };
    Placement { tier, stored_in, manual }
}

/// 置き場所から、預けてある断片を集める。使えない置き場所は飛ばす。
pub fn collect(vault_id: &str, stores: &[&dyn ShareStore]) -> Vec<Zeroizing<String>> {
    let mut shares = Vec::new();
    for store in stores.iter().filter(|s| s.is_available()) {
        for slot in 0..SLOTS {
            if let Ok(Some(share)) = store.get(vault_id, slot) {
                shares.push(share);
            }
        }
    }
    shares
}

/// 預けてある断片を全て消す（復旧後に古い断片を片付けるとき）。
pub fn clear(vault_id: &str, stores: &[&dyn ShareStore]) {
    for store in stores.iter().filter(|s| s.is_available()) {
        for slot in 0..SLOTS {
            let _ = store.remove(vault_id, slot);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{reconstruct, RecoveryPublicKey, RecoverySecret, RecoveryShare};
    use rand_core::OsRng;
    use std::cell::RefCell;
    use std::collections::BTreeMap;

    /// テスト用の置き場所。`broken` なら書き込みに失敗する。
    struct Memory {
        provider: Provider,
        label: &'static str,
        available: bool,
        broken: bool,
        items: RefCell<BTreeMap<(String, u8), String>>,
    }

    impl Memory {
        fn new(label: &'static str) -> Self {
            let provider = match label {
                "device" => Provider::Device,
                "apple" | "apple-2" => Provider::Apple,
                "microsoft" => Provider::Microsoft,
                _ => Provider::Google,
            };
            Self { provider, label, available: true, broken: false, items: RefCell::default() }
        }
    }

    impl ShareStore for Memory {
        fn label(&self) -> &str {
            self.label
        }
        fn provider(&self) -> Provider {
            self.provider
        }
        fn is_available(&self) -> bool {
            self.available
        }
        fn put(&self, vault_id: &str, slot: u8, share: &str) -> Result<(), StoreError> {
            if self.broken {
                return Err(StoreError::Failed("write failed".into()));
            }
            self.items.borrow_mut().insert((vault_id.to_owned(), slot), share.to_owned());
            Ok(())
        }
        fn get(&self, vault_id: &str, slot: u8) -> Result<Option<Zeroizing<String>>, StoreError> {
            Ok(self.items.borrow().get(&(vault_id.to_owned(), slot)).cloned().map(Zeroizing::new))
        }
        fn remove(&self, vault_id: &str, slot: u8) -> Result<(), StoreError> {
            self.items.borrow_mut().remove(&(vault_id.to_owned(), slot));
            Ok(())
        }
    }

    fn shares() -> (Vec<Zeroizing<String>>, RecoveryPublicKey) {
        let (secret, public) = RecoverySecret::generate(&mut OsRng);
        (secret.split(2, 3, &mut OsRng).unwrap().iter().map(RecoveryShare::encode).collect(), public)
    }

    fn recovers(found: &[Zeroizing<String>], public: &RecoveryPublicKey) -> bool {
        let decoded: Vec<_> = found.iter().filter_map(|s| RecoveryShare::decode(s).ok()).collect();
        reconstruct(&decoded, 2, public).is_ok()
    }

    #[test]
    fn two_clouds_no_single_place_is_enough() {
        let (device, apple, google) = (Memory::new("device"), Memory::new("apple"), Memory::new("google"));
        let (shares, public) = shares();
        let placed = place("v", shares, &device, &[&apple, &google]);
        assert_eq!(placed.tier, Tier::TwoClouds);
        assert!(placed.manual.is_empty(), "the user writes nothing down");
        assert_eq!(placed.stored_in, ["device", "apple", "google"]);

        // どれか 1 か所だけでは復旧できない
        for one in [&device, &apple, &google] {
            assert!(!recovers(&collect("v", &[one]), &public));
        }
        // 端末を失っても、2 つのクラウドで復旧できる。片方のクラウドを失っても、端末ともう片方で復旧できる。
        assert!(recovers(&collect("v", &[&apple, &google]), &public));
        assert!(recovers(&collect("v", &[&device, &google]), &public));
        // 別の Vault の断片は出てこない
        assert!(collect("other", &[&device, &apple, &google]).is_empty());
    }

    #[test]
    fn two_stores_from_the_same_provider_count_as_one_cloud() {
        let (device, apple, apple_2) = (Memory::new("device"), Memory::new("apple"), Memory::new("apple-2"));
        let (shares, public) = shares();
        let placed = place("v", shares, &device, &[&apple, &apple_2]);
        // 同じ提供元を 2 つ並べても「2 つのクラウド」にはならず、2 つ目は使われない
        assert_eq!(placed.tier, Tier::SingleCloud);
        assert_eq!(placed.stored_in, ["device", "apple", "apple"]);
        assert!(collect("v", &[&apple_2]).is_empty());
        assert!(recovers(&collect("v", &[&apple]), &public));

        // 提供元が違う置き場所が後ろにあれば、それが 2 つ目として選ばれる
        let (device, apple, apple_2, microsoft) =
            (Memory::new("device"), Memory::new("apple"), Memory::new("apple-2"), Memory::new("microsoft"));
        let (shares, _) = self::shares();
        let placed = place("v", shares, &device, &[&apple, &apple_2, &microsoft]);
        assert_eq!(placed.tier, Tier::TwoClouds);
        assert_eq!(placed.stored_in, ["device", "apple", "microsoft"]);
    }

    #[test]
    fn one_cloud_recovers_alone_after_device_loss() {
        let (device, apple) = (Memory::new("device"), Memory::new("apple"));
        let mut google = Memory::new("google");
        google.available = false;
        let (shares, public) = shares();
        let placed = place("v", shares, &device, &[&apple, &google]);
        assert_eq!(placed.tier, Tier::SingleCloud);
        assert!(placed.manual.is_empty());
        assert_eq!(placed.stored_in, ["device", "apple", "apple"]);
        assert!(recovers(&collect("v", &[&apple]), &public));
        assert!(!recovers(&collect("v", &[&device]), &public));
    }

    #[test]
    fn without_a_cloud_the_user_keeps_two_shares() {
        let device = Memory::new("device");
        let (shares, public) = shares();
        let placed = place("v", shares, &device, &[]);
        assert_eq!(placed.tier, Tier::Manual);
        assert_eq!(placed.manual.len(), 2);
        assert!(recovers(&placed.manual, &public), "the two manual shares are enough on their own");
    }

    #[test]
    fn a_failed_store_never_loses_a_share_silently() {
        let (device, apple) = (Memory::new("device"), Memory::new("apple"));
        let mut google = Memory::new("google");
        google.broken = true;
        let (shares, public) = shares();
        let placed = place("v", shares, &device, &[&apple, &google]);
        // 預けられなかった 1 個は利用者に渡り、段階は「2 つのクラウド」と名乗らない
        assert_eq!(placed.tier, Tier::Manual);
        assert_eq!(placed.manual.len(), 1);
        let mut found = collect("v", &[&apple]);
        found.extend(placed.manual);
        assert!(recovers(&found, &public));

        clear("v", &[&device, &apple]);
        assert!(collect("v", &[&device, &apple, &google]).is_empty());
    }
}
