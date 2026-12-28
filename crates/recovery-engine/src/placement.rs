//! 復旧断片の置き場所。
//!
//! 復旧断片（2-of-3）を利用者に書き写させる代わりに、独立した置き場所へ自動で預ける。
//! 置き場所は差し替えられる: 端末の中、登録したスマートフォン、利用者自身のクラウド（Apple、Google）など。
//!
//! 預け方は、端末の外の置き場所（以下「クラウド」。登録したスマートフォンも、ここでは同じ扱い）の
//! 数と種類で決まる（[`Tier`]）。呼び出し側は、使いたい順に並べて渡す（スマートフォンがあれば先頭）:
//!
//! - 2 つ以上（スマートフォンとクラウド、または提供元の違うクラウド 2 つ）: 端末と、先頭の 2 つに
//!   1 個ずつ。どれか 1 か所を破られても開けない。端末を失っても、残りの 2 か所から復旧できる。
//! - 端末間で暗号化される置き場所（登録したスマートフォン、iCloud キーチェーン）が 1 つ: そこに 2 個、
//!   端末に 1 個。端末を失っても、そこだけで復旧できる。提供元にも中身は見えないが、
//!   その置き場所を破られると開かれる（iCloud キーチェーンなら、アカウントと端末のパスコード。
//!   同期されるパスキーと同じ前提）。
//! - 提供元から中身が見えるクラウド（Google、Microsoft）が 1 つ: そのクラウドに 1 個、
//!   端末に 1 個。残りの 1 個は預け先がなく、`manual` に入る。
//! - 何もない: 端末に 1 個。残りの 2 個は `manual` に入る。
//!
//! `manual` に入った断片をどうするかは、呼び出し側が決める。デスクトップアプリは利用者に渡さずに
//! 捨て、「復旧の備えがまだ」と覚えておく（スマートフォンを登録するか、クラウドをつなぐと、
//! 復旧鍵を作り直して預け直す）。
//!
//! 「2 つ」と数えるのは、提供元（[`Provider`]）が異なる場合だけ。同じ提供元の
//! 置き場所を 2 つ使っても、そのアカウントを破られれば両方とも失うので、1 つと数える。
//!
//! 守る性質: 提供元から中身が見える置き場所（[`ShareStore::is_end_to_end_encrypted`] が偽）には、
//! 断片を 1 個しか置かない。そこに 2 個置くと、提供元・アカウントの乗っ取り・盗まれた接続の
//! トークンのどれか 1 つだけで復旧鍵がそろってしまう。
//!
//! ここで決める 3 つの置き場所に、運営元のサーバーは含まない。
//! 希望者が NoHack のクラウドに 1 個だけ預ける仕組みは、別に [`crate::assisted`] にある。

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
    /// 利用者が登録したスマートフォン。断片は、認証された直接の通信路で渡り、スマートフォンの
    /// 鍵で封印して置かれる（どの提供元も経由しない）。
    Phone,
}

/// 復旧断片を 1 か所に預ける先。1 つの Vault につき、複数の断片を番号付きで預けられる。
pub trait ShareStore {
    /// 画面に出す名前（「この端末」「iCloud キーチェーン」など）。
    fn label(&self) -> &str;
    /// 提供元。同じ提供元の置き場所は、独立した守りとして数えない。
    fn provider(&self) -> Provider;
    /// いま使えるか。預ける前の確認に使う。
    fn is_available(&self) -> bool;
    /// 預けた中身が端末間で暗号化され、提供元にも読めないか。
    ///
    /// 偽（既定）の置き場所には、断片を 1 個しか置かない。真にしてよいのは、提供元も、
    /// 提供元への接続のトークンを盗んだ人も、中身を読めない置き場所だけ（iCloud キーチェーン）。
    fn is_end_to_end_encrypted(&self) -> bool {
        false
    }
    fn put(&self, vault_id: &str, slot: u8, share: &str) -> Result<(), StoreError>;
    fn get(&self, vault_id: &str, slot: u8) -> Result<Option<Zeroizing<String>>, StoreError>;
    fn remove(&self, vault_id: &str, slot: u8) -> Result<(), StoreError>;
}

/// 復旧の守りの段階。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tier {
    /// 預け先のない断片が残った（`manual`）。それがないと、端末を失ったときに復旧できない。
    Manual,
    /// 端末の外の 1 か所で復旧できる（端末間で暗号化される置き場所に 2 個預けた場合だけ）。
    SingleCloud,
    /// 端末の外の、独立した 2 か所がそろって初めて復旧できる。
    TwoClouds,
}

/// 預けた結果。
#[derive(Debug)]
pub struct Placement {
    pub tier: Tier,
    /// 預けた先の名前（断片 1 個につき 1 つ。同じ先に 2 個預けたら 2 回出る）。
    pub stored_in: Vec<String>,
    /// 預けられなかった断片。呼び出し側が扱いを決める（デスクトップアプリは、利用者に渡さずに捨てる）。
    pub manual: Vec<Zeroizing<String>>,
    /// 提供元から中身が見えるために、断片を 1 個までに抑えた置き場所の名前。空でなければ、
    /// `manual` の断片は書き込みの失敗ではなく、この決まりのために利用者へ渡したもの。
    pub limited: Vec<String>,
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
    place_and_record(vault_id, shares, device, clouds).0
}

/// [`place`] の中身。預けた結果に加えて、書き込めた断片と、書き込みに失敗した場所を返す。
fn place_and_record<'a>(
    vault_id: &str,
    shares: Vec<Zeroizing<String>>,
    device: &'a dyn ShareStore,
    clouds: &[&'a dyn ShareStore],
) -> (Placement, Vec<Zeroizing<String>>, Vec<(&'a dyn ShareStore, u8)>) {
    // 使える置き場所のうち、提供元が重ならないものだけを順に選ぶ。
    let mut available: Vec<&dyn ShareStore> = Vec::new();
    for cloud in clouds.iter().copied().filter(|c| c.is_available() && c.provider() != Provider::Device) {
        if !available.iter().any(|chosen| chosen.provider() == cloud.provider()) {
            available.push(cloud);
        }
    }
    let mut limited = Vec::new();
    // (預け先, 番号) の割り当て。断片の順に対応する。
    let targets: Vec<Option<(&dyn ShareStore, u8)>> = match available.as_slice() {
        [a, b, ..] => vec![Some((device, 0)), Some((*a, 0)), Some((*b, 0))],
        // 2 個預けてよいのは、提供元にも中身が読めない置き場所だけ。
        [a] if a.is_end_to_end_encrypted() => vec![Some((device, 0)), Some((*a, 0)), Some((*a, 1))],
        [a] => {
            limited.push(a.label().to_owned());
            vec![Some((device, 0)), Some((*a, 0)), None]
        }
        [] => vec![Some((device, 0)), None, None],
    };
    let mut stored_in = Vec::new();
    let mut manual = Vec::new();
    let mut written = Vec::new();
    let mut failed = Vec::new();
    let mut cloud_ok = 0;
    for (share, target) in shares.into_iter().zip(targets) {
        match target {
            Some((store, slot)) if store.is_available() && store.put(vault_id, slot, &share).is_ok() => {
                stored_in.push(store.label().to_owned());
                if !std::ptr::addr_eq(store, device) {
                    cloud_ok += 1;
                }
                written.push(share);
            }
            other => {
                failed.extend(other);
                manual.push(share);
            }
        }
    }
    // 実際に預けられた結果から段階を決める（予定ではなく）。クラウドに預けたのが 1 個だけなら、
    // 利用者が控えた断片がないと端末を失ったときに復旧できないので、「クラウド」の段階を名乗らない。
    let tier = match (available.len(), cloud_ok) {
        (2.., 2) => Tier::TwoClouds,
        (1, 2) => Tier::SingleCloud,
        _ => Tier::Manual,
    };
    (Placement { tier, stored_in, manual, limited }, written, failed)
}

/// 預けてある断片を、新しい断片に置き換える。[`clear`] してから [`place`] する代わりに使う。
///
/// 先に新しい断片を預け（同じ番号の古い断片は上書きされる）、その後で `everywhere` に残った
/// 古い断片を片付ける。先に消さないので、途中でアプリが終了したり書き込みに失敗したりしても、
/// 断片を持っていた置き場所が空になることはない。
///
/// `everywhere` は片付ける対象の全ての置き場所（端末と、接続している全てのクラウド。今回は
/// 預け先に選ばれなかったものも含める）。`device` と `clouds` に渡したものは、同じ参照を
/// ここにも渡すこと。片付けでは次のものを消さない:
///
/// - 今回預けた断片（中身を読んで確かめる。読めなかった場所は消さない）。
/// - 今回の書き込みに失敗した場所の古い断片。その分の新しい断片は `manual` に入り、その
///   置き場所は `stored_in` に出ず、段階も実際に預けられた分だけで決まる。
///
/// 残った古い断片は、新しい断片と混ざっていても復元の邪魔にならない（[`crate::reconstruct`]）。
///
/// 以前の版は、提供元から中身が見えるクラウド 1 つに断片を 2 個預けていた。その 2 個目は
/// 今回の預け先に入らないので、ここで片付く（[`overexposed`] で、片付けが要るかを先に調べられる）。
pub fn replace(
    vault_id: &str,
    shares: Vec<Zeroizing<String>>,
    device: &dyn ShareStore,
    clouds: &[&dyn ShareStore],
    everywhere: &[&dyn ShareStore],
) -> Placement {
    let (placement, written, failed) = place_and_record(vault_id, shares, device, clouds);
    for store in everywhere.iter().copied().filter(|s| s.is_available()) {
        for slot in 0..SLOTS {
            if failed.iter().any(|(f, s)| std::ptr::addr_eq(*f, store) && *s == slot) {
                continue;
            }
            // 中身で判断する。同じ置き場所を指す別の値を渡されても、今回預けた断片は消さない。
            if let Ok(Some(found)) = store.get(vault_id, slot) {
                if !written.iter().any(|w| w.as_str() == found.as_str()) {
                    let _ = store.remove(vault_id, slot);
                }
            }
        }
    }
    placement
}

/// 提供元から中身が見えるのに、断片を 2 個以上預かっている置き場所の名前を返す。
///
/// 以前の版で預けた Vault に残っていることがある。空でなければ、復旧鍵を作り直して
/// [`replace`] で預け直すこと（2 個目を消すだけでは、端末を失ったときに復旧できなくなる。
/// 作り直せば、利用者が控える断片が 1 個渡る）。読めない置き場所と使えない置き場所は数えない。
pub fn overexposed(vault_id: &str, stores: &[&dyn ShareStore]) -> Vec<String> {
    let mut found = Vec::new();
    for store in stores.iter().filter(|s| s.is_available() && s.provider() != Provider::Device && !s.is_end_to_end_encrypted()) {
        let held = (0..SLOTS).filter(|slot| matches!(store.get(vault_id, *slot), Ok(Some(_)))).count();
        if held > 1 {
            found.push(store.label().to_owned());
        }
    }
    found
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
                "phone" => Provider::Phone,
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
        fn is_end_to_end_encrypted(&self) -> bool {
            // テストでは、Apple の置き場所（iCloud キーチェーンと同じ）と、登録したスマートフォンが
            // 端末間で暗号化される。
            matches!(self.provider, Provider::Apple | Provider::Phone)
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
    fn a_cloud_its_provider_can_read_never_holds_two_shares() {
        // 提供元から中身が見えるクラウド 1 つだけ（iCloud キーチェーンのない端末で Google だけを接続）。
        for label in ["google", "microsoft"] {
            let (device, cloud) = (Memory::new("device"), Memory::new(label));
            let (shares, public) = shares();
            let third = shares[2].to_string();
            let placed = place("v", shares, &device, &[&cloud]);
            // クラウドには 1 個だけ。3 個目は利用者が控える。「クラウド 1 つで復旧できる」とは名乗らない。
            assert_eq!(placed.stored_in, ["device", label]);
            assert_eq!(texts(&placed.manual), [third.as_str()]);
            assert_eq!(placed.tier, Tier::Manual);
            assert_eq!(placed.limited, [label]);
            assert_eq!(cloud.items.borrow().len(), 1);
            assert!(overexposed("v", &[&device, &cloud]).is_empty());
            // そのクラウド（提供元、乗っ取られたアカウント、盗まれたトークン）だけでは開けない。
            for one in [&device, &cloud] {
                assert!(!recovers(&collect("v", &[one]), &public));
            }
            assert!(!recovers(&placed.manual, &public));
            // 端末を失っても、クラウドの 1 個と控えた 1 個で復旧できる。端末が残っていれば控えは要らない。
            let mut found = collect("v", &[&cloud]);
            found.extend(placed.manual);
            assert!(recovers(&found, &public));
            assert!(recovers(&collect("v", &[&device, &cloud]), &public));
        }

        // 同じ提供元の置き場所を 2 つ並べても、2 個目は預けない。
        let (device, google, google_2) = (Memory::new("device"), Memory::new("google"), Memory::new("google-2"));
        let (shares, _) = shares();
        let placed = place("v", shares, &device, &[&google, &google_2]);
        assert_eq!((placed.tier, placed.manual.len()), (Tier::Manual, 1));
        assert_eq!(google.items.borrow().len() + google_2.items.borrow().len(), 1);
    }

    #[test]
    fn two_readable_clouds_from_different_companies_need_nothing_written_down() {
        let (device, google, microsoft) = (Memory::new("device"), Memory::new("google"), Memory::new("microsoft"));
        let (shares, public) = shares();
        let placed = place("v", shares, &device, &[&google, &microsoft]);
        assert_eq!(placed.tier, Tier::TwoClouds);
        assert!(placed.manual.is_empty() && placed.limited.is_empty());
        assert_eq!(placed.stored_in, ["device", "google", "microsoft"]);
        for one in [&device, &google, &microsoft] {
            assert_eq!(collect("v", &[one]).len(), 1);
            assert!(!recovers(&collect("v", &[one]), &public));
        }
        assert!(recovers(&collect("v", &[&google, &microsoft]), &public));
    }

    #[test]
    fn replacing_removes_the_second_share_an_older_version_left_in_a_readable_cloud() {
        // 以前の版の預け方: クラウドが Google だけのとき、Google に 2 個預けていた。
        let (device, google) = (Memory::new("device"), Memory::new("google"));
        let (old, old_public) = shares();
        device.put("v", 0, &old[0]).unwrap();
        google.put("v", 0, &old[1]).unwrap();
        google.put("v", 1, &old[2]).unwrap();
        assert!(recovers(&collect("v", &[&google]), &old_public), "the old plan let Google alone recover");
        assert_eq!(overexposed("v", &[&device, &google]), ["google"]);

        // 復旧鍵を作り直して預け直すと、今の預け方にそろう。
        let (new, new_public) = shares();
        let expected: Vec<String> = new.iter().map(|s| s.to_string()).collect();
        let placed = replace("v", new, &device, &[&google], &[&device, &google]);
        assert_eq!(placed.tier, Tier::Manual);
        assert_eq!(placed.stored_in, ["device", "google"]);
        assert_eq!(texts(&placed.manual), [expected[2].as_str()]);
        // Google に残るのは新しい 1 個だけ。古い 2 個目は消えていて、古い鍵も新しい鍵も Google だけではそろわない。
        assert_eq!(texts(&collect("v", &[&google])), [expected[1].as_str()]);
        assert!(!recovers(&collect("v", &[&google]), &old_public));
        assert!(!recovers(&collect("v", &[&google]), &new_public));
        assert!(overexposed("v", &[&device, &google]).is_empty());

        // 端末間で暗号化されるクラウドに 2 個あるのは、今の預け方どおり。
        let apple = Memory::new("apple");
        let (shares, _) = shares();
        place("v", shares, &device, &[&apple]);
        assert_eq!(apple.items.borrow().len(), 2);
        assert!(overexposed("v", &[&device, &apple]).is_empty());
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

    fn texts(found: &[Zeroizing<String>]) -> Vec<&str> {
        found.iter().map(|s| s.as_str()).collect()
    }

    #[test]
    fn replacing_overwrites_and_then_tidies_what_is_left_over() {
        // 前回: クラウド 1 つ（Apple に 2 個）。今回: Google が増えて、クラウド 2 つになる。
        let (device, apple, google) = (Memory::new("device"), Memory::new("apple"), Memory::new("google"));
        let (old, _) = shares();
        assert_eq!(place("v", old, &device, &[&apple]).stored_in, ["device", "apple", "apple"]);
        // 以前使っていて今は預け先に選ばれない置き場所にも、古い断片が残っている。
        let apple_2 = Memory::new("apple-2");
        apple_2.put("v", 0, "stale").unwrap();
        apple_2.put("other", 0, "another vault").unwrap();

        let (new, public) = shares();
        let expected: Vec<String> = new.iter().map(|s| s.to_string()).collect();
        let placed = replace("v", new, &device, &[&apple, &apple_2, &google], &[&device, &apple, &apple_2, &google]);
        assert_eq!(placed.tier, Tier::TwoClouds);
        assert!(placed.manual.is_empty());
        assert_eq!(placed.stored_in, ["device", "apple", "google"]);
        // 残っているのは新しい 3 個だけ。Apple の 2 個目と、使わなくなった置き場所の分は片付いている。
        assert_eq!(texts(&collect("v", &[&device, &apple, &apple_2, &google])), expected);
        assert!(!recovers(&collect("v", &[&apple]), &public), "one cloud alone is no longer enough");
        assert!(recovers(&collect("v", &[&apple, &google]), &public));
        // 別の Vault の断片には触れない
        assert_eq!(texts(&collect("other", &[&apple_2])), ["another vault"]);
    }

    #[test]
    fn a_phone_and_a_cloud_hold_one_share_each() {
        // スマートフォンを先頭に渡す。クラウドが読める種類（Google）でも、1 個ずつなので何も残らない。
        for cloud in ["apple", "google", "microsoft"] {
            let (device, phone, cloud) = (Memory::new("device"), Memory::new("phone"), Memory::new(cloud));
            let (shares, public) = shares();
            let placed = place("v", shares, &device, &[&phone, &cloud]);
            assert_eq!(placed.tier, Tier::TwoClouds);
            assert!(placed.manual.is_empty() && placed.limited.is_empty());
            assert_eq!(placed.stored_in, ["device", "phone", cloud.label]);
            for one in [&device, &phone, &cloud] {
                assert_eq!(collect("v", &[one]).len(), 1);
                assert!(!recovers(&collect("v", &[one]), &public));
            }
            // パソコンを失っても、スマートフォンとクラウドで復旧できる。
            assert!(recovers(&collect("v", &[&phone, &cloud]), &public));
        }
        // クラウドが 2 つあっても、スマートフォンと最初のクラウドを使う。
        let (device, phone, apple, google) = (Memory::new("device"), Memory::new("phone"), Memory::new("apple"), Memory::new("google"));
        let (shares, _) = shares();
        assert_eq!(place("v", shares, &device, &[&phone, &apple, &google]).stored_in, ["device", "phone", "apple"]);
        assert!(collect("v", &[&google]).is_empty());
    }

    #[test]
    fn a_phone_alone_holds_two_shares_until_a_cloud_is_connected() {
        let (device, phone) = (Memory::new("device"), Memory::new("phone"));
        let (shares, public) = shares();
        let placed = place("v", shares, &device, &[&phone]);
        assert_eq!(placed.tier, Tier::SingleCloud);
        assert!(placed.manual.is_empty(), "nothing is left for the user");
        assert_eq!(placed.stored_in, ["device", "phone", "phone"]);
        assert!(recovers(&collect("v", &[&phone]), &public), "the phone alone restores after the computer is lost");
        assert!(overexposed("v", &[&device, &phone]).is_empty());

        // 後からクラウドをつないだら、作り直して 1 個ずつにする。スマートフォンの 2 個目は片付く。
        let google = Memory::new("google");
        let (new, new_public) = self::shares();
        let placed = replace("v", new, &device, &[&phone, &google], &[&device, &phone, &google]);
        assert_eq!(placed.stored_in, ["device", "phone", "google"]);
        assert!(placed.manual.is_empty());
        assert_eq!(phone.items.borrow().len(), 1);
        assert!(!recovers(&collect("v", &[&phone]), &new_public));
        assert!(recovers(&collect("v", &[&phone, &google]), &new_public));
    }

    #[test]
    fn replacing_works_with_a_store_that_no_longer_shows_what_it_handed_over() {
        /// スマートフォンの置き場所と同じ振る舞い: 預かったものは、相手が受け取るまでしか読めない。
        struct HandsOver(Memory, RefCell<Vec<String>>);
        impl HandsOver {
            /// 相手（スマートフォン）が受け取った。手元の写しは消える。
            fn deliver(&self) {
                let taken: Vec<String> = self.0.items.borrow().values().cloned().collect();
                self.0.items.borrow_mut().clear();
                *self.1.borrow_mut() = taken;
            }
        }
        impl ShareStore for HandsOver {
            fn label(&self) -> &str {
                self.0.label()
            }
            fn provider(&self) -> Provider {
                Provider::Phone
            }
            fn is_available(&self) -> bool {
                true
            }
            fn is_end_to_end_encrypted(&self) -> bool {
                true
            }
            fn put(&self, vault_id: &str, slot: u8, share: &str) -> Result<(), StoreError> {
                self.0.put(vault_id, slot, share)
            }
            fn get(&self, vault_id: &str, slot: u8) -> Result<Option<Zeroizing<String>>, StoreError> {
                self.0.get(vault_id, slot)
            }
            fn remove(&self, vault_id: &str, slot: u8) -> Result<(), StoreError> {
                self.0.remove(vault_id, slot)
            }
        }
        let (device, phone, google) = (Memory::new("device"), HandsOver(Memory::new("phone"), RefCell::default()), Memory::new("google"));
        let (old, _) = shares();
        let everywhere: [&dyn ShareStore; 3] = [&device, &phone, &google];
        assert!(replace("v", old, &device, &[&phone, &google], &everywhere).manual.is_empty());
        phone.deliver();
        assert!(collect("v", &[&phone]).is_empty(), "nothing is readable here once the phone has it");

        // 作り直す。片付けは、新しく預けた断片を消さない（読めない古い断片は、相手が置き換える）。
        let (new, new_public) = shares();
        let expected = new[1].to_string();
        let placed = replace("v", new, &device, &[&phone, &google], &everywhere);
        assert_eq!((placed.tier, placed.manual.len()), (Tier::TwoClouds, 0));
        assert_eq!(texts(&collect("v", &[&phone])), [expected.as_str()]);
        phone.deliver();
        assert_eq!(*phone.1.borrow(), std::slice::from_ref(&expected));
        let mut found = collect("v", &[&google]);
        found.push(Zeroizing::new(expected));
        assert!(recovers(&found, &new_public));
    }

    #[test]
    fn replacing_never_empties_a_store_whose_write_failed() {
        let (device, apple) = (Memory::new("device"), Memory::new("apple"));
        let mut google = Memory::new("google");
        let (old, old_public) = shares();
        let old_in_google = old[2].to_string();
        assert_eq!(place("v", old, &device, &[&apple, &google]).tier, Tier::TwoClouds);

        // 置き換えの途中で、Google への書き込みだけが失敗する。
        google.broken = true;
        let (new, new_public) = shares();
        let third = new[2].to_string();
        let everywhere: [&dyn ShareStore; 3] = [&device, &apple, &google];
        let placed = replace("v", new, &device, &[&apple, &google], &everywhere);
        // 結果は正直に伝える: 預けられたのは 2 か所、1 個は利用者が控える、段階は「2 つのクラウド」ではない。
        assert_eq!(placed.tier, Tier::Manual);
        assert_eq!(placed.stored_in, ["device", "apple"]);
        assert_eq!(texts(&placed.manual), [third.as_str()]);
        // Google にあった古い断片は消えていない（clear してから place すると、ここが空になる）。
        assert_eq!(texts(&collect("v", &[&google])), [old_in_google.as_str()]);
        // 古い断片が混じっていても、新しい 2 個で復旧できる。古い鍵は、残った 1 個では復元できない。
        let found = collect("v", &everywhere);
        assert_eq!(found.len(), 3);
        assert!(recovers(&found, &new_public));
        assert!(!recovers(&found, &old_public));

        // 書き込みが直ってからやり直すと、古い断片は新しいもので置き換わる。
        google.broken = false;
        let (newer, newer_public) = shares();
        let everywhere: [&dyn ShareStore; 3] = [&device, &apple, &google];
        let placed = replace("v", newer, &device, &[&apple, &google], &everywhere);
        assert_eq!((placed.tier, placed.manual.len()), (Tier::TwoClouds, 0));
        assert!(recovers(&collect("v", &[&apple, &google]), &newer_public));
        assert!(!collect("v", &everywhere).iter().any(|s| s.as_str() == old_in_google));
    }

    #[test]
    fn replacing_leaves_a_store_alone_when_it_cannot_be_read_or_reached() {
        /// 読み出しに失敗する置き場所。消したかどうかを記録する。
        struct Unreadable(Memory, RefCell<u32>);
        impl ShareStore for Unreadable {
            fn label(&self) -> &str {
                self.0.label()
            }
            fn provider(&self) -> Provider {
                self.0.provider()
            }
            fn is_available(&self) -> bool {
                true
            }
            fn is_end_to_end_encrypted(&self) -> bool {
                self.0.is_end_to_end_encrypted()
            }
            fn put(&self, vault_id: &str, slot: u8, share: &str) -> Result<(), StoreError> {
                self.0.put(vault_id, slot, share)
            }
            fn get(&self, _: &str, _: u8) -> Result<Option<Zeroizing<String>>, StoreError> {
                Err(StoreError::Failed("read failed".into()))
            }
            fn remove(&self, vault_id: &str, slot: u8) -> Result<(), StoreError> {
                *self.1.borrow_mut() += 1;
                self.0.remove(vault_id, slot)
            }
        }
        let (device, apple) = (Memory::new("device"), Unreadable(Memory::new("apple"), RefCell::new(0)));
        let mut google = Memory::new("google");
        google.put("v", 0, "old").unwrap();
        google.available = false;
        let (new, _) = shares();
        let placed = replace("v", new, &device, &[&apple, &google], &[&device, &apple, &google]);
        assert_eq!(placed.tier, Tier::SingleCloud);
        // 中身を確かめられない場所からは何も消さない。使えない場所にも触れない。
        assert_eq!(*apple.1.borrow(), 0);
        assert_eq!(apple.0.items.borrow().len(), 2);
        assert_eq!(google.items.borrow().len(), 1);
    }
}
