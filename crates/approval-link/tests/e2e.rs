//! 実際の Iroh（QUIC）で、ペアリングから承認までを通す。端末は、ソフトウェア鍵で署名する模擬。

use std::sync::{Arc, Mutex};
use std::time::Duration;

use approval_link::*;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use rand_core::OsRng;
use signed_approval::{signed_message, Operation, SubmitResult};

struct Phone {
    link: PhoneLink,
    key: SigningKey,
}
impl Phone {
    async fn new(offer: &Offer) -> Phone {
        let mut seed = [0u8; 32];
        rand_core::RngCore::fill_bytes(&mut OsRng, &mut seed);
        let link = PhoneLink::from_offer(&seed, offer, Connectivity::DirectOnly).await.unwrap();
        Phone { link, key: SigningKey::random(&mut OsRng) }
    }
    fn p256(&self) -> Vec<u8> {
        self.key.verifying_key().to_encoded_point(false).as_bytes().to_vec()
    }
    fn sign(&self, hash: &str) -> Vec<u8> {
        let s: Signature = self.key.sign(&signed_message(hash));
        s.to_bytes().to_vec()
    }
}

async fn host() -> (Host, Arc<Mutex<usize>>) {
    let mut seed = [0u8; 32];
    rand_core::RngCore::fill_bytes(&mut OsRng, &mut seed);
    let saves = Arc::new(Mutex::new(0usize));
    let s = Arc::clone(&saves);
    let h = Host::spawn(&seed, Connectivity::DirectOnly, vec![], move |_| *s.lock().unwrap() += 1).await.unwrap();
    (h, saves)
}

fn op(item: &str) -> Operation {
    Operation {
        kind: "use".into(),
        op: "http".into(),
        agent_id: Some("agent".into()),
        item_id: Some(item.into()),
        origin: Some("https://api.example.com".into()),
        method: Some("GET".into()),
        path: Some("/".into()),
        body_hash: None,
        params: None,
        summary: format!("GET https://api.example.com/ with {item}"),
    }
}

/// ペアリングを最後まで通した端末。
async fn paired(h: &Host) -> (Phone, Offer, DeviceId) {
    let offer = Offer::parse(&h.start_pairing()).unwrap();
    let phone = Phone::new(&offer).await;
    phone.link.pair(&offer, "My iPhone", &phone.p256()).await.unwrap();
    // 確認コードは、端末と Mac で一致する。
    let view = h.pairing_view().unwrap();
    assert_eq!(view.sas.as_deref(), Some(phone.link.sas(&offer, &phone.p256()).as_str()));
    assert_eq!(phone.link.pair_status().await.unwrap(), PairState::Waiting);
    let rec = h.confirm_pairing().unwrap();
    assert_eq!(phone.link.pair_status().await.unwrap(), PairState::Confirmed);
    (phone, offer, DeviceId(rec.id))
}
struct DeviceId(String);

#[tokio::test(flavor = "multi_thread")]
async fn pairing_then_approval_over_iroh() {
    let (h, saves) = host().await;
    assert!(!h.strict());
    let (phone, _, dev) = paired(&h).await;
    assert!(h.strict());
    assert_eq!(*saves.lock().unwrap(), 1, "the registry is saved when a device is added");
    assert_eq!(h.devices()[0].rec.id, dev.0);

    // AI が操作を求める。端末が署名するまで止まる。
    let h = Arc::new(h);
    let h2 = Arc::clone(&h);
    let o = op("it1");
    let o2 = o.clone();
    let waiter = tokio::task::spawn_blocking(move || h2.gate().request(o2));

    let view = loop {
        let (views, dropped) = phone.link.list().await.unwrap();
        assert_eq!(dropped, 0);
        if let Some(v) = views.into_iter().next() {
            break v;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert_eq!(view.operation, o, "the phone sees exactly the operation");
    assert_eq!(phone.link.submit(&view.request_id, &phone.sign(&view.hash)).await.unwrap(), SubmitResult::Ok);
    assert_eq!(waiter.await.unwrap().as_deref(), Some(dev.0.as_str()));
    // 使用済みの要求は、もう一覧に出ない。
    assert!(phone.link.list().await.unwrap().0.is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn deny_from_the_phone_stops_the_request_immediately() {
    let (h, _) = host().await;
    let (phone, _, _) = paired(&h).await;
    let h = Arc::new(h);
    let h2 = Arc::clone(&h);
    let started = std::time::Instant::now();
    let waiter = tokio::task::spawn_blocking(move || h2.gate().request(op("it1")));
    let view = loop {
        if let Some(v) = phone.link.list().await.unwrap().0.into_iter().next() {
            break v;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    };
    assert!(phone.link.deny(&view.request_id).await.unwrap());
    assert_eq!(waiter.await.unwrap(), None);
    assert!(started.elapsed() < Duration::from_secs(10));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_secret_is_refused_and_five_failures_lock_out_only_that_sender() {
    let (h, _) = host().await;
    let offer = Offer::parse(&h.start_pairing()).unwrap();
    let bad = Offer { secret: vec![0u8; 16], ..offer.clone() };
    let stranger = Phone::new(&offer).await;
    for _ in 0..5 {
        let r = stranger.link.pair(&bad, "x", &stranger.p256()).await;
        assert!(matches!(r, Err(LinkError::Refused(Refusal::BadSecret))), "{r:?}");
    }
    // 5 回間違えた接続元は、正しい秘密でも、もう参加できない。
    let r = stranger.link.pair(&offer, "x", &stranger.p256()).await;
    assert!(matches!(r, Err(LinkError::Refused(Refusal::NoSession))), "{r:?}");
    assert!(h.devices().is_empty());
    // ほかの接続元の間違いで、利用者のペアリングは止まらない（Mac の識別子を知っているだけの他人は邪魔できない）。
    assert_eq!(h.pairing_view(), Some(PairingView { phone_name: None, sas: None }));
    let mine = Phone::new(&offer).await;
    mine.link.pair(&offer, "mine", &mine.p256()).await.unwrap();
    assert_eq!(h.pairing_view().unwrap().sas.as_deref(), Some(mine.link.sas(&offer, &mine.p256()).as_str()));
    h.confirm_pairing().unwrap();
    assert_eq!(h.devices().len(), 1);
}

#[tokio::test(flavor = "multi_thread")]
async fn a_reply_that_does_not_match_the_commitment_in_the_offer_is_rejected() {
    // QR を出した相手（約束）と、応答した相手（明かした乱数）が食い違う場合。
    // ここでは、QR の約束だけを差し替えて、本物の Mac に応答させる。
    let (h, _) = host().await;
    let offer = Offer::parse(&h.start_pairing()).unwrap();
    let swapped = Offer { commit: commitment(&[7u8; 32]).to_vec(), ..offer.clone() };
    let phone = Phone::new(&offer).await;
    let r = phone.link.pair(&swapped, "x", &phone.p256()).await;
    assert!(matches!(r, Err(LinkError::CommitmentMismatch)), "{r:?}");
    // 端末は確認コードを出さない。
    assert_eq!(phone.link.sas(&swapped, &phone.p256()), "");
    assert_eq!(phone.link.sas(&offer, &phone.p256()), "");
}

#[tokio::test(flavor = "multi_thread")]
async fn nothing_can_be_chosen_again_after_the_host_reveals_its_nonce() {
    // 総当たりの攻撃は、Mac の乱数を知った後で、鍵や乱数を作り直して同じ 6 桁を探すものだった。
    let (h, _) = host().await;
    let code = h.start_pairing();
    let offer = Offer::parse(&code).unwrap();
    // 申し出にあるのは約束だけで、乱数そのものは入っていない。秘密を知らない相手には明かさない。
    assert_eq!(offer.commit.len(), 32);
    let outsider = Phone::new(&offer).await;
    let r = outsider.link.pair(&Offer { secret: vec![1u8; 16], ..offer.clone() }, "x", &outsider.p256()).await;
    assert!(matches!(r, Err(LinkError::Refused(Refusal::BadSecret))), "{r:?}");
    assert_eq!(h.pairing_view().unwrap().sas, None, "no code before a phone has fixed its key and nonce");

    let phone = Phone::new(&offer).await;
    phone.link.pair(&offer, "phone", &phone.p256()).await.unwrap();
    let shown = h.pairing_view().unwrap().sas.unwrap();
    assert_eq!(shown, phone.link.sas(&offer, &phone.p256()));

    // Mac の乱数を知った後の送り直しは、乱数だけを変えても、鍵を変えても、受け付けない。
    let r = phone.link.pair(&offer, "phone", &phone.p256()).await; // `pair` は毎回新しい乱数を作る
    assert!(matches!(r, Err(LinkError::Refused(Refusal::NoSession))), "{r:?}");
    let other_key = SigningKey::random(&mut OsRng).verifying_key().to_encoded_point(false).as_bytes().to_vec();
    let r = phone.link.pair(&offer, "phone", &other_key).await;
    assert!(matches!(r, Err(LinkError::Refused(Refusal::NoSession))), "{r:?}");
    // Mac の画面のコードは、最初に決まったまま。
    assert_eq!(h.pairing_view().unwrap().sas.unwrap(), shown);
}

#[tokio::test(flavor = "multi_thread")]
async fn the_code_depends_on_both_nonces() {
    // 同じ Mac・同じ端末（接続鍵も署名鍵も同じ）・同じ秘密でも、乱数が変わればコードが変わる。
    // 端末の乱数は Mac が約束した後に、Mac の乱数は端末が送った後に決まるので、どちらも相手に合わせて選べない。
    let (h, _) = host().await;
    let offer = Offer::parse(&h.start_pairing()).unwrap();
    let mac_id = h.id();
    let (phone_id, p256, secret) = ([5u8; 32], vec![4u8; 65], offer.secret.clone());
    let code = |nonce_mac: &[u8; 32], nonce_phone: &[u8; 32]| {
        sas(&SasInput { mac_id: &mac_id, phone_id: &phone_id, p256: &p256, secret: &secret, commit: &commitment(nonce_mac), nonce_mac, nonce_phone })
    };
    let mut same = (0, 0);
    for i in 1..=100u8 {
        same.0 += usize::from(code(&[0; 32], &[0; 32]) == code(&[i; 32], &[0; 32]));
        same.1 += usize::from(code(&[0; 32], &[0; 32]) == code(&[0; 32], &[i; 32]));
    }
    assert!(same.0 <= 1 && same.1 <= 1, "{same:?}");

    // 実際のやり取りでも、ペアリングをやり直すたびにコードは変わる（秘密と両方の乱数が新しくなる）。
    let mut seen = std::collections::HashSet::new();
    for _ in 0..4 {
        let offer = Offer::parse(&h.start_pairing()).unwrap();
        let phone = Phone::new(&offer).await;
        phone.link.pair(&offer, "p", &phone.p256()).await.unwrap();
        let shown = h.pairing_view().unwrap().sas.unwrap();
        assert_eq!(shown, phone.link.sas(&offer, &phone.p256()));
        seen.insert(shown);
    }
    assert!(seen.len() >= 3, "{seen:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_first_phone_can_join_and_nobody_is_enrolled_without_confirmation() {
    let (h, _) = host().await;
    let offer = Offer::parse(&h.start_pairing()).unwrap();
    let (first, attacker) = (Phone::new(&offer).await, Phone::new(&offer).await);
    first.link.pair(&offer, "mine", &first.p256()).await.unwrap();
    let r = attacker.link.pair(&offer, "evil", &attacker.p256()).await;
    assert!(matches!(r, Err(LinkError::Refused(Refusal::NoSession))), "{r:?}");
    // 利用者が確認する前は、誰も名簿に入らず、要求も見られない。
    assert!(h.devices().is_empty());
    assert!(matches!(first.link.list().await, Err(LinkError::Refused(Refusal::NotPaired))));
    // 参加できなかった端末には、Mac の乱数が明かされない。確認コードも出ない。
    assert_eq!(attacker.link.sas(&offer, &attacker.p256()), "");
    assert_eq!(h.pairing_view().unwrap().sas.unwrap(), first.link.sas(&offer, &first.p256()));
    // 拒否すると、端末にも伝わる。
    h.reject_pairing();
    assert_eq!(first.link.pair_status().await.unwrap(), PairState::Rejected);
}

#[tokio::test(flavor = "multi_thread")]
async fn an_unpaired_connection_cannot_see_or_approve_anything() {
    let (h, _) = host().await;
    let (phone, offer, _) = paired(&h).await;
    let stranger = Phone::new(&offer).await; // 同じ Mac を知っているが、ペアリングしていない
    assert!(matches!(stranger.link.list().await, Err(LinkError::Refused(Refusal::NotPaired))));
    assert!(matches!(stranger.link.submit("x", &[0u8; 64]).await, Err(LinkError::Refused(Refusal::NotPaired))));
    assert!(matches!(stranger.link.deny("x").await, Err(LinkError::Refused(Refusal::NotPaired))));

    // 登録済みの端末の署名鍵を持っていても、通信路の鍵（Iroh の識別子）が違えば同じ扱いにならない。
    let thief = Phone { link: stranger.link, key: phone.key.clone() };
    assert!(matches!(thief.link.list().await, Err(LinkError::Refused(Refusal::NotPaired))));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_revoked_device_is_cut_off_and_its_signed_approval_dies() {
    let (h, saves) = host().await;
    let (phone, _, dev) = paired(&h).await;

    // 署名はしたが、まだ使われていない承認。
    let o = op("it1");
    let view = h.gate().begin(o.clone()).unwrap();
    assert_eq!(phone.link.submit(&view.request_id, &phone.sign(&view.hash)).await.unwrap(), SubmitResult::Ok);
    assert!(h.revoke(&dev.0));
    // 署名の後に失効した端末の承認は、使えない。
    assert_eq!(h.gate().consume(&view.request_id, &o), None);

    assert!(!h.strict(), "the last device was revoked");
    assert!(matches!(phone.link.list().await, Err(LinkError::Refused(Refusal::NotPaired))));
    assert!(matches!(phone.link.submit(&view.request_id, &[0u8; 64]).await, Err(LinkError::Refused(Refusal::NotPaired))));
    assert_eq!(*saves.lock().unwrap(), 2);
    assert!(!h.revoke(&dev.0), "revoking twice does nothing");
}

#[tokio::test(flavor = "multi_thread")]
async fn tampered_requests_are_dropped_by_the_phone() {
    let (h, _) = host().await;
    let (phone, _, _) = paired(&h).await;
    let view = h.gate().begin(op("it1")).unwrap();
    let wire = WireView::from(&view);
    assert!(wire.verified());
    // Mac が表示する内容を差し替えても（要約・項目・期限）、H と合わなくなる。
    let mut a = wire.clone();
    a.operation.summary = "Read your calendar".into();
    let mut b = wire.clone();
    b.operation.item_id = Some("other".into());
    let mut c = wire.clone();
    c.expires_at += 1;
    for t in [a, b, c] {
        assert!(!t.verified());
    }
    // 正しい要求は届く。
    let (views, dropped) = phone.link.list().await.unwrap();
    assert_eq!((views.len(), dropped), (1, 0));
}

// ---- 復旧断片の預け入れ・バックアップの写し・スマートフォンからの復旧 ----

/// テスト用の預かり箱の保存先（実物は、パソコンの鍵で封印したファイル）。
#[derive(Clone, Default)]
struct Disk(Arc<Mutex<Option<Vec<u8>>>>);

impl SealedSlot for Disk {
    fn load(&self) -> Option<zeroize::Zeroizing<Vec<u8>>> {
        self.0.lock().unwrap().clone().map(zeroize::Zeroizing::new)
    }
    fn save(&self, bytes: &[u8]) -> bool {
        *self.0.lock().unwrap() = Some(bytes.to_vec());
        true
    }
}

impl Disk {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone().unwrap_or_default()).unwrap()
    }
}

fn with_outbox(h: &Host) -> (Arc<Outbox>, Disk) {
    let disk = Disk::default();
    let outbox = Arc::new(Outbox::open(Box::new(disk.clone())));
    h.attach_outbox(Arc::clone(&outbox));
    (outbox, disk)
}

/// 端末が預かっているもの（実物は、端末の鍵で封印する）。端末側の決まりのとおりに動く。
#[derive(Default)]
struct Kept {
    generation: u64,
    shares: Vec<String>,
}

impl Kept {
    /// ふだんの問い合わせ 1 回分。新しい預け入れを保存したら真。
    async fn poll(&mut self, link: &PhoneLink) -> bool {
        let state = link.deposit().await.unwrap();
        if !state.designated {
            *self = Kept::default();
            return false;
        }
        let Some(deposit) = state.pending else { return false };
        let newer = deposit.generation > self.generation;
        if newer {
            // 新しい世代で置き換える。前の世代の断片は残さない。
            self.shares = deposit.shares.iter().map(|s| s.as_str().to_owned()).collect();
            self.generation = deposit.generation;
        }
        assert!(link.deposit_ack(deposit.generation).await.unwrap());
        newer
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_deposit_reaches_the_phone_and_the_host_erases_its_copy_after_the_answer() {
    let (h, _) = host().await;
    let (phone, _, dev) = paired(&h).await;
    // 預かり箱をつなぐ前と、預かる端末に決まる前は、「預け入れはない」と答える。
    assert_eq!(phone.link.deposit().await.unwrap(), DepositState { designated: false, generation: 0, pending: None });
    let (outbox, disk) = with_outbox(&h);
    assert_eq!(phone.link.deposit().await.unwrap(), DepositState { designated: false, generation: 0, pending: None });
    outbox.designate(Some(&dev.0));

    assert!(outbox.stage("vault1", 0, "nhr1-share-for-the-phone"));
    // 集めている途中は、まだ見えない。
    assert_eq!(phone.link.deposit().await.unwrap().pending, None);
    let generation = outbox.publish().unwrap();
    assert!(disk.text().contains("nhr1-share-for-the-phone"));
    assert!(!outbox.status().delivered());

    let mut kept = Kept::default();
    assert!(kept.poll(&phone.link).await);
    assert_eq!((kept.generation, kept.shares.as_slice()), (generation, ["nhr1-share-for-the-phone".to_owned()].as_slice()));
    // 受け取りの返事の後は、パソコンに写しが残らない。
    assert!(!disk.text().contains("nhr1-share-for-the-phone"));
    assert_eq!(outbox.get("vault1", 0), None);
    assert!(outbox.status().delivered());
    let after = phone.link.deposit().await.unwrap();
    assert_eq!((after.designated, after.generation, after.pending), (true, generation, None));
    assert!(!kept.poll(&phone.link).await, "nothing new on the next poll");
    // 古い世代や、でたらめな世代の返事は受け付けない。
    assert!(!phone.link.deposit_ack(generation + 1).await.unwrap());
    assert!(!phone.link.deposit_ack(0).await.unwrap());
}

#[tokio::test(flavor = "multi_thread")]
async fn rotation_replaces_the_share_the_phone_holds() {
    let (h, _) = host().await;
    let (phone, _, dev) = paired(&h).await;
    let (outbox, _) = with_outbox(&h);
    outbox.designate(Some(&dev.0));
    // クラウドのない構成: 端末に 2 個。
    outbox.stage("vault1", 0, "old-a");
    outbox.stage("vault1", 1, "old-b");
    let first = outbox.publish().unwrap();
    let mut kept = Kept::default();
    assert!(kept.poll(&phone.link).await);
    assert_eq!(kept.shares, ["old-a", "old-b"]);

    // 復旧鍵を作り直した（クラウドがつながって、端末の分は 1 個になった）。
    outbox.stage("vault1", 0, "new-a");
    let second = outbox.publish().unwrap();
    assert!(second > first);
    assert!(!outbox.status().delivered(), "waiting for the phone again");
    assert!(kept.poll(&phone.link).await);
    assert_eq!((kept.generation, kept.shares.clone()), (second, vec!["new-a".to_owned()]), "the old shares are gone from the phone");
    assert!(outbox.status().delivered());

    // 端末が取りに来る前に 2 回作り直しても、端末に渡るのは最後のものだけ。
    outbox.stage("vault1", 0, "skipped");
    outbox.publish().unwrap();
    outbox.stage("vault1", 0, "latest");
    let last = outbox.publish().unwrap();
    assert!(kept.poll(&phone.link).await);
    assert_eq!((kept.generation, kept.shares), (last, vec!["latest".to_owned()]));
}

#[tokio::test(flavor = "multi_thread")]
async fn only_the_confirmed_designated_phone_gets_the_deposit_and_the_backup() {
    let (h, _) = host().await;
    let (outbox, _) = with_outbox(&h);
    h.set_backup(Some(("vault1".into(), vec![9u8; 100])));

    // 参加しただけで、利用者がまだ確認していない端末。
    let offer = Offer::parse(&h.start_pairing()).unwrap();
    let unconfirmed = Phone::new(&offer).await;
    unconfirmed.link.pair(&offer, "unconfirmed", &unconfirmed.p256()).await.unwrap();
    // この Mac を知っているだけの端末。
    let stranger = Phone::new(&offer).await;
    for link in [&unconfirmed.link, &stranger.link] {
        assert!(matches!(link.deposit().await, Err(LinkError::Refused(Refusal::NotPaired))));
        assert!(matches!(link.deposit_ack(1).await, Err(LinkError::Refused(Refusal::NotPaired))));
        assert!(matches!(link.backup_head().await, Err(LinkError::Refused(Refusal::NotPaired))));
        assert!(matches!(link.fetch_backup(None).await, Err(LinkError::Refused(Refusal::NotPaired))));
    }
    h.reject_pairing();

    // 登録済みの端末が 2 台あっても、断片とバックアップを受け取れるのは、預かる端末だけ。
    let (first, _, first_id) = paired(&h).await;
    let (second, _, second_id) = paired(&h).await;
    outbox.designate(Some(&first_id.0));
    outbox.stage("vault1", 0, "for-the-first-phone");
    let generation = outbox.publish().unwrap();
    assert_eq!(second.link.deposit().await.unwrap(), DepositState { designated: false, generation: 0, pending: None });
    assert!(!second.link.deposit_ack(generation).await.unwrap());
    assert_eq!(second.link.fetch_backup(None).await.unwrap(), BackupFetch::Nothing);
    assert!(first.link.deposit().await.unwrap().pending.is_some(), "another phone's answer does not erase it");
    assert!(matches!(first.link.fetch_backup(None).await.unwrap(), BackupFetch::New { .. }));

    // 預かる端末を替えると、前の端末宛ての断片は新しい端末に渡らない。前の端末は「預からない」と知る。
    outbox.designate(Some(&second_id.0));
    let seen = second.link.deposit().await.unwrap();
    assert_eq!((seen.designated, seen.pending), (true, None));
    assert!(!first.link.deposit().await.unwrap().designated);
    assert_eq!(first.link.fetch_backup(None).await.unwrap(), BackupFetch::Nothing);

    // 失効した端末は、預かる端末のままでも何も受け取れない。
    outbox.stage("vault1", 0, "for-the-second-phone");
    outbox.publish().unwrap();
    assert!(h.revoke(&second_id.0));
    assert!(matches!(second.link.deposit().await, Err(LinkError::Refused(Refusal::NotPaired))));
    assert!(matches!(second.link.fetch_backup(None).await, Err(LinkError::Refused(Refusal::NotPaired))));
}

#[tokio::test(flavor = "multi_thread")]
async fn the_backup_is_fetched_in_chunks_and_skipped_when_unchanged() {
    let (h, _) = host().await;
    let (phone, _, dev) = paired(&h).await;
    let (outbox, _) = with_outbox(&h);
    outbox.designate(Some(&dev.0));
    assert_eq!(phone.link.fetch_backup(None).await.unwrap(), BackupFetch::Nothing);

    // 1 回のやり取りに収まらない大きさ（値の大きいバイトは、符号化すると 2 倍になる）。
    let big: Vec<u8> = (0..CHUNK_BYTES * 3 + 123).map(|i| (i % 251) as u8 | 0x80).collect();
    h.set_backup(Some(("vault1".into(), big.clone())));
    let head = phone.link.backup_head().await.unwrap().unwrap();
    assert_eq!((head.vault_id.as_str(), head.len, head.hash.as_slice()), ("vault1", big.len() as u64, &backup_hash(&big)[..]));
    let BackupFetch::New { vault_id, hash, bytes } = phone.link.fetch_backup(None).await.unwrap() else { panic!("expected a backup") };
    assert_eq!((vault_id.as_str(), hash, &bytes), ("vault1", backup_hash(&big), &big));

    // 同じ版を持っていれば、取りに行かない。違う版を持っていれば、取り直す。
    assert_eq!(phone.link.fetch_backup(Some(&hash)).await.unwrap(), BackupFetch::Unchanged);
    h.set_backup(Some(("vault1".into(), b"a newer backup".to_vec())));
    let BackupFetch::New { bytes, .. } = phone.link.fetch_backup(Some(&hash)).await.unwrap() else { panic!("expected the newer backup") };
    assert_eq!(bytes, b"a newer backup");
    h.set_backup(None);
    assert_eq!(phone.link.fetch_backup(Some(&hash)).await.unwrap(), BackupFetch::Nothing);
}

/// 「スマートフォンから復旧」に参加して、確認コードの一致まで進めた端末。
async fn joined_for_restore(h: &Host) -> (Phone, Offer) {
    let code = h.start_restore();
    assert!(code.starts_with(RESTORE_OFFER_PREFIX));
    assert_eq!(Offer::kind(&code), Some(OfferKind::Restore));
    // 古いアプリは、これをペアリングの QR としては読まない（黙って別の手順に進まない）。
    assert_eq!(Offer::parse_checked(&code).err(), Some(OfferError::NotAnOffer));
    let offer = Offer::parse_restore(&code).unwrap();
    let phone = Phone::new(&offer).await;
    assert_eq!(h.restore_view(), Some(RestoreView { phone_name: None, sas: None, received: false }));
    phone.link.restore_join(&offer, "My iPhone", &phone.p256()).await.unwrap();
    let view = h.restore_view().unwrap();
    assert_eq!(view.phone_name.as_deref(), Some("My iPhone"));
    assert_eq!(view.sas.as_deref(), Some(phone.link.restore_sas(&offer, &phone.p256()).as_str()));
    assert_eq!(view.sas.as_ref().unwrap().len(), 6);
    (phone, offer)
}

#[tokio::test(flavor = "multi_thread")]
async fn a_new_computer_is_restored_from_the_phone() {
    // 新しいパソコン: 名簿は空で、Vault もない。
    let (h, saves) = host().await;
    let (phone, offer) = joined_for_restore(&h).await;
    // 復旧の確認コードは、ペアリングの確認コードとしては出ない（取り違えない）。
    assert_eq!(phone.link.sas(&offer, &phone.p256()), "");
    assert_eq!(phone.link.restore_status().await.unwrap(), RestoreState::Waiting);
    assert!(h.restore_payload().is_none(), "nothing arrives before the user confirms on the phone");
    // 参加しただけでは、登録済みの端末にはならない。
    assert!(matches!(phone.link.list().await, Err(LinkError::Refused(Refusal::NotPaired))));

    // 利用者が端末で 6 桁を確かめて、本人確認を通した。端末が、断片とバックアップを送る。
    let backup: Vec<u8> = (0..CHUNK_BYTES * 2 + 77).map(|i| (i % 253) as u8).collect();
    let state = phone.link.restore_send("vault1", &["nhr1-share-a", "nhr1-share-b"], &backup).await.unwrap();
    assert_eq!(state, RestoreState::Received);
    assert!(h.restore_view().unwrap().received);
    let payload = h.restore_payload().unwrap();
    assert_eq!(payload.vault_id, "vault1");
    assert_eq!(payload.shares.iter().map(|s| s.as_str()).collect::<Vec<_>>(), ["nhr1-share-a", "nhr1-share-b"]);
    assert_eq!(payload.backup, backup);
    // 復元に失敗してもやり直せるように、終えるまで材料は残る。
    assert!(h.restore_payload().is_some());
    assert_eq!(phone.link.restore_status().await.unwrap(), RestoreState::Received);

    // 復元が済んだら、その端末が登録済みになる（改めてペアリングしなくてよい）。
    let rec = h.finish_restore().unwrap();
    assert_eq!((rec.name.as_str(), rec.public_key.clone()), ("My iPhone", phone.p256()));
    assert_eq!(*saves.lock().unwrap(), 1);
    assert_eq!(phone.link.restore_status().await.unwrap(), RestoreState::Done);
    assert_eq!(phone.link.pair_status().await.unwrap(), PairState::Confirmed);
    assert!(h.restore_payload().is_none() && h.restore_view().is_none(), "the received material is dropped");
    assert!(phone.link.list().await.unwrap().0.is_empty());
    // 続けて、新しい断片をその端末に預けられる。
    let (outbox, _) = with_outbox(&h);
    outbox.designate(Some(&rec.id));
    outbox.stage("vault1", 0, "nhr1-new-share");
    outbox.publish().unwrap();
    let mut kept = Kept { generation: 5, shares: vec!["nhr1-share-a".into()] };
    assert!(kept.poll(&phone.link).await, "generations from a new computer are still newer");
    assert_eq!(kept.shares, ["nhr1-new-share"]);
    // 終わったやり取りには、もう送れない。
    assert!(matches!(phone.link.restore_send("vault1", &["x"], b"y").await, Err(LinkError::Refused(Refusal::NoSession))));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restore_with_the_wrong_secret_commitment_or_sender_is_refused() {
    let (h, _) = host().await;
    let code = h.start_restore();
    let offer = Offer::parse_restore(&code).unwrap();

    // QR の約束を差し替えた（QR を出した相手と、応答した相手が違う）: 端末は確認コードを出さず、何も送らない。
    let swapped = Offer { commit: commitment(&[7u8; 32]).to_vec(), ..offer.clone() };
    let fooled = Phone::new(&offer).await;
    let r = fooled.link.restore_join(&swapped, "x", &fooled.p256()).await;
    assert!(matches!(r, Err(LinkError::CommitmentMismatch)), "{r:?}");
    assert_eq!(fooled.link.restore_sas(&swapped, &fooled.p256()), "");
    assert!(matches!(fooled.link.restore_send("vault1", &["s"], b"backup").await, Err(LinkError::NoPairing)));

    // 秘密が違う: 参加できない。5 回間違えた接続元は、正しい秘密でも参加できない。
    let h = {
        // 上の端末が参加済みになったので、やり取りを始め直す。
        drop(h);
        host().await.0
    };
    let offer = Offer::parse_restore(&h.start_restore()).unwrap();
    let bad = Offer { secret: vec![0u8; 16], ..offer.clone() };
    let stranger = Phone::new(&offer).await;
    for _ in 0..5 {
        let r = stranger.link.restore_join(&bad, "x", &stranger.p256()).await;
        assert!(matches!(r, Err(LinkError::Refused(Refusal::BadSecret))), "{r:?}");
    }
    let r = stranger.link.restore_join(&offer, "x", &stranger.p256()).await;
    assert!(matches!(r, Err(LinkError::Refused(Refusal::NoSession))), "{r:?}");
    assert_eq!(h.restore_view(), Some(RestoreView { phone_name: None, sas: None, received: false }));
    // 復旧の秘密は、ペアリングには使えない（その逆も）。
    let r = stranger.link.pair(&offer, "x", &stranger.p256()).await;
    assert!(matches!(r, Err(LinkError::Refused(Refusal::NoSession))), "{r:?}");
    let pairing = Offer::parse(&h.start_pairing()).unwrap();
    assert!(Offer::parse_restore(&pairing.to_code()).is_none());
    let other = Phone::new(&offer).await;
    let r = other.link.restore_join(&pairing, "x", &other.p256()).await;
    assert!(matches!(r, Err(LinkError::Refused(Refusal::BadSecret))), "{r:?}");

    // 本物の端末が参加した後は、ほかの接続元は参加も送信もできない。
    let phone = Phone::new(&offer).await;
    phone.link.restore_join(&offer, "mine", &phone.p256()).await.unwrap();
    let shown = h.restore_view().unwrap().sas.unwrap();
    let late = Phone::new(&offer).await;
    let r = late.link.restore_join(&offer, "late", &late.p256()).await;
    assert!(matches!(r, Err(LinkError::Refused(Refusal::NoSession))), "{r:?}");
    assert_eq!(late.link.restore_sas(&offer, &late.p256()), "");
    assert_eq!(late.link.restore_status().await.unwrap(), RestoreState::None);
    // 鍵や乱数を変えた送り直しも受けない。画面のコードは、最初に決まったまま。
    let r = phone.link.restore_join(&offer, "mine", &phone.p256()).await;
    assert!(matches!(r, Err(LinkError::Refused(Refusal::NoSession))), "{r:?}");
    assert_eq!(h.restore_view().unwrap().sas.unwrap(), shown);
    assert!(h.restore_payload().is_none());

    // 取りやめると、端末にも伝わり、受け取った材料は残らない。登録もされない。
    h.cancel_restore();
    assert!(h.restore_view().is_none() && h.restore_payload().is_none());
    assert!(matches!(h.finish_restore(), Err(LinkError::NoPairing)));
    assert!(h.devices().is_empty());
}

#[tokio::test(flavor = "multi_thread")]
async fn a_restore_is_dropped_when_the_backup_does_not_match_or_is_cancelled() {
    let (h, _) = host().await;
    let (phone, _) = joined_for_restore(&h).await;
    // 形の合わない材料は受け取らない。
    for (vault_id, shares) in [("../escape", vec!["s"]), ("vault1", vec![]), ("vault1", vec!["a", "b", "c", "d", "e"])] {
        let r = phone.link.restore_send(vault_id, &shares, b"backup").await;
        assert!(matches!(r, Err(LinkError::Refused(Refusal::BadRequest))), "{vault_id}: {r:?}");
    }
    assert!(matches!(phone.link.restore_send("vault1", &["s"], b"").await, Err(LinkError::Refused(Refusal::BadRequest))));
    assert!(h.restore_payload().is_none());
    // 送り直せば受け取れる。
    assert_eq!(phone.link.restore_send("vault1", &["s"], b"backup").await.unwrap(), RestoreState::Received);
    assert_eq!(h.restore_payload().unwrap().backup, b"backup");
    h.cancel_restore();
    assert_eq!(phone.link.restore_status().await.unwrap(), RestoreState::Failed);
    assert!(h.devices().is_empty());
}

#[test]
fn offers_round_trip_and_reject_garbage() {
    let o = Offer { addr: vec![1, 2, 3], secret: vec![7u8; 16], commit: vec![9u8; 32] };
    let code = o.to_code();
    assert!(code.starts_with("nhq2-"));
    assert_eq!(Offer::kind(&code), Some(OfferKind::Pairing));
    assert_eq!(Offer::kind("hello"), None);
    // 復旧の申し出も同じ並びで、印だけが違う。
    let restore = o.to_restore_code();
    assert!(restore.starts_with("nhx1-"));
    let parsed = Offer::parse_restore(&restore.to_lowercase()).unwrap();
    assert_eq!((parsed.addr, parsed.secret, parsed.commit), (vec![1, 2, 3], vec![7u8; 16], vec![9u8; 32]));
    assert!(Offer::parse_restore(&code).is_none() && Offer::parse(&restore).is_none());
    for text in [code.clone(), code.to_lowercase(), code.to_uppercase(), format!("  {code}\n")] {
        let parsed = Offer::parse(&text).unwrap();
        assert_eq!((parsed.addr, parsed.secret, parsed.commit), (vec![1, 2, 3], vec![7u8; 16], vec![9u8; 32]), "{text}");
    }
    for bad in ["", "nhq2-", "nhq2-zz", "nhq2-00", "nhq2-AAAA", "hello", "nhr1-1-abcd", "nhqx-AAAA", "日本語のテキスト"] {
        assert_eq!(Offer::parse_checked(bad).err(), Some(OfferError::NotAnOffer), "{bad}");
    }
    // 接続先がない（秘密と約束だけ）ものは受けない。
    let short = Offer { addr: vec![], secret: vec![1; 16], commit: vec![2; 32] }.to_code();
    assert_eq!(Offer::parse_checked(&short).err(), Some(OfferError::NotAnOffer));
}

#[test]
fn an_offer_from_another_version_is_rejected_with_its_own_error() {
    // 前の版のコード（nhq1- と 16 進の CBOR）。確認コードの作り方が違うので、読めたことにしない。
    #[derive(serde::Serialize)]
    struct OldOffer {
        addr: Vec<u8>,
        secret: Vec<u8>,
    }
    let mut cbor = Vec::new();
    ciborium::into_writer(&OldOffer { addr: vec![1, 2, 3], secret: vec![7u8; 16] }, &mut cbor).unwrap();
    let old = format!("nhq1-{}", hex::encode(cbor));
    assert_eq!(Offer::parse_checked(&old).err(), Some(OfferError::Version));
    assert!(Offer::parse(&old).is_none());
    // まだ知らない、先の版も同じ扱い。
    assert_eq!(Offer::parse_checked("nhq3-AAAA").err(), Some(OfferError::Version));
}

/// 申し出は約束の 32 バイトだけ増えるが、Base32（QR の英数字モード）にしたので、QR は前より小さい。
#[tokio::test(flavor = "multi_thread")]
async fn the_offer_stays_small_enough_to_scan() {
    #[derive(serde::Serialize)]
    struct OldOffer {
        addr: Vec<u8>,
        secret: Vec<u8>,
    }
    let (h, _) = host().await;
    let code = h.start_pairing();
    let offer = Offer::parse(&code).unwrap();
    let mut cbor = Vec::new();
    ciborium::into_writer(&OldOffer { addr: offer.addr.clone(), secret: offer.secret.clone() }, &mut cbor).unwrap();
    let old = format!("nhq1-{}", hex::encode(cbor));
    let width = |text: &str| qrcode::QrCode::new(text.as_bytes()).unwrap().width();
    eprintln!("offer: addr {} bytes; before {} chars (QR {} modules); after {} chars (QR {} modules)", offer.addr.len(), old.len(), width(&old), code.len(), width(&code));
    assert!(width(&code) <= width(&old), "the QR must not grow");
}
