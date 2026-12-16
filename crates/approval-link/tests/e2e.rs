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
async fn a_wrong_secret_is_refused_and_five_failures_end_the_session() {
    let (h, _) = host().await;
    let offer = Offer::parse(&h.start_pairing()).unwrap();
    let bad = Offer { addr: offer.addr.clone(), secret: vec![0u8; 16] };
    let phone = Phone::new(&offer).await;
    for _ in 0..5 {
        let r = phone.link.pair(&bad, "x", &phone.p256()).await;
        assert!(matches!(r, Err(LinkError::Refused(Refusal::BadSecret))), "{r:?}");
    }
    // 5 回で終了。正しい秘密でも、もう参加できない。
    let r = phone.link.pair(&offer, "x", &phone.p256()).await;
    assert!(matches!(r, Err(LinkError::Refused(Refusal::NoSession))), "{r:?}");
    assert!(h.pairing_view().is_none());
    assert!(h.devices().is_empty());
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
    // 確認コードは端末ごとに違う（攻撃者の画面のコードは、Mac のものと一致しない）。
    assert_ne!(attacker.link.sas(&offer, &attacker.p256()), h.pairing_view().unwrap().sas.unwrap());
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

#[test]
fn offers_round_trip_and_reject_garbage() {
    let o = Offer { addr: vec![1, 2, 3], secret: vec![7u8; 16] };
    let parsed = Offer::parse(&o.to_code()).unwrap();
    assert_eq!((parsed.addr, parsed.secret), (vec![1, 2, 3], vec![7u8; 16]));
    for bad in ["", "nhq1-", "nhq1-zz", "nhq2-00", "hello"] {
        assert!(Offer::parse(bad).is_none(), "{bad}");
    }
    assert!(Offer::parse(&Offer { addr: vec![], secret: vec![1; 15] }.to_code()).is_none(), "short secret");
}
