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

#[test]
fn offers_round_trip_and_reject_garbage() {
    let o = Offer { addr: vec![1, 2, 3], secret: vec![7u8; 16], commit: vec![9u8; 32] };
    let code = o.to_code();
    assert!(code.starts_with("nhq2-"));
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
