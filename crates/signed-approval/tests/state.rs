//! 状態機械の性質（1 回限り・期限・失効・操作の束縛・総当たり）。

use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use rand_core::OsRng;
use signed_approval::*;

const T0: u64 = 1_000_000;

struct Phone {
    key: SigningKey,
    rec: DeviceRec,
}
fn phone(id: &str) -> Phone {
    let key = SigningKey::random(&mut OsRng);
    let public_key = key.verifying_key().to_encoded_point(false).as_bytes().to_vec();
    let rec = DeviceRec { id: id.into(), name: id.into(), public_key, enrolled_at: T0, revoked_at: None };
    Phone { key, rec }
}
impl Phone {
    fn sign(&self, hash: &str) -> Vec<u8> {
        let s: Signature = self.key.sign(&signed_message(hash));
        s.to_bytes().to_vec()
    }
}
fn op(summary: &str, item: &str) -> Operation {
    Operation {
        kind: "use".into(),
        op: "http".into(),
        agent_id: None,
        item_id: Some(item.into()),
        origin: Some("https://api.example.com".into()),
        method: Some("GET".into()),
        path: Some("/".into()),
        body_hash: None,
        params: None,
        summary: summary.into(),
    }
}

#[test]
fn signature_approves_exactly_once() {
    let p = phone("p1");
    let devs = vec![p.rec.clone()];
    let mut a = SignedApprovals::new(DEFAULT_TTL_MS);
    let o = op("get", "it1");
    let v = a.begin(T0, o.clone()).unwrap();
    assert_eq!(a.list(T0).len(), 1);
    assert_eq!(a.submit(T0, &devs, &v.request_id, "p1", &p.sign(&v.hash)), SubmitResult::Ok);
    assert_eq!(a.consume(T0 + 1, &devs, &v.request_id, &o).as_deref(), Some("p1"));
    assert_eq!(a.consume(T0 + 2, &devs, &v.request_id, &o), None, "second use");
}

#[test]
fn unsigned_or_foreign_signature_never_consumes() {
    let (p, other) = (phone("p1"), phone("p2"));
    let devs = vec![p.rec.clone()];
    let mut a = SignedApprovals::new(DEFAULT_TTL_MS);
    let o = op("get", "it1");
    let v = a.begin(T0, o.clone()).unwrap();
    assert_eq!(a.consume(T0, &devs, &v.request_id, &o), None, "not approved yet");
    assert_eq!(a.submit(T0, &devs, &v.request_id, "p1", &other.sign(&v.hash)), SubmitResult::BadSignature);
    assert_eq!(a.submit(T0, &devs, &v.request_id, "p2", &other.sign(&v.hash)), SubmitResult::BadDevice, "not enrolled");
    assert_eq!(a.consume(T0, &devs, &v.request_id, &o), None);
}

#[test]
fn approval_is_bound_to_the_operation() {
    let p = phone("p1");
    let devs = vec![p.rec.clone()];
    let mut a = SignedApprovals::new(DEFAULT_TTL_MS);
    let v = a.begin(T0, op("get", "it1")).unwrap();
    a.submit(T0, &devs, &v.request_id, "p1", &p.sign(&v.hash));
    assert_eq!(a.consume(T0, &devs, &v.request_id, &op("get", "it2")), None, "other item");
    assert_eq!(a.consume(T0, &devs, &v.request_id, &op("different summary", "it1")), None, "other summary");
    // 違う操作では消費されず、正しい操作ではまだ使える。
    assert!(a.consume(T0, &devs, &v.request_id, &op("get", "it1")).is_some());
}

#[test]
fn an_old_signature_cannot_approve_a_new_request() {
    let p = phone("p1");
    let devs = vec![p.rec.clone()];
    let mut a = SignedApprovals::new(DEFAULT_TTL_MS);
    let first = a.begin(T0, op("get", "it1")).unwrap();
    let second = a.begin(T0, op("get", "it1")).unwrap();
    assert_ne!(first.hash, second.hash);
    assert_eq!(a.submit(T0, &devs, &second.request_id, "p1", &p.sign(&first.hash)), SubmitResult::BadSignature);
}

#[test]
fn expiry_and_revocation() {
    let p = phone("p1");
    let mut devs = vec![p.rec.clone()];
    let mut a = SignedApprovals::new(1000);
    let o = op("get", "it1");

    let v = a.begin(T0, o.clone()).unwrap();
    assert_eq!(a.submit(T0 + 1001, &devs, &v.request_id, "p1", &p.sign(&v.hash)), SubmitResult::Expired);
    assert!(a.list(T0 + 1001).is_empty());

    let v = a.begin(T0, o.clone()).unwrap();
    assert_eq!(a.submit(T0 + 10, &devs, &v.request_id, "p1", &p.sign(&v.hash)), SubmitResult::Ok);
    assert_eq!(a.consume(T0 + 1001, &devs, &v.request_id, &o), None, "approved but expired");

    let v = a.begin(T0, o.clone()).unwrap();
    assert_eq!(a.submit(T0 + 10, &devs, &v.request_id, "p1", &p.sign(&v.hash)), SubmitResult::Ok);
    devs[0].revoked_at = Some(T0 + 20);
    assert_eq!(a.consume(T0 + 30, &devs, &v.request_id, &o), None, "device revoked after signing");
    assert!(!SignedApprovals::strict(&devs), "last device revoked leaves strict mode");
}

#[test]
fn denied_is_final_and_attempts_are_limited() {
    let (p, other) = (phone("p1"), phone("p2"));
    let devs = vec![p.rec.clone()];
    let mut a = SignedApprovals::new(DEFAULT_TTL_MS);
    let o = op("get", "it1");

    let v = a.begin(T0, o.clone()).unwrap();
    assert!(a.deny(&v.request_id));
    assert_eq!(a.submit(T0, &devs, &v.request_id, "p1", &p.sign(&v.hash)), SubmitResult::NotPending);
    assert_eq!(a.consume(T0, &devs, &v.request_id, &o), None);

    let v = a.begin(T0, o.clone()).unwrap();
    for _ in 0..MAX_ATTEMPTS {
        assert_eq!(a.submit(T0, &devs, &v.request_id, "p1", &other.sign(&v.hash)), SubmitResult::BadSignature);
    }
    // 総当たりで要求が閉じた後は、正しい署名も受けない。
    assert_eq!(a.submit(T0, &devs, &v.request_id, "p1", &p.sign(&v.hash)), SubmitResult::NotPending);
}

#[test]
fn malformed_signatures_are_rejected_without_panicking() {
    let p = phone("p1");
    let pk = &p.rec.public_key;
    for sig in [vec![], vec![0u8; 63], vec![0u8; 64], vec![0xff; 64], vec![0u8; 65]] {
        assert!(!verify_signature(pk, "h", &sig));
    }
    assert!(!verify_signature(&pk[..64], "h", &[0u8; 64]));
    assert!(!valid_public_key(&[0x04; 65]), "not on the curve");
    assert!(valid_public_key(pk));
}

#[test]
fn gate_waits_for_a_signature_and_times_out_without_one() {
    use std::sync::Arc;
    let p = Arc::new(phone("p1"));
    let devs = vec![p.rec.clone()];
    let gate = Arc::new(Gate::with_ttl({ let d = devs.clone(); move || d.clone() }, 300));
    assert!(gate.strict());

    let o = op("get", "it1");
    let (g, o2) = (Arc::clone(&gate), o.clone());
    let waiter = std::thread::spawn(move || g.request(o2));
    let view = loop {
        if let Some(v) = gate.list().into_iter().next() {
            break v;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    assert_eq!(gate.submit(&view.request_id, "p1", &p.sign(&view.hash)), SubmitResult::Ok);
    assert_eq!(waiter.join().unwrap().as_deref(), Some("p1"));

    // 誰も署名しなければ、期限で拒否になる。
    assert_eq!(gate.request(o), None);
}

#[test]
fn gate_deny_wakes_the_waiter_immediately() {
    use std::sync::Arc;
    let p = phone("p1");
    let devs = vec![p.rec.clone()];
    let gate = Arc::new(Gate::with_ttl(move || devs.clone(), 60_000));
    let g = Arc::clone(&gate);
    let started = std::time::Instant::now();
    let waiter = std::thread::spawn(move || g.request(op("get", "it1")));
    let view = loop {
        if let Some(v) = gate.list().into_iter().next() {
            break v;
        }
        std::thread::sleep(std::time::Duration::from_millis(5));
    };
    gate.deny(&view.request_id);
    assert_eq!(waiter.join().unwrap(), None);
    assert!(started.elapsed() < std::time::Duration::from_secs(5));
}
