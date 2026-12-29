//! 預けてから復旧するまでの通しと、サーバーを丸ごと乗っ取られた場合。

use custody::Custody;
use custody_protocol::{check_code, Deposit, Op, Refusal, Reply, SignedRequest, RELEASE_WINDOW_SECS, WAIT_SECS};
use ed25519_dalek::SigningKey;
use rand_core::OsRng;
use recovery_engine::assisted::{self, Assist, Capsule, OuterKey};
use recovery_engine::{RecoverySecret, RecoveryShare};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use threshold::dkg::GroupPublic;

const ORIGIN: &str = "https://custody.example";
const ACCOUNT: &str = "7b1f4f0e-6f0a-4a0e-9a53-0c1d2e3f4a5b";
const NOW: u64 = 1_800_000_000;
const PAYLOAD: &[u8] = b"VAULT-KEY-IN-THE-CAPSULE";
const BACKUP: &[u8] = b"PLAINTEXT-OF-THE-BACKUP";

fn b64(bytes: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    bytes
        .chunks(3)
        .flat_map(|c| {
            let n = c.iter().fold(0u32, |a, b| a << 8 | u32::from(*b)) << (8 * (3 - c.len()));
            (0..=c.len()).map(move |i| T[(n >> (18 - 6 * i)) as usize & 63] as char)
        })
        .collect()
}

fn un_b64(text: &str) -> Vec<u8> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for c in text.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'-' => 62,
            _ => 63,
        };
        acc = acc << 6 | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// 利用者の端末にある Vault 側の持ち物。
struct Owner {
    device: SigningKey,
    shares: Vec<RecoveryShare>,
    outer: OuterKey,
    group: GroupPublic,
    capsule: Capsule,
    backup: Vec<u8>,
}

impl Owner {
    fn new(epoch: u64) -> Self {
        let (secret, public) = RecoverySecret::generate(&mut OsRng);
        let shares = secret.split(2, 3, &mut OsRng).unwrap();
        let group = assisted::group(&public, &shares, 2).unwrap();
        let outer = OuterKey::generate(&mut OsRng);
        let capsule = Capsule::seal(&group, "vault", epoch, &outer, PAYLOAD, &mut OsRng).unwrap();
        let sealed = crypto_core::seal(outer.expose(), b"backup", BACKUP, &mut OsRng).unwrap();
        let backup = [&sealed.nonce[..], &sealed.ciphertext].concat();
        Self { device: SigningKey::generate(&mut OsRng), shares, outer, group, capsule, backup }
    }

    fn deposit(&self) -> Deposit {
        Deposit {
            epoch: self.capsule.epoch,
            share: self.shares[1].encode().to_string(),
            vault_id: "vault".into(),
            envelope: self.capsule.envelope_bytes(),
            group: self.group.to_bytes(),
            backup: Some(self.backup.clone()),
        }
    }
}

fn ask(c: &Custody, key: &SigningKey, now: u64, op: Op) -> Result<Reply, Refusal> {
    c.handle(&SignedRequest::new(key, c.audience(), ACCOUNT, now, op, &mut OsRng), now)
}

fn client_data(kind: &str, challenge: &str, origin: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({ "type": kind, "challenge": challenge, "origin": origin, "crossOrigin": false })).unwrap()
}

fn register(c: &Custody, device: &SigningKey, session: Option<&str>) -> Result<passkey::Passkey, Refusal> {
    let Reply::Link { token } = ask(c, device, NOW, Op::LinkPasskey)? else { panic!() };
    let (ceremony, options) = c.register_start(&token, session, NOW)?;
    assert!(c.register_start(&token, session, NOW).is_err(), "a link works once");
    let options: Value = serde_json::to_value(&options).unwrap();
    assert_eq!(options["publicKey"]["authenticatorSelection"]["residentKey"], "required");
    let data = client_data("webauthn.create", options["publicKey"]["challenge"].as_str().unwrap(), ORIGIN);
    let user = un_b64(options["publicKey"]["user"]["id"].as_str().unwrap());
    let (key, made) = passkey::Passkey::create("custody.example", "NoHack", "NoHack", &user, &Sha256::digest(&data), NOW, &mut OsRng).unwrap();
    let id = b64(&made.credential_id);
    let answer = json!({ "id": id, "rawId": id, "type": "public-key",
        "response": { "attestationObject": b64(&made.attestation_object), "clientDataJSON": b64(&data) } });
    assert!(c.register_finish(&ceremony, &serde_json::from_value(answer).unwrap(), NOW)?, "a synced passkey");
    Ok(key)
}

fn sign_in(c: &Custody, key: &passkey::Passkey, origin: &str, now: u64) -> Result<String, Refusal> {
    let (ceremony, options) = c.sign_in_start(now)?;
    let options: Value = serde_json::to_value(&options).unwrap();
    let data = client_data("webauthn.get", options["publicKey"]["challenge"].as_str().unwrap(), origin);
    let made = key.assert(&Sha256::digest(&data)).unwrap();
    let id = b64(&made.credential_id);
    let answer = json!({ "id": id, "rawId": id, "type": "public-key", "response": {
        "authenticatorData": b64(&made.authenticator_data), "clientDataJSON": b64(&data),
        "signature": b64(&made.signature), "userHandle": b64(&made.user_handle) } });
    c.sign_in_finish(&ceremony, &serde_json::from_value(answer).unwrap(), now)
}

fn ready() -> (Custody, Owner, passkey::Passkey) {
    let c = Custody::open(None, ORIGIN, [7; 32]).unwrap();
    let owner = Owner::new(1);
    ask(&c, &owner.device, NOW, Op::Create).unwrap();
    let key = register(&c, &owner.device, None).unwrap();
    ask(&c, &owner.device, NOW, Op::Deposit(owner.deposit())).unwrap();
    (c, owner, key)
}

#[test]
fn a_lost_device_is_recovered_after_the_wait() {
    let (c, owner, key) = ready();
    let new_device = SigningKey::generate(&mut OsRng);
    let public = new_device.verifying_key().to_bytes();
    assert_eq!(check_code(&public).len(), 6);
    let session = sign_in(&c, &key, ORIGIN, NOW).unwrap();
    let (account, pending) = c.request_recovery(&session, public, NOW).unwrap();
    assert_eq!((account.as_str(), pending.release_at), (ACCOUNT, NOW + WAIT_SECS));
    let collect = |key: &SigningKey, at| ask(&c, key, at, Op::Collect { request: pending.id.clone() });

    assert_eq!(collect(&new_device, NOW + WAIT_SECS - 1), Ok(Reply::Waiting { until: pending.release_at }));
    assert_eq!(collect(&SigningKey::generate(&mut OsRng), NOW + WAIT_SECS), Err(Refusal::Unauthorized));
    let Ok(Reply::Released { assist, epoch, vault_id, envelope, group, backup }) = collect(&new_device, NOW + WAIT_SECS) else { panic!() };
    assert_eq!(collect(&new_device, NOW + WAIT_SECS + RELEASE_WINDOW_SECS), Err(Refusal::Closed));

    // 新しい端末は、別の置き場所から集めた断片 1 個と外側の鍵で開く。
    let capsule = Capsule::from_parts(&vault_id, epoch, &envelope).unwrap();
    let mine = capsule.assist(&owner.shares[2], &mut OsRng).unwrap();
    let theirs = Assist::from_bytes(&assist).unwrap();
    let opened = capsule.open(&GroupPublic::from_bytes(&group).unwrap(), &owner.outer, &[mine, theirs]).unwrap();
    assert_eq!(&**opened, PAYLOAD);
    assert_eq!(backup.unwrap(), owner.backup);
}

#[test]
fn any_device_sees_and_cancels_a_recovery() {
    let (c, owner, key) = ready();
    let thief = SigningKey::generate(&mut OsRng);
    let session = sign_in(&c, &key, ORIGIN, NOW).unwrap();
    let (_, pending) = c.request_recovery(&session, thief.verifying_key().to_bytes(), NOW).unwrap();
    let Ok(Reply::Status(status)) = ask(&c, &owner.device, NOW, Op::Status) else { panic!() };
    assert_eq!(status.pending, std::slice::from_ref(&pending));
    ask(&c, &owner.device, NOW + 10, Op::Cancel { request: pending.id.clone() }).unwrap();
    assert_eq!(ask(&c, &thief, NOW + WAIT_SECS, Op::Collect { request: pending.id.clone() }), Err(Refusal::Closed));
}

#[test]
fn passkeys_and_devices_cannot_be_impersonated() {
    let (c, owner, key) = ready();
    // 偽のサイトで集めた署名。
    assert_eq!(sign_in(&c, &key, "https://custody.evil.example", NOW), Err(Refusal::Unauthorized));
    // 盗んだ端末だけでは、パスキーを足せない。
    assert_eq!(register(&c, &owner.device, None).map(|_| ()), Err(Refusal::Unauthorized));
    let session = sign_in(&c, &key, ORIGIN, NOW).unwrap();
    assert!(sign_in(&c, &register(&c, &owner.device, Some(&session)).unwrap(), ORIGIN, NOW).is_ok());
    assert_eq!(c.web_status(&session, NOW + 3600), Err(Refusal::Unauthorized), "sessions are short");

    let stranger = SigningKey::generate(&mut OsRng);
    for op in [Op::Create, Op::Status, Op::Erase, Op::LinkPasskey, Op::ProveHolding { challenge: [0; 32] }] {
        assert_eq!(ask(&c, &stranger, NOW, op), Err(Refusal::Unauthorized));
    }
    // 使い回し、別のサービス宛て、古い要求。
    let request = SignedRequest::new(&owner.device, ORIGIN, ACCOUNT, NOW, Op::Status, &mut OsRng);
    assert!(c.handle(&request, NOW).is_ok());
    assert_eq!(c.handle(&request, NOW), Err(Refusal::Unauthorized));
    let other = SignedRequest::new(&owner.device, "https://other.example", ACCOUNT, NOW, Op::Status, &mut OsRng);
    assert_eq!(c.handle(&other, NOW), Err(Refusal::Unauthorized));
    let old = SignedRequest::new(&owner.device, ORIGIN, ACCOUNT, NOW - 3600, Op::Status, &mut OsRng);
    assert_eq!(c.handle(&old, NOW), Err(Refusal::Unauthorized));
    // 外した端末。
    let kept = SigningKey::generate(&mut OsRng);
    ask(&c, &owner.device, NOW, Op::SetDevices(vec![owner.device.verifying_key().to_bytes(), kept.verifying_key().to_bytes()])).unwrap();
    ask(&c, &kept, NOW, Op::SetDevices(vec![kept.verifying_key().to_bytes()])).unwrap();
    assert_eq!(ask(&c, &owner.device, NOW, Op::Status), Err(Refusal::Unauthorized));
}

#[test]
fn the_share_is_kept_proved_replaced_and_erased() {
    let (c, owner, _) = ready();
    let Ok(Reply::Holding { proof }) = ask(&c, &owner.device, NOW, Op::ProveHolding { challenge: [9; 32] }) else { panic!() };
    assert!(assisted::verify_holding(&owner.group, 2, &[9; 32], &proof.try_into().unwrap()));
    let newer = Owner::new(2);
    ask(&c, &owner.device, NOW, Op::Deposit(newer.deposit())).unwrap();
    assert_eq!(ask(&c, &owner.device, NOW, Op::Deposit(owner.deposit())), Err(Refusal::StaleEpoch));
    let mut mismatched = Owner::new(3).deposit();
    mismatched.vault_id = "another".into();
    assert_eq!(ask(&c, &owner.device, NOW, Op::Deposit(mismatched)), Err(Refusal::Malformed));
    ask(&c, &owner.device, NOW, Op::Erase).unwrap();
    assert_eq!(ask(&c, &owner.device, NOW, Op::Status), Err(Refusal::Unauthorized));
}

/// サーバーの保存内容と保管用の鍵を全て盗み、待機も本人確認も無視して計算させる。
#[test]
fn a_full_breach_reveals_no_vault_contents() {
    let dir = std::env::temp_dir().join(format!("nohack-custody-breach-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("custody.db");
    let c = Custody::open(Some(&path), ORIGIN, [7; 32]).unwrap();
    let owner = Owner::new(1);
    ask(&c, &owner.device, NOW, Op::Create).unwrap();
    ask(&c, &owner.device, NOW, Op::Deposit(owner.deposit())).unwrap();
    drop(c);

    let mut disk = Vec::new();
    for entry in std::fs::read_dir(&dir).unwrap() {
        disk.extend(std::fs::read(entry.unwrap().path()).unwrap());
    }
    let holds = |needle: &[u8]| disk.windows(needle.len()).any(|w| w == needle);
    assert!(holds(&owner.capsule.envelope_bytes()), "the disk image is real");
    let share = owner.shares[1].encode();
    for secret in [PAYLOAD, BACKUP, owner.outer.expose(), share.as_bytes()] {
        assert!(!holds(secret));
    }

    // 保管用の鍵で断片を取り出せたとして、何度計算させても足りない。
    let stolen = RecoveryShare::decode(&share).unwrap();
    let assists: Vec<_> = (0..3).map(|_| owner.capsule.assist(&stolen, &mut OsRng).unwrap()).collect();
    let guess = OuterKey::generate(&mut OsRng);
    assert!(owner.capsule.open(&owner.group, &guess, &assists).is_err());
    // さらに Google などから 2 個目の断片まで盗んでも、外側の鍵がなければ開けない。
    let both = [owner.capsule.assist(&stolen, &mut OsRng).unwrap(), owner.capsule.assist(&owner.shares[2], &mut OsRng).unwrap()];
    assert!(owner.capsule.open(&owner.group, &guess, &both).is_err());
    assert!(owner.capsule.open(&owner.group, &owner.outer, &both).is_ok(), "the setup itself is sound");
    let _ = std::fs::remove_dir_all(&dir); // Windows では、開いているファイルは消せない。
}

/// 本物の HTTP の経路でも、同じ約束が守られる。
#[tokio::test]
async fn http_carries_requests_and_guards_pages() {
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt;
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs();
    let app = custody::http::router(std::sync::Arc::new(Custody::open(None, ORIGIN, [7; 32]).unwrap()));
    let device = SigningKey::generate(&mut OsRng);
    let send = |op| {
        let body = custody_protocol::encode(&SignedRequest::new(&device, ORIGIN, ACCOUNT, now, op, &mut OsRng));
        let app = app.clone();
        async move {
            let response = app.oneshot(Request::post("/v1/signed").body(Body::from(body)).unwrap()).await.unwrap();
            assert!(response.headers()["content-security-policy"].to_str().unwrap().contains("frame-ancestors 'none'"));
            let bytes = response.into_body().collect().await.unwrap().to_bytes();
            custody_protocol::decode::<Result<Reply, Refusal>>(&bytes).unwrap()
        }
    };
    assert_eq!(send(Op::Status).await, Err(Refusal::Unauthorized));
    assert_eq!(send(Op::Create).await, Ok(Reply::Done));
    let mut big = Owner::new(1).deposit();
    big.backup = Some(vec![1; 5 * 1024 * 1024]);
    assert_eq!(send(Op::Deposit(big)).await, Ok(Reply::Done), "a backup larger than the page limit fits");
    let page = app.clone().oneshot(Request::get("/web/status").body(Body::empty()).unwrap()).await.unwrap();
    assert_eq!(page.status(), 401);
}

/// Lean で証明したモデル（`verification/lean/NoHack/Custody.lean`）を動かした手順の列を、
/// 本物のサーバーにも与えて、答えが全て同じになることを確かめる。
#[test]
fn the_server_agrees_with_the_proved_model() {
    let trace = include_str!("../../../verification/lean/vectors/custody.txt");
    let clients: Vec<_> = (0..3).map(|_| SigningKey::generate(&mut OsRng)).collect();
    let mut world = None;
    let (mut now, mut ids, mut steps) = (NOW, Vec::<String>::new(), 0);
    for (line_no, line) in trace.lines().enumerate() {
        if line == "new" {
            (world, now, ids) = (Some(ready()), NOW, Vec::new());
            continue;
        }
        let (c, _, passkey) = world.as_ref().unwrap();
        let (action, expected) = line.split_once(" -> ").unwrap();
        let words: Vec<&str> = action.split(' ').collect();
        let number = |i: usize| words[i].parse::<usize>().unwrap();
        let id = |i: usize| ids.get(number(i)).cloned().unwrap_or_else(|| "unknown".into());
        let answer = |r: Refusal| match r {
            Refusal::Unauthorized => "refused",
            Refusal::TooMany => "toomany",
            Refusal::NotFound => "notfound",
            Refusal::Closed => "closed",
            other => panic!("{other:?}"),
        };
        let got = match words[0] {
            "tick" => {
                now += number(1) as u64;
                "done".to_owned()
            }
            "request" | "nopasskey" => {
                let session = if words[0] == "request" { sign_in(c, passkey, ORIGIN, now).unwrap() } else { "forged".into() };
                match c.request_recovery(&session, clients[number(1)].verifying_key().to_bytes(), now) {
                    Ok((_, pending)) => {
                        ids.push(pending.id);
                        format!("opened {}", ids.len() - 1)
                    }
                    Err(e) => answer(e).into(),
                }
            }
            "cancel" => c.web_cancel(&sign_in(c, passkey, ORIGIN, now).unwrap(), &id(1), now).map_or_else(answer, |()| "done").into(),
            "collect" => match ask(c, &clients[number(2)], now, Op::Collect { request: id(1) }) {
                Ok(Reply::Waiting { .. }) => "waiting".into(),
                Ok(Reply::Released { .. }) => "released".into(),
                Ok(other) => panic!("{other:?}"),
                Err(e) => answer(e).into(),
            },
            other => panic!("{other}"),
        };
        assert_eq!(got, expected, "line {}: {action}", line_no + 1);
        steps += 1;
    }
    assert!(steps > 3000);
}
