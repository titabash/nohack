//! Phase 0 の通しシナリオ。
//!
//! 3 台の端末（mac / phone / studio）を 1 プロセスの中で模擬し、設計書 §19 の受け入れ基準の
//! うち暗号・構成・復旧・ライセンスに関わるものを順に確かめる。ネットワーク、永続化、UI は
//! 含まない。各ステップの確認が 1 つでも外れると非ゼロで終了する。
//!
//! 実行: `cargo run -p poc`

use std::collections::BTreeMap;
use std::process::ExitCode;

use crypto_core::{open_record, seal_record, Dek, RecordAad, Sealed};
use ed25519_dalek::SigningKey;
use hardware_security::{HardwareKeyProvider, KeyProtection, KeyPurpose};
use license::{Expectation, LicenseClaims, LicenseError, LicenseStatus};
use policy_engine::{Denial, Grant, PeerAuthorizer};
use protocol::passkey::{challenge, software::SoftwarePasskey};
use protocol::{approve, ConfigTracker, Member, MembershipConfig, MembershipError, SignedConfig};
use rand_core::OsRng;
use recovery_engine::{reconstruct, wrap_dek, RecoveryError, RecoverySecret, RecoveryShare};
use threshold::dkg::{self, GroupPublic, KeyShare};
use threshold::tpke::{self, Ciphertext};
use threshold::{ParticipantId, ThresholdError};

const VAULT: &str = "vault-demo";

struct Report {
    failures: u32,
}

impl Report {
    fn section(&self, title: &str) {
        println!("\n== {title}");
    }

    fn check(&mut self, what: &str, ok: bool) {
        println!("  [{}] {what}", if ok { "ok" } else { "NG" });
        if !ok {
            self.failures += 1;
        }
    }
}

fn pid(n: u16) -> ParticipantId {
    ParticipantId::new(n).expect("non-zero")
}

struct Device {
    name: &'static str,
    pid: ParticipantId,
    signing: SigningKey,
}

impl Device {
    fn new(name: &'static str, n: u16) -> Self {
        Self { name, pid: pid(n), signing: SigningKey::generate(&mut OsRng) }
    }

    fn member(&self) -> Member {
        Member { device_id: self.name.into(), signing_key: self.signing.verifying_key().to_bytes() }
    }
}

/// 参加者全員で DKG を実行する。全員の公開情報が一致しなければ None。
fn run_dkg(session: &[u8], threshold: usize, devices: &[&Device]) -> Option<(BTreeMap<ParticipantId, KeyShare>, GroupPublic)> {
    let pids: Vec<ParticipantId> = devices.iter().map(|d| d.pid).collect();
    let mut broadcasts = Vec::new();
    let mut inbox: BTreeMap<ParticipantId, Vec<dkg::DealerShare>> = BTreeMap::new();
    for &p in &pids {
        let (b, shares) = dkg::deal(session, p, threshold, &pids, &mut OsRng).ok()?;
        broadcasts.push(b);
        for s in shares {
            inbox.entry(s.recipient).or_default().push(s);
        }
    }
    let mut key_shares = BTreeMap::new();
    let mut group: Option<GroupPublic> = None;
    for &p in &pids {
        let (ks, g) = dkg::finalize(session, p, threshold, &pids, &broadcasts, &inbox[&p]).ok()?;
        if group.as_ref().is_some_and(|prev| *prev != g) {
            return None;
        }
        group = Some(g);
        key_shares.insert(p, ks);
    }
    Some((key_shares, group?))
}

/// 保存されている 1 項目。Vault とバックアップに入るのはこの形だけで、平文も DEK も含まない。
struct StoredRecord {
    aad: RecordAad,
    sealed: Sealed,
    /// 通常利用: 閾値公開鍵宛ての鍵包
    normal_envelope: Ciphertext,
    /// 緊急復旧: 復旧公開鍵宛ての鍵包
    recovery_envelope: Ciphertext,
}

fn store(
    record_id: &str,
    version: u64,
    key_epoch: u64,
    plaintext: &[u8],
    group: &GroupPublic,
    recovery: &recovery_engine::RecoveryPublicKey,
) -> StoredRecord {
    let aad = RecordAad { vault_id: VAULT.into(), record_id: record_id.into(), version, key_epoch, schema: 1 };
    let label = aad.encode();
    let dek = Dek::generate(&mut OsRng);
    StoredRecord {
        sealed: seal_record(&dek, &aad, plaintext, &mut OsRng).expect("seal"),
        normal_envelope: tpke::encrypt(&group.public_key, &label, dek.expose(), &mut OsRng).expect("wrap"),
        recovery_envelope: wrap_dek(recovery, &label, dek.expose(), &mut OsRng).expect("wrap"),
        aad,
    }
}

#[derive(Debug)]
enum ReadError {
    Denied(Denial),
    /// 中身は失敗時の表示にだけ使う。
    #[allow(dead_code)]
    Threshold(ThresholdError),
    Open,
}

/// 要求者が自分の鍵断片と、ピア 1 台の復号シェアで項目を読む。
/// ピアは自分の認可器で判断してからでないと復号シェアを出さない。
#[allow(clippy::too_many_arguments)]
fn read(
    record: &StoredRecord,
    group: &GroupPublic,
    requester: &str,
    requester_share: &KeyShare,
    peer_share: &KeyShare,
    peer_policy: &mut PeerAuthorizer,
    now: u64,
) -> Result<Vec<u8>, ReadError> {
    let label = record.aad.encode();
    // --- ここからピア側の処理 ---
    peer_policy
        .authorize(requester, &record.aad.record_id, now)
        .map_err(ReadError::Denied)?;
    let from_peer = tpke::partial_decrypt(peer_share, &record.normal_envelope, &label, &mut OsRng)
        .map_err(ReadError::Threshold)?;
    // --- ここまでピア側 ---
    let mine = tpke::partial_decrypt(requester_share, &record.normal_envelope, &label, &mut OsRng)
        .map_err(ReadError::Threshold)?;
    let dek_bytes = tpke::combine(group, &record.normal_envelope, &label, &[mine, from_peer])
        .map_err(ReadError::Threshold)?;
    let dek = Dek::from_slice(&dek_bytes).ok_or(ReadError::Open)?;
    open_record(&dek, &record.aad, &record.sealed)
        .map(|p| p.to_vec())
        .map_err(|_| ReadError::Open)
}

/// 一覧の変更を承認するパスキー（実証用のソフトウェア実装）。
fn passkey() -> &'static SoftwarePasskey {
    static PASSKEY: std::sync::OnceLock<SoftwarePasskey> = std::sync::OnceLock::new();
    PASSKEY.get_or_init(|| SoftwarePasskey::new(&mut OsRng))
}

fn config(generation: u64, prev: Option<&MembershipConfig>, devices: &[&Device], key_epoch: u64, group: &GroupPublic) -> MembershipConfig {
    let mut members: Vec<Member> = devices.iter().map(|d| d.member()).collect();
    members.sort_by(|a, b| a.device_id.cmp(&b.device_id));
    MembershipConfig {
        vault_id: VAULT.into(),
        generation,
        prev_hash: prev.map_or([0; 32], MembershipConfig::hash),
        members,
        passkeys: vec![passkey().public()],
        approval_threshold: 2,
        mailbox: false,
        key_epoch,
        group_public_key: group.public_key.compress().to_bytes(),
    }
}

fn sign(config: MembershipConfig, signers: &[&Device]) -> SignedConfig {
    let approvals = signers.iter().map(|d| approve(&config, d.name, &d.signing)).collect();
    let proof = Some(passkey().sign(&challenge(&config.hash())));
    SignedConfig { config, approvals, proof }
}

fn main() -> ExitCode {
    let mut r = Report { failures: 0 };
    let mac = Device::new("mac", 1);
    let phone = Device::new("phone", 2);
    let studio = Device::new("studio", 3);

    // ------------------------------------------------------------------
    r.section("1. 分散鍵生成（2-of-3）と初代の端末構成");
    let Some((shares1, group1)) = run_dkg(b"vault-demo/epoch-1", 2, &[&mac, &phone, &studio]) else {
        println!("  DKG failed");
        return ExitCode::FAILURE;
    };
    r.check("3 台が同じ公開鍵と transcript に到達する", true);
    let g0 = sign(config(0, None, &[&mac, &phone, &studio], 1, &group1), &[&mac, &phone, &studio]);
    let mut tracker = match ConfigTracker::new(g0.clone()) {
        Ok(t) => t,
        Err(e) => {
            println!("  genesis rejected: {e}");
            return ExitCode::FAILURE;
        }
    };
    r.check("初代の構成は全端末の署名で成立する", true);

    // ------------------------------------------------------------------
    r.section("2. 復旧鍵の作成と分割（2-of-3）");
    let (recovery_secret, recovery_public) = RecoverySecret::generate(&mut OsRng);
    let recovery_shares: Vec<String> = recovery_secret
        .split(2, 3, &mut OsRng)
        .expect("split")
        .iter()
        .map(|s| s.encode().to_string())
        .collect();
    drop(recovery_secret);
    r.check("復旧秘密鍵は分割後に破棄し、端末には公開鍵だけが残る", recovery_shares.len() == 3);

    // ------------------------------------------------------------------
    r.section("3. 項目の保存（項目ごとの DEK、通常用と復旧用の鍵包）");
    let names = ["github", "bank", "mail", "aws", "vpn"];
    let mut vault: BTreeMap<&str, StoredRecord> = names
        .iter()
        .map(|&n| (n, store(n, 1, 1, format!("password-for-{n}").as_bytes(), &group1, &recovery_public)))
        .collect();
    r.check("5 項目を保存。保存に秘密鍵は不要（公開鍵だけで包む）", vault.len() == 5);

    // ------------------------------------------------------------------
    r.section("4. 通常の読み出し（mac が要求し、phone が認可して共同復号）");
    let mut phone_policy = PeerAuthorizer::new();
    phone_policy.set_grant(
        "mac",
        Grant {
            records: ["github", "mail", "aws", "vpn"].iter().map(|s| s.to_string()).collect(),
            max_per_window: 2,
            window_secs: 60,
            max_distinct_records: 3,
            expires_at: 1_000_000,
        },
    );
    let got = read(&vault["github"], &group1, "mac", &shares1[&mac.pid], &shares1[&phone.pid], &mut phone_policy, 0);
    r.check("認可された項目は 2 台の協力で復号できる", matches!(&got, Ok(p) if p == b"password-for-github"));

    // ------------------------------------------------------------------
    r.section("5. 単一端末の侵害（mac が乗っ取られた想定）");
    let label = vault["bank"].aad.encode();
    let own = tpke::partial_decrypt(&shares1[&mac.pid], &vault["bank"].normal_envelope, &label, &mut OsRng).expect("own share");
    let alone = tpke::combine(&group1, &vault["bank"].normal_envelope, &label, &[own.clone(), own]);
    r.check(
        "自分の鍵断片だけでは復号できない",
        alone == Err(ThresholdError::NotEnoughShares { needed: 2, got: 1 }),
    );
    let denied = read(&vault["bank"], &group1, "mac", &shares1[&mac.pid], &shares1[&phone.pid], &mut phone_policy, 1);
    r.check("許可のない項目はピアが復号シェアを出さない", matches!(denied, Err(ReadError::Denied(Denial::RecordNotGranted))));

    // 一括取得の試み (a): 全項目を立て続けに要求する。
    let mut saw_rate_limit = false;
    for name in names {
        let res = read(&vault[name], &group1, "mac", &shares1[&mac.pid], &shares1[&phone.pid], &mut phone_policy, 2);
        saw_rate_limit |= matches!(res, Err(ReadError::Denied(Denial::RateLimited { .. })));
    }
    r.check("連続要求はレート制限にかかる", saw_rate_limit);

    // 一括取得の試み (b): レート制限にかからないよう、間隔を空けて 1 件ずつ要求する。
    let mut taken = std::collections::BTreeSet::new();
    let mut saw_cumulative = false;
    for (i, name) in names.iter().enumerate() {
        let now = 1_000 + 100 * i as u64;
        match read(&vault[name], &group1, "mac", &shares1[&mac.pid], &shares1[&phone.pid], &mut phone_policy, now) {
            Ok(_) => {
                taken.insert(*name);
            }
            Err(ReadError::Denied(Denial::CumulativeLimit)) => saw_cumulative = true,
            Err(_) => {}
        }
    }
    println!("      5 項目のうち取り出せたのは {} 項目: {taken:?}", taken.len());
    r.check("間隔を空けた一括取得も累積上限で止まる", saw_cumulative && taken.len() == 3);

    let mut mauled = vault["mail"].normal_envelope.clone();
    mauled.sealed.ciphertext[0] ^= 1;
    let refused = tpke::partial_decrypt(&shares1[&phone.pid], &mauled, &vault["mail"].aad.encode(), &mut OsRng);
    r.check("加工された鍵包にはピアが応じない", refused == Err(ThresholdError::InvalidCiphertext));
    let relabeled = tpke::partial_decrypt(&shares1[&phone.pid], &vault["bank"].normal_envelope, &vault["github"].aad.encode(), &mut OsRng);
    r.check("別項目のラベルを付け替えた要求にも応じない", relabeled == Err(ThresholdError::InvalidCiphertext));

    // ------------------------------------------------------------------
    r.section("6. 端末の失効（studio を外し、tablet を追加。鍵世代 2 へ）");
    let tablet = Device::new("tablet", 4);
    let Some((shares2, group2)) = run_dkg(b"vault-demo/epoch-2", 2, &[&mac, &phone, &tablet]) else {
        println!("  DKG failed");
        return ExitCode::FAILURE;
    };
    let next = config(1, Some(&g0.config), &[&mac, &phone, &tablet], 2, &group2);
    let alone = sign(next.clone(), &[&studio, &tablet]);
    r.check(
        "現メンバー 1 台と新端末だけでは構成を変えられない",
        matches!(protocol::verify_transition(&g0, &alone), Err(MembershipError::NotEnoughApprovals { needed: 2, got: 1 })),
    );
    let g1 = sign(next, &[&mac, &phone, &tablet]);
    r.check("現メンバー 2 台と新端末の署名で新しい構成が成立する", tracker.offer(g1.clone()).is_ok());

    // 項目鍵の更新: 旧世代で共同復号 → 新しい DEK で暗号化し直し → 新世代の公開鍵で包む
    let mut rekey_policy = PeerAuthorizer::new();
    rekey_policy.set_grant(
        "mac",
        Grant {
            records: names.iter().map(|s| s.to_string()).collect(),
            max_per_window: names.len(),
            window_secs: 60,
            max_distinct_records: names.len(),
            expires_at: 1_000_000,
        },
    );
    let mut rekeyed = 0;
    for name in names {
        if let Ok(plain) = read(&vault[name], &group1, "mac", &shares1[&mac.pid], &shares1[&phone.pid], &mut rekey_policy, 2_000) {
            vault.insert(name, store(name, 2, 2, &plain, &group2, &recovery_public));
            rekeyed += 1;
        }
    }
    r.check("全項目を新しい DEK と鍵世代 2 で包み直す（人間が明示的に承認した操作として）", rekeyed == names.len());

    let label = vault["github"].aad.encode();
    let good = tpke::partial_decrypt(&shares2[&mac.pid], &vault["github"].normal_envelope, &label, &mut OsRng).expect("share");
    let stale = tpke::partial_decrypt(&shares1[&studio.pid], &vault["github"].normal_envelope, &label, &mut OsRng).expect("share");
    let res = tpke::combine(&group2, &vault["github"].normal_envelope, &label, &[good, stale]);
    r.check("失効した端末の旧鍵断片は新世代の復号に使えない", matches!(res, Err(ThresholdError::InvalidDecryptionShare(_))));
    r.check(
        "失効前の古い構成を持ち込んでも巻き戻らない",
        tracker.offer(g0.clone()) == Err(MembershipError::Rollback { offered: 0, known: 1 }),
    );
    let got = read(&vault["github"], &group2, "tablet", &shares2[&tablet.pid], &shares2[&mac.pid], &mut {
        let mut p = PeerAuthorizer::new();
        p.set_grant("tablet", Grant { records: ["github".to_string()].into(), max_per_window: 1, window_secs: 60, max_distinct_records: 1, expires_at: 1_000_000 });
        p
    }, 3_000);
    r.check("新しい端末は新世代で読み出せる", matches!(&got, Ok(p) if p == b"password-for-github"));

    // ------------------------------------------------------------------
    r.section("7. 構成の分岐（悪意ある 1 台が 2 つの構成に署名）");
    let evil = Device::new("x-attacker", 9);
    let fork = sign(config(1, Some(&g0.config), &[&mac, &phone, &studio, &evil], 1, &group1), &[&phone, &studio, &evil]);
    r.check("分岐した構成は単体では正当に見える（2-of-3 の限界）", protocol::verify_transition(&g0, &fork).is_ok());
    match tracker.offer(fork) {
        Err(MembershipError::Fork(ev)) => {
            println!("      二重署名した端末: {:?}", ev.equivocators);
            r.check("両方を見た端末は分岐を検出し、二重署名した端末を特定する", ev.equivocators == ["phone"]);
        }
        other => r.check(&format!("分岐を検出する（実際: {other:?}）"), false),
    }

    // ------------------------------------------------------------------
    r.section("8. 全端末の喪失からの復旧（バックアップ + 復旧断片 2 個）");
    let backup = &vault; // バックアップに入るのは暗号文と鍵包だけ
    let one = [RecoveryShare::decode(&recovery_shares[0]).expect("decode")];
    r.check(
        "断片 1 個では復旧できない",
        matches!(reconstruct(&one, 2, &recovery_public), Err(RecoveryError::NotEnoughShares { needed: 2, got: 1 })),
    );
    let two = [
        RecoveryShare::decode(&recovery_shares[0]).expect("decode"),
        RecoveryShare::decode(&recovery_shares[2]).expect("decode"),
    ];
    let mut recovered = 0;
    if let Ok(secret) = reconstruct(&two, 2, &recovery_public) {
        for (name, rec) in backup {
            let dek = secret.unwrap_dek(&rec.recovery_envelope, &rec.aad.encode()).ok().and_then(|d| Dek::from_slice(&d));
            let plain = dek.and_then(|d| open_record(&d, &rec.aad, &rec.sealed).ok());
            if plain.is_some_and(|p| p.as_slice() == format!("password-for-{name}").as_bytes()) {
                recovered += 1;
            }
        }
    }
    r.check("断片 2 個とバックアップで全項目を復旧できる（端末の鍵断片は使わない）", recovered == names.len());

    // ------------------------------------------------------------------
    r.section("9. ライセンス（顧客情報なし、オフライン検証）");
    let issuer = SigningKey::generate(&mut OsRng);
    let issuer_public = issuer.verifying_key();
    let license_key = SigningKey::generate(&mut OsRng);
    let claims = LicenseClaims {
        version: 1,
        issuer: "license.example".into(),
        audience: "nohack-client".into(),
        license_id: "f3a9c0de51b2".into(),
        plan: "pro".into(),
        features: vec!["ai_authentication".into(), "multiple_vaults".into()],
        issued_at: 10_000,
        expires_at: 20_000,
        license_public_key: license_key.verifying_key().to_bytes(),
    };
    let token = license::issue(&issuer, b"issuer-key-1", &claims).expect("issue");
    let expect = |now| Expectation { issuer_key: &issuer_public, issuer: "license.example", audience: "nohack-client", now, grace_secs: 5_000 };
    let active = license::verify(&token, expect(15_000));
    r.check(
        "有効期間内は有料機能が解除される",
        matches!(&active, Ok(l) if l.status == LicenseStatus::Active && l.has_feature("ai_authentication")),
    );
    r.check("期限後の猶予期間を区別できる", matches!(license::verify(&token, expect(21_000)), Ok(l) if l.status == LicenseStatus::Grace));
    r.check("猶予を過ぎると失効する", license::verify(&token, expect(30_000)) == Err(LicenseError::Expired));
    if let Ok(lic) = &active {
        let proof = license::prove_possession(&license_key, &lic.claims.license_id, b"challenge");
        let thief = license::prove_possession(&SigningKey::generate(&mut OsRng), &lic.claims.license_id, b"challenge");
        r.check(
            "トークンを写し取っても、ライセンス鍵がなければ使えない",
            license::verify_possession(lic, b"challenge", &proof).is_ok() && license::verify_possession(lic, b"challenge", &thief).is_err(),
        );
    }
    // ライセンス失効後も Vault は読める（読み出し経路はライセンスを一切参照しない）
    let mut p = PeerAuthorizer::new();
    p.set_grant("mac", Grant { records: ["bank".to_string()].into(), max_per_window: 1, window_secs: 60, max_distinct_records: 1, expires_at: 1_000_000 });
    let after_expiry = read(&vault["bank"], &group2, "mac", &shares2[&mac.pid], &shares2[&phone.pid], &mut p, 30_000);
    r.check("ライセンス失効後も既存データは読める", matches!(&after_expiry, Ok(p) if p == b"password-for-bank"));
    // ライセンス署名鍵が漏れても端末は追加できない
    let rogue = Device { name: "rogue", pid: pid(8), signing: issuer.clone() };
    let hijack = sign(config(2, Some(&g1.config), &[&mac, &phone, &tablet, &rogue], 2, &group2), &[&rogue]);
    r.check(
        "ライセンス署名鍵では端末を追加できない",
        matches!(protocol::verify_transition(&g1, &hijack), Err(MembershipError::NotEnoughApprovals { got: 0, .. })),
    );

    // ------------------------------------------------------------------
    r.section("10. ハードウェア鍵（Secure Enclave）");
    match hardware_security::platform_provider() {
        Ok(se) => {
            let signed = se.generate(KeyPurpose::Signing, KeyProtection::DeviceOnly).and_then(|key| {
                let public = se.public_key(&key)?;
                let sig = se.sign(&key, &g1.config.hash(), "PoC")?;
                Ok((key.as_bytes().len(), public.len(), sig.len()))
            });
            match signed {
                Ok((handle, public, sig)) => {
                    println!("      鍵ハンドル {handle} バイト / 公開鍵 {public} バイト / 署名 {sig} バイト（DER）");
                    r.check("Secure Enclave 内で鍵を作り、構成のハッシュに署名できる", public == 65);
                }
                Err(e) => r.check(&format!("Secure Enclave の操作（{e}）"), false),
            }
        }
        Err(e) => println!("  [--] この機器では使えないため省略: {e}（ソフトウェア鍵には切り替えない）"),
    }

    println!();
    if r.failures == 0 {
        println!("すべての確認が通りました。");
        ExitCode::SUCCESS
    } else {
        println!("{} 件の確認が外れました。", r.failures);
        ExitCode::FAILURE
    }
}
