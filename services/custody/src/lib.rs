//! 復旧断片を 1 個だけ預かるサービス。
//!
//! 持つのは、断片 1 個・復旧の包み・外側の鍵で暗号化済みのバックアップ・パスキーの公開鍵だけ。
//! 全てを盗まれても、Vault の中身は読めない（`docs/sync-and-custody.md`）。断片を外へ返す経路はなく、
//! 登録された包み 1 つに対する計算結果だけを返す。
//!
//! 計算結果を返すのは、次の全てを満たすときだけ:
//! パスキーで本人確認した要求である・72 時間が過ぎた・取り消されていない・
//! 要求したときに登録した鍵で署名されている。
//!
//! 未監査。

#![forbid(unsafe_code)]

pub mod http;

use std::collections::HashMap;
use std::path::Path;
use std::sync::Mutex;

use crypto_core::{encoding, open, seal, Sealed, NONCE_LEN};
use custody_protocol::{Body, Deposit, Op, Pending, Refusal, Reply, SignedRequest, Status, CLOCK_SKEW_SECS, MAX_BACKUP_BYTES, MAX_DEVICES, RELEASE_WINDOW_SECS, WAIT_SECS};
use rand_core::{OsRng, RngCore};
use recovery_engine::assisted::{prove_holding, Capsule};
use recovery_engine::RecoveryShare;
use rusqlite::{params, Connection, OptionalExtension};
use sha2::{Digest, Sha256};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::*;
use webauthn_rs_proto::ResidentKeyRequirement;
use zeroize::Zeroizing;

const LINK_SECS: u64 = 10 * 60;
const SESSION_SECS: u64 = 10 * 60;
const CEREMONY_SECS: u64 = 5 * 60;
/// 同時に進められる復旧の要求の数。
const MAX_PENDING: i64 = 3;
/// 途中の手続きを覚えておく数の上限（使い切らせる攻撃への備え）。
const MAX_CEREMONIES: usize = 10_000;

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS accounts (id TEXT PRIMARY KEY, epoch INTEGER, share BLOB, vault_id TEXT, envelope BLOB, group_public BLOB, backup BLOB) STRICT;
CREATE TABLE IF NOT EXISTS devices (account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, key BLOB NOT NULL, PRIMARY KEY (account, key)) STRICT;
CREATE TABLE IF NOT EXISTS passkeys (account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, credential TEXT NOT NULL, synced INTEGER NOT NULL) STRICT;
CREATE TABLE IF NOT EXISTS requests (id TEXT PRIMARY KEY, account TEXT NOT NULL REFERENCES accounts(id) ON DELETE CASCADE, key BLOB NOT NULL, requested_at INTEGER NOT NULL, release_at INTEGER NOT NULL, cancelled INTEGER NOT NULL DEFAULT 0) STRICT;
CREATE TABLE IF NOT EXISTS nonces (key BLOB NOT NULL, nonce BLOB NOT NULL, at INTEGER NOT NULL, PRIMARY KEY (key, nonce)) STRICT;
";

fn internal<E>(_: E) -> Refusal {
    Refusal::Internal
}

fn token() -> String {
    let mut bytes = [0u8; 32];
    OsRng.fill_bytes(&mut bytes);
    hex::encode(bytes)
}

fn hashed(token: &str) -> [u8; 32] {
    Sha256::digest(token.as_bytes()).into()
}

/// 途中の手続き（メモリの中だけ。サーバーを再起動したらやり直す）。
struct Timed<T>(HashMap<[u8; 32], (u64, T)>);

impl<T> Timed<T> {
    fn new() -> Self {
        Self(HashMap::new())
    }

    fn put(&mut self, now: u64, secs: u64, value: T) -> Result<String, Refusal> {
        self.0.retain(|_, (until, _)| *until > now);
        if self.0.len() >= MAX_CEREMONIES {
            return Err(Refusal::TooMany);
        }
        let token = token();
        self.0.insert(hashed(&token), (now + secs, value));
        Ok(token)
    }

    fn get(&self, now: u64, token: &str) -> Result<&T, Refusal> {
        self.0.get(&hashed(token)).filter(|(until, _)| *until > now).map(|(_, v)| v).ok_or(Refusal::Unauthorized)
    }

    fn take(&mut self, now: u64, token: &str) -> Result<T, Refusal> {
        self.0.remove(&hashed(token)).filter(|(until, _)| *until > now).map(|(_, v)| v).ok_or(Refusal::Unauthorized)
    }
}

struct Inner {
    db: Connection,
    links: Timed<Uuid>,
    registrations: Timed<(Uuid, PasskeyRegistration)>,
    sign_ins: Timed<DiscoverableAuthentication>,
    sessions: Timed<Uuid>,
}

pub struct Custody {
    inner: Mutex<Inner>,
    webauthn: Webauthn,
    audience: String,
    /// 断片を保管するときの鍵。データベースとは別の場所に置く。
    storage_key: Zeroizing<[u8; 32]>,
}

impl Custody {
    /// `origin` は、このサービスの公開の住所（`https://custody.example`）。
    pub fn open(path: Option<&Path>, origin: &str, storage_key: [u8; 32]) -> Result<Self, Box<dyn std::error::Error>> {
        let url = Url::parse(origin)?;
        let host = url.host_str().ok_or("the origin has no host")?.to_owned();
        if url.scheme() != "https" && host != "localhost" {
            return Err("the origin must be https".into());
        }
        let db = match path {
            Some(path) => Connection::open(path)?,
            None => Connection::open_in_memory()?,
        };
        db.execute_batch("PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL; PRAGMA secure_delete = ON; PRAGMA foreign_keys = ON;")?;
        db.execute_batch(SCHEMA)?;
        let inner = Inner { db, links: Timed::new(), registrations: Timed::new(), sign_ins: Timed::new(), sessions: Timed::new() };
        Ok(Self {
            inner: Mutex::new(inner),
            webauthn: WebauthnBuilder::new(&host, &url)?.rp_name("NoHack").build()?,
            audience: url.origin().ascii_serialization(),
            storage_key: Zeroizing::new(storage_key),
        })
    }

    pub fn audience(&self) -> &str {
        &self.audience
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn share_aad(account: &str, epoch: u64) -> Vec<u8> {
        encoding::concat(&[b"nohack/custody/share/v1", account.as_bytes(), &epoch.to_le_bytes()])
    }

    fn share(&self, db: &Connection, account: &str) -> Result<(u64, RecoveryShare), Refusal> {
        let (epoch, bytes): (i64, Vec<u8>) = db
            .query_row("SELECT epoch, share FROM accounts WHERE id = ?1 AND share IS NOT NULL", [account], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(internal)?
            .ok_or(Refusal::NotFound)?;
        let (nonce, ciphertext) = bytes.split_first_chunk::<NONCE_LEN>().ok_or(Refusal::Internal)?;
        let sealed = Sealed { nonce: *nonce, ciphertext: ciphertext.to_vec() };
        let plain = open(&self.storage_key, &Self::share_aad(account, epoch as u64), &sealed).map_err(internal)?;
        let share = RecoveryShare::decode(std::str::from_utf8(&plain).map_err(internal)?).map_err(internal)?;
        Ok((epoch as u64, share))
    }

    /// アプリからの署名つきの要求に応じる。
    pub fn handle(&self, request: &SignedRequest, now: u64) -> Result<Reply, Refusal> {
        let body = request.verify(&self.audience, now)?;
        let account = Uuid::parse_str(&body.account).map_err(|_| Refusal::Malformed)?.to_string();
        let inner = &mut *self.lock();
        inner.db.execute("DELETE FROM nonces WHERE at < ?1", [now.saturating_sub(2 * CLOCK_SKEW_SECS) as i64]).map_err(internal)?;

        if let Op::Collect { request: id } = &body.op {
            Self::spend_nonce(&inner.db, request, &body, now)?;
            return self.collect(&inner.db, &account, id, &request.key, now);
        }
        if let Op::FindRequest = body.op {
            Self::spend_nonce(&inner.db, request, &body, now)?;
            return Self::find_request(&inner.db, &request.key);
        }
        if let Op::Create = body.op {
            let tx = inner.db.transaction().map_err(internal)?;
            tx.execute("INSERT INTO accounts (id) VALUES (?1)", [&account]).map_err(|_| Refusal::Unauthorized)?;
            tx.execute("INSERT INTO devices (account, key) VALUES (?1, ?2)", params![account, request.key]).map_err(internal)?;
            tx.commit().map_err(internal)?;
            return Ok(Reply::Done);
        }

        let known: bool = inner
            .db
            .query_row("SELECT EXISTS (SELECT 1 FROM devices WHERE account = ?1 AND key = ?2)", params![account, request.key], |r| r.get(0))
            .map_err(internal)?;
        if !known {
            return Err(Refusal::Unauthorized);
        }
        Self::spend_nonce(&inner.db, request, &body, now)?;
        match body.op {
            Op::Create | Op::FindRequest | Op::Collect { .. } => unreachable!("handled above"),
            Op::LinkPasskey => {
                let id = Uuid::parse_str(&account).map_err(internal)?;
                Ok(Reply::Link { token: inner.links.put(now, LINK_SECS, id)? })
            }
            Op::Deposit(deposit) => self.deposit(&inner.db, &account, &deposit),
            Op::UpdateBackup { epoch, backup } => {
                if backup.len() > MAX_BACKUP_BYTES || epoch >= i64::MAX as u64 {
                    return Err(Refusal::Malformed);
                }
                let changed = inner
                    .db
                    .execute("UPDATE accounts SET backup = ?3 WHERE id = ?1 AND epoch = ?2", params![account, epoch as i64, backup])
                    .map_err(internal)?;
                if changed == 1 { Ok(Reply::Done) } else { Err(Refusal::StaleEpoch) }
            }
            Op::SetDevices(devices) => {
                if devices.is_empty() || devices.len() > MAX_DEVICES || !devices.contains(&request.key) {
                    return Err(Refusal::Malformed);
                }
                let tx = inner.db.transaction().map_err(internal)?;
                tx.execute("DELETE FROM devices WHERE account = ?1", [&account]).map_err(internal)?;
                for key in devices {
                    tx.execute("INSERT OR IGNORE INTO devices (account, key) VALUES (?1, ?2)", params![account, key]).map_err(internal)?;
                }
                tx.commit().map_err(internal)?;
                Ok(Reply::Done)
            }
            Op::ProveHolding { challenge } => {
                let (_, share) = self.share(&inner.db, &account)?;
                Ok(Reply::Holding { proof: prove_holding(&share, &challenge, &mut OsRng).map_err(internal)?.to_vec() })
            }
            Op::Status => Ok(Reply::Status(Self::status(&inner.db, &account, now)?)),
            Op::Cancel { request } => Self::cancel(&inner.db, &account, &request),
            Op::Erase => Self::erase(&inner.db, &account),
        }
    }

    fn spend_nonce(db: &Connection, request: &SignedRequest, body: &Body, now: u64) -> Result<(), Refusal> {
        db.execute("INSERT INTO nonces (key, nonce, at) VALUES (?1, ?2, ?3)", params![request.key, body.nonce, now as i64])
            .map(|_| ())
            .map_err(|_| Refusal::Unauthorized)
    }

    fn deposit(&self, db: &Connection, account: &str, deposit: &Deposit) -> Result<Reply, Refusal> {
        let capsule = Capsule::from_parts(&deposit.vault_id, deposit.epoch, &deposit.envelope).map_err(|_| Refusal::Malformed)?;
        let share = RecoveryShare::decode(&deposit.share).map_err(|_| Refusal::Malformed)?;
        // 計算に応じられない組み合わせは、預かる時点で断る（復旧のときに初めて分かる、ということがないように）。
        capsule.assist(&share, &mut OsRng).map_err(|_| Refusal::Malformed)?;
        if deposit.epoch >= i64::MAX as u64 || deposit.group.len() > 4096 || deposit.backup.as_ref().is_some_and(|b| b.len() > MAX_BACKUP_BYTES) {
            return Err(Refusal::Malformed);
        }
        let sealed = seal(&self.storage_key, &Self::share_aad(account, deposit.epoch), deposit.share.as_bytes(), &mut OsRng).map_err(internal)?;
        let sealed = [&sealed.nonce[..], &sealed.ciphertext].concat();
        // 同じ世代の預け直しは、バックアップの更新のために認める。
        let changed = db
            .execute(
                "UPDATE accounts SET epoch = ?2, share = ?3, vault_id = ?4, envelope = ?5, group_public = ?6, backup = ?7 WHERE id = ?1 AND (epoch IS NULL OR epoch <= ?2)",
                params![account, deposit.epoch as i64, sealed, deposit.vault_id, deposit.envelope, deposit.group, deposit.backup],
            )
            .map_err(internal)?;
        if changed == 1 { Ok(Reply::Done) } else { Err(Refusal::StaleEpoch) }
    }

    fn status(db: &Connection, account: &str, now: u64) -> Result<Status, Refusal> {
        let epoch: Option<i64> = db.query_row("SELECT epoch FROM accounts WHERE id = ?1", [account], |r| r.get(0)).map_err(internal)?;
        let (passkeys, synced): (i64, i64) = db
            .query_row("SELECT COUNT(*), COALESCE(MAX(synced), 0) FROM passkeys WHERE account = ?1", [account], |r| Ok((r.get(0)?, r.get(1)?)))
            .map_err(internal)?;
        let mut devices = db.prepare("SELECT key FROM devices WHERE account = ?1 ORDER BY key").map_err(internal)?;
        let devices = devices.query_map([account], |r| r.get(0)).map_err(internal)?.collect::<Result<_, _>>().map_err(internal)?;
        let mut pending = db
            .prepare("SELECT id, requested_at, release_at FROM requests WHERE account = ?1 AND cancelled = 0 AND release_at + ?3 > ?2 ORDER BY requested_at")
            .map_err(internal)?;
        let pending = pending
            .query_map(params![account, now as i64, RELEASE_WINDOW_SECS as i64], |r| {
                Ok(Pending { id: r.get(0)?, requested_at: r.get::<_, i64>(1)? as u64, release_at: r.get::<_, i64>(2)? as u64 })
            })
            .map_err(internal)?
            .collect::<Result<_, _>>()
            .map_err(internal)?;
        Ok(Status { epoch: epoch.map(|e| e as u64), passkeys: passkeys as usize, synced_passkey: synced != 0, devices, pending })
    }

    fn cancel(db: &Connection, account: &str, id: &str) -> Result<Reply, Refusal> {
        let changed = db.execute("UPDATE requests SET cancelled = 1 WHERE account = ?1 AND id = ?2", [account, id]).map_err(internal)?;
        if changed == 1 { Ok(Reply::Done) } else { Err(Refusal::NotFound) }
    }

    fn erase(db: &Connection, account: &str) -> Result<Reply, Refusal> {
        db.execute("DELETE FROM accounts WHERE id = ?1", [account]).map_err(internal)?;
        Ok(Reply::Done)
    }

    /// 復旧する端末の鍵で作られた、いちばん新しい要求。鍵を持つ本人だけが、自分の分を探せる。
    fn find_request(db: &Connection, key: &[u8; 32]) -> Result<Reply, Refusal> {
        db.query_row("SELECT account, id, requested_at, release_at FROM requests WHERE key = ?1 ORDER BY requested_at DESC, rowid DESC LIMIT 1", [key], |r| {
            Ok(Reply::Found {
                account: r.get(0)?,
                request: Pending { id: r.get(1)?, requested_at: r.get::<_, i64>(2)? as u64, release_at: r.get::<_, i64>(3)? as u64 },
            })
        })
        .optional()
        .map_err(internal)?
        .ok_or(Refusal::NotFound)
    }

    fn collect(&self, db: &Connection, account: &str, id: &str, key: &[u8; 32], now: u64) -> Result<Reply, Refusal> {
        let found: Option<(i64, bool)> = db
            .query_row("SELECT release_at, cancelled FROM requests WHERE account = ?1 AND id = ?2 AND key = ?3", params![account, id, key], |r| {
                Ok((r.get(0)?, r.get(1)?))
            })
            .optional()
            .map_err(internal)?;
        let (release_at, cancelled) = found.ok_or(Refusal::Unauthorized)?;
        let release_at = release_at as u64;
        if cancelled || now >= release_at + RELEASE_WINDOW_SECS {
            return Err(Refusal::Closed);
        }
        if now < release_at {
            return Ok(Reply::Waiting { until: release_at });
        }
        let (epoch, share) = self.share(db, account)?;
        let (vault_id, envelope, group, backup): (String, Vec<u8>, Vec<u8>, Option<Vec<u8>>) = db
            .query_row("SELECT vault_id, envelope, group_public, backup FROM accounts WHERE id = ?1", [account], |r| {
                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
            })
            .map_err(internal)?;
        let capsule = Capsule::from_parts(&vault_id, epoch, &envelope).map_err(internal)?;
        let assist = capsule.assist(&share, &mut OsRng).map_err(internal)?.to_bytes();
        Ok(Reply::Released { assist, epoch, vault_id, envelope, group, backup })
    }

    fn passkeys(db: &Connection, account: &Uuid) -> Result<Vec<Passkey>, Refusal> {
        let mut found = db.prepare("SELECT credential FROM passkeys WHERE account = ?1").map_err(internal)?;
        let rows = found.query_map([account.to_string()], |r| r.get::<_, String>(0)).map_err(internal)?;
        rows.map(|r| serde_json::from_str(&r.map_err(internal)?).map_err(internal)).collect()
    }

    // ---- Web の画面から使うもの ----

    /// パスキーの登録を始める。`link` は、アプリが受け取った 1 回限りの合い言葉。
    ///
    /// 既にパスキーがあるアカウントに足すには、今のパスキーでの本人確認（`session`）も要る。
    /// 盗んだ端末から、自分のパスキーを足して復旧へ進まれないように。
    pub fn register_start(&self, link: &str, session: Option<&str>, now: u64) -> Result<(String, CreationChallengeResponse), Refusal> {
        let inner = &mut *self.lock();
        let account = *inner.links.get(now, link)?;
        let existing = Self::passkeys(&inner.db, &account)?;
        if !existing.is_empty() && *inner.sessions.get(now, session.ok_or(Refusal::Unauthorized)?)? != account {
            return Err(Refusal::Unauthorized);
        }
        let exclude = existing.iter().map(|p| p.cred_id().clone()).collect();
        let (mut challenge, state) =
            self.webauthn.start_passkey_registration(account, "NoHack", "NoHack の復旧", Some(exclude)).map_err(internal)?;
        // 復旧のときは、どのアカウントか分からない所から始まる。名前なしで使えるパスキーにする。
        if let Some(selection) = &mut challenge.public_key.authenticator_selection {
            selection.resident_key = Some(ResidentKeyRequirement::Required);
            selection.require_resident_key = true;
        }
        inner.links.take(now, link)?;
        Ok((inner.registrations.put(now, CEREMONY_SECS, (account, state))?, challenge))
    }

    /// 登録を終える。別の端末へ同期されるパスキーなら真を返す（偽なら、画面で注意を出すこと）。
    pub fn register_finish(&self, ceremony: &str, answer: &RegisterPublicKeyCredential, now: u64) -> Result<bool, Refusal> {
        let inner = &mut *self.lock();
        let (account, state) = inner.registrations.take(now, ceremony)?;
        let passkey = self.webauthn.finish_passkey_registration(answer, &state).map_err(|_| Refusal::Unauthorized)?;
        let synced = Credential::from(passkey.clone()).backup_eligible;
        let json = serde_json::to_string(&passkey).map_err(internal)?;
        inner.db.execute("INSERT INTO passkeys (account, credential, synced) VALUES (?1, ?2, ?3)", params![account.to_string(), json, synced]).map_err(internal)?;
        Ok(synced)
    }

    pub fn sign_in_start(&self, now: u64) -> Result<(String, RequestChallengeResponse), Refusal> {
        let (mut challenge, state) = self.webauthn.start_discoverable_authentication().map_err(internal)?;
        challenge.mediation = None;
        Ok((self.lock().sign_ins.put(now, CEREMONY_SECS, state)?, challenge))
    }

    /// 本人確認を終える。短い間だけ使える合い言葉を返す。
    pub fn sign_in_finish(&self, ceremony: &str, answer: &PublicKeyCredential, now: u64) -> Result<String, Refusal> {
        const NO: Refusal = Refusal::Unauthorized;
        let inner = &mut *self.lock();
        let state = inner.sign_ins.take(now, ceremony)?;
        let (account, _) = self.webauthn.identify_discoverable_authentication(answer).map_err(|_| NO)?;
        let keys: Vec<DiscoverableKey> = Self::passkeys(&inner.db, &account)?.iter().map(Into::into).collect();
        #[allow(deprecated)]
        self.webauthn.finish_discoverable_authentication(answer, state, &keys).map_err(|_| NO)?;
        inner.sessions.put(now, SESSION_SECS, account)
    }

    pub fn web_status(&self, session: &str, now: u64) -> Result<Status, Refusal> {
        let inner = &*self.lock();
        Self::status(&inner.db, &inner.sessions.get(now, session)?.to_string(), now)
    }

    /// 復旧を要求する。`key` は、復旧する端末の公開鍵（利用者が 6 桁で見比べたもの）。
    pub fn request_recovery(&self, session: &str, key: [u8; 32], now: u64) -> Result<(String, Pending), Refusal> {
        let inner = &*self.lock();
        let account = inner.sessions.get(now, session)?.to_string();
        let status = Self::status(&inner.db, &account, now)?;
        if status.epoch.is_none() {
            return Err(Refusal::NotFound);
        }
        if status.pending.len() as i64 >= MAX_PENDING {
            return Err(Refusal::TooMany);
        }
        let pending = Pending { id: Uuid::from_u128(u128::from(OsRng.next_u64()) << 64 | u128::from(OsRng.next_u64())).to_string(), requested_at: now, release_at: now + WAIT_SECS };
        inner
            .db
            .execute(
                "INSERT INTO requests (id, account, key, requested_at, release_at) VALUES (?1, ?2, ?3, ?4, ?5)",
                params![pending.id, account, key, now as i64, pending.release_at as i64],
            )
            .map_err(internal)?;
        Ok((account, pending))
    }

    pub fn web_cancel(&self, session: &str, request: &str, now: u64) -> Result<(), Refusal> {
        let inner = &*self.lock();
        Self::cancel(&inner.db, &inner.sessions.get(now, session)?.to_string(), request).map(|_| ())
    }

    pub fn web_erase(&self, session: &str, now: u64) -> Result<(), Refusal> {
        let inner = &mut *self.lock();
        let account = inner.sessions.take(now, session)?.to_string();
        Self::erase(&inner.db, &account).map(|_| ())
    }
}
