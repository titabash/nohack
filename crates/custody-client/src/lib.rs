//! 復旧断片を預かるクラウドの、アプリ側。
//!
//! クラウドへ渡すのは `custody_protocol` の型だけ。外側の鍵（`OuterKey`）を渡す関数はない。
//! 暗号化した控え（バックアップ）は外側の鍵でさらに包み、大きさも切りのよい値にそろえる
//! （項目の数や、変えた時の増え方を悟らせないため）。未監査。

#![forbid(unsafe_code)]

use std::time::{Duration, SystemTime, UNIX_EPOCH};

use crypto_core::{derive_key, encoding, open, seal, Sealed, NONCE_LEN};
pub use custody_protocol::{check_code, Pending, Refusal, Reply, Status};
use custody_protocol::{decode, encode, Deposit, Op, SignedRequest, MAX_BACKUP_BYTES};
use ed25519_dalek::SigningKey;
use rand_core::{CryptoRng, OsRng, RngCore};
use recovery_engine::assisted::{split_outer, Assist, Capsule, OuterKey};
use recovery_engine::RecoveryShare;
use threshold::dkg::GroupPublic;
use zeroize::Zeroizing;

/// 相手の決まっていない要求（復旧する端末が、自分宛ての要求を探す）に書く、空の識別子。
const NOBODY: &str = "00000000-0000-0000-0000-000000000000";
const BACKUP_LABEL: &str = "nohack/custody/backup/v1";
const TAG_LEN: usize = 16;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum Error {
    #[error("the service cannot be reached")]
    Network,
    #[error("the service refused: {0}")]
    Refused(Refusal),
    #[error("the service answered with something unexpected")]
    BadReply,
    #[error("the address of the service is not acceptable")]
    BadOrigin,
    /// 外側の鍵の付いた断片が、手元にない。
    #[error("the share kept outside the service was not found")]
    MissingShare,
    /// 復旧の包みか控えが開けない。壊れているか、クラウドが偽の値を返した。
    #[error("the deposit could not be opened")]
    Unopened,
    #[error("the backup is too large")]
    TooLarge,
}

/// 新しいアカウントの識別子（乱数の UUID）。個人の情報は含めない。
pub fn new_account(rng: &mut (impl RngCore + CryptoRng)) -> String {
    let mut b = [0u8; 16];
    rng.fill_bytes(&mut b);
    b[6] = b[6] & 0x0f | 0x40;
    b[8] = b[8] & 0x3f | 0x80;
    let hex: String = b.iter().map(|x| format!("{x:02x}")).collect();
    format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..])
}

/// クラウドの住所として受け付けるか。暗号化していない通信は、この端末の上での試験だけ。
pub fn valid_origin(origin: &str) -> bool {
    let local = |rest: &str| {
        let host = rest.split(':').next().unwrap_or_default();
        host == "localhost" || host == "127.0.0.1"
    };
    let plain = |rest: &str| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b':'));
    match (origin.strip_prefix("https://"), origin.strip_prefix("http://")) {
        (Some(rest), _) => plain(rest),
        (_, Some(rest)) => plain(rest) && local(rest),
        _ => false,
    }
}

/// 通信する。待つ型の部品は、非同期の処理の中では作ることも捨てることもできないので、別のスレッドで使う。
fn post(url: &str, body: Vec<u8>) -> Result<Vec<u8>, Error> {
    let send = || {
        let _ = rustls::crypto::ring::default_provider().install_default();
        let http = reqwest::blocking::Client::builder().timeout(Duration::from_secs(30)).redirect(reqwest::redirect::Policy::none()).build()?;
        http.post(url).body(body).send()?.bytes().map(|b| b.to_vec())
    };
    std::thread::scope(|scope| scope.spawn(send).join().expect("worker thread panicked")).map_err(|_: reqwest::Error| Error::Network)
}

pub struct Client {
    origin: String,
    account: String,
    key: SigningKey,
}

impl Client {
    pub fn new(origin: &str, account: &str, seed: &[u8; 32]) -> Result<Self, Error> {
        if !valid_origin(origin) {
            return Err(Error::BadOrigin);
        }
        Ok(Self { origin: origin.to_owned(), account: account.to_owned(), key: SigningKey::from_bytes(seed) })
    }

    /// 復旧する端末。アカウントはまだ分からない。
    pub fn recovering(origin: &str, seed: &[u8; 32]) -> Result<Self, Error> {
        Self::new(origin, NOBODY, seed)
    }

    fn call_as(&self, account: &str, op: Op) -> Result<Reply, Error> {
        let at = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let request = SignedRequest::new(&self.key, &self.origin, account, at, op, &mut OsRng);
        decode::<Result<Reply, Refusal>>(&post(&format!("{}/v1/signed", self.origin), encode(&request))?).ok_or(Error::BadReply)?.map_err(Error::Refused)
    }

    fn done(&self, op: Op) -> Result<(), Error> {
        match self.call_as(&self.account, op)? {
            Reply::Done => Ok(()),
            _ => Err(Error::BadReply),
        }
    }

    pub fn create(&self) -> Result<(), Error> {
        self.done(Op::Create)
    }

    pub fn erase(&self) -> Result<(), Error> {
        self.done(Op::Erase)
    }

    pub fn cancel(&self, request: &str) -> Result<(), Error> {
        self.done(Op::Cancel { request: request.to_owned() })
    }

    pub fn status(&self) -> Result<Status, Error> {
        match self.call_as(&self.account, Op::Status)? {
            Reply::Status(status) => Ok(status),
            _ => Err(Error::BadReply),
        }
    }

    /// パスキーを登録する画面の住所。合い言葉は `#` の後ろに置く（サーバーや途中の記録に残らない）。
    pub fn passkey_page(&self) -> Result<String, Error> {
        match self.call_as(&self.account, Op::LinkPasskey)? {
            Reply::Link { token } if token.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) => Ok(format!("{}/#register={token}", self.origin)),
            _ => Err(Error::BadReply),
        }
    }

    /// 復旧を要求する画面の住所。公開鍵だけを渡す。
    pub fn recovery_page(&self) -> String {
        let key: String = self.key.verifying_key().to_bytes().iter().map(|b| format!("{b:02x}")).collect();
        format!("{}/#recover={key}", self.origin)
    }

    /// 復旧の画面で打ち込む 6 桁。
    pub fn check_code(&self) -> String {
        check_code(&self.key.verifying_key().to_bytes())
    }

    /// 断片 1 個と包みを預ける。`backup` は [`seal_backup`] で包んだもの。
    pub fn deposit(&self, epoch: u64, vault_id: &str, share: &str, sealed: &(Vec<u8>, Vec<u8>), backup: Vec<u8>) -> Result<(), Error> {
        let (group, envelope) = sealed.clone();
        self.done(Op::Deposit(Deposit { epoch, share: share.to_owned(), vault_id: vault_id.to_owned(), envelope, group, backup: Some(backup) }))
    }

    pub fn update_backup(&self, epoch: u64, backup: Vec<u8>) -> Result<(), Error> {
        self.done(Op::UpdateBackup { epoch, backup })
    }

    /// クラウドが、預けた断片を今も持っていることを確かめる。
    pub fn check_holding(&self, group: &[u8], index: u8) -> Result<bool, Error> {
        let group = GroupPublic::from_bytes(group).ok_or(Error::BadReply)?;
        let mut challenge = [0u8; 32];
        OsRng.fill_bytes(&mut challenge);
        match self.call_as(&self.account, Op::ProveHolding { challenge })? {
            Reply::Holding { proof } => {
                let proof: [u8; 64] = proof.try_into().map_err(|_| Error::BadReply)?;
                Ok(recovery_engine::assisted::verify_holding(&group, index, &challenge, &proof))
            }
            _ => Err(Error::BadReply),
        }
    }

    /// 復旧の様子を見る。待機が終わっていれば、結果を受け取る。
    pub fn recovery(&self) -> Result<Recovery, Error> {
        let (account, request) = match self.call_as(NOBODY, Op::FindRequest) {
            Ok(Reply::Found { account, request }) => (account, request),
            Ok(_) => return Err(Error::BadReply),
            Err(Error::Refused(Refusal::NotFound)) => return Ok(Recovery::NotRequested),
            Err(e) => return Err(e),
        };
        match self.call_as(&account, Op::Collect { request: request.id }) {
            Ok(Reply::Waiting { until }) => Ok(Recovery::Waiting { until }),
            Ok(Reply::Released { assist, epoch, vault_id, envelope, group, backup }) => Ok(Recovery::Released(Box::new(Released { assist, epoch, vault_id, envelope, group, backup }))),
            Ok(_) => Err(Error::BadReply),
            Err(Error::Refused(Refusal::Closed)) => Ok(Recovery::Closed),
            Err(e) => Err(e),
        }
    }
}

pub enum Recovery {
    /// Web の画面で、まだ要求していない。
    NotRequested,
    Waiting { until: u64 },
    /// 取り消されたか、期限が過ぎた。
    Closed,
    Released(Box<Released>),
}

/// クラウドから受け取ったもの。手元の断片と外側の鍵がなければ、何も開けない。
pub struct Released {
    assist: Vec<u8>,
    epoch: u64,
    pub vault_id: String,
    envelope: Vec<u8>,
    group: Vec<u8>,
    backup: Option<Vec<u8>>,
}

/// 復旧した Vault の鍵と、控え。
pub struct Opened {
    pub payload: Zeroizing<Vec<u8>>,
    pub backup: Zeroizing<Vec<u8>>,
}

impl Released {
    /// 手元の断片（外側の鍵つき）と合わせて開く。復旧鍵は組み立てない。
    pub fn open(&self, kept: &[Zeroizing<String>]) -> Result<Opened, Error> {
        let capsule = Capsule::from_parts(&self.vault_id, self.epoch, &self.envelope).map_err(|_| Error::Unopened)?;
        let group = GroupPublic::from_bytes(&self.group).ok_or(Error::Unopened)?;
        let theirs = Assist::from_bytes(&self.assist).ok_or(Error::Unopened)?;
        let mut last = Error::MissingShare;
        for text in kept {
            let (share, Some(outer)) = split_outer(text) else { continue };
            let Ok(share) = RecoveryShare::decode(share) else { continue };
            last = Error::Unopened;
            let Ok(mine) = capsule.assist(&share, &mut OsRng) else { continue };
            if let Ok(payload) = capsule.open(&group, &outer, &[mine, theirs.clone()]) {
                let backup = self.backup.as_deref().ok_or(Error::Unopened)?;
                return Ok(Opened { payload, backup: open_backup(&outer, &self.vault_id, self.epoch, backup)? });
            }
        }
        Err(last)
    }
}

fn backup_aad(vault_id: &str, epoch: u64) -> Vec<u8> {
    encoding::concat(&[BACKUP_LABEL.as_bytes(), vault_id.as_bytes(), &epoch.to_le_bytes()])
}

/// 切りのよい大きさ。1 MiB までは 64 KiB ごと、その先は 1 MiB ごと。
fn padded_len(len: usize) -> usize {
    const KIB: usize = 1024;
    let step = if len <= KIB * KIB { 64 * KIB } else { KIB * KIB };
    len.div_ceil(step).max(1) * step
}

/// 控えを外側の鍵で包む。
pub fn seal_backup(outer: &OuterKey, vault_id: &str, epoch: u64, backup: &[u8], rng: &mut (impl RngCore + CryptoRng)) -> Result<Vec<u8>, Error> {
    let mut plain = Zeroizing::new((backup.len() as u64).to_le_bytes().to_vec());
    plain.extend_from_slice(backup);
    let overhead = NONCE_LEN + TAG_LEN;
    let size = padded_len(plain.len() + overhead).min(MAX_BACKUP_BYTES);
    if plain.len() + overhead > size {
        return Err(Error::TooLarge);
    }
    plain.resize(size - overhead, 0);
    let aad = backup_aad(vault_id, epoch);
    let sealed = seal(&derive_key(outer.expose(), BACKUP_LABEL, &aad), &aad, &plain, rng).map_err(|_| Error::Unopened)?;
    Ok([&sealed.nonce[..], &sealed.ciphertext].concat())
}

fn open_backup(outer: &OuterKey, vault_id: &str, epoch: u64, bytes: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
    let (nonce, ciphertext) = bytes.split_first_chunk::<NONCE_LEN>().ok_or(Error::Unopened)?;
    let aad = backup_aad(vault_id, epoch);
    let sealed = Sealed { nonce: *nonce, ciphertext: ciphertext.to_vec() };
    let plain = open(&derive_key(outer.expose(), BACKUP_LABEL, &aad), &aad, &sealed).map_err(|_| Error::Unopened)?;
    let (len, rest) = plain.split_first_chunk::<8>().ok_or(Error::Unopened)?;
    let len = usize::try_from(u64::from_le_bytes(*len)).map_err(|_| Error::Unopened)?;
    Ok(Zeroizing::new(rest.get(..len).ok_or(Error::Unopened)?.to_vec()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_backup_hides_its_size_and_needs_the_outer_key() {
        let outer = OuterKey::generate(&mut OsRng);
        let (small, larger) = (vec![7u8; 100], vec![7u8; 50_000]);
        let a = seal_backup(&outer, "v", 1, &small, &mut OsRng).unwrap();
        let b = seal_backup(&outer, "v", 1, &larger, &mut OsRng).unwrap();
        assert_eq!((a.len(), b.len()), (64 * 1024, 64 * 1024));
        assert_eq!(**open_backup(&outer, "v", 1, &b).unwrap(), larger);
        assert!(open_backup(&OuterKey::generate(&mut OsRng), "v", 1, &a).is_err());
        assert!(open_backup(&outer, "v", 2, &a).is_err() && open_backup(&outer, "w", 1, &a).is_err());
        assert_eq!(seal_backup(&outer, "v", 1, &vec![0; MAX_BACKUP_BYTES], &mut OsRng), Err(Error::TooLarge));
    }

    #[test]
    fn only_encrypted_addresses_are_accepted() {
        for good in ["https://custody.example", "https://custody.example:8443", "http://localhost:8787", "http://127.0.0.1:1"] {
            assert!(valid_origin(good), "{good}");
        }
        for bad in ["http://custody.example", "https://", "https://a/b", "https://user@host", "http://localhost.evil.example", "ftp://a", ""] {
            assert!(!valid_origin(bad), "{bad}");
        }
        let account = new_account(&mut OsRng);
        assert_eq!((account.len(), &account[14..15]), (36, "4"));
    }
}
