//! 復旧断片を預かるクラウドと、アプリの間の約束（型と署名）。
//!
//! クラウドへ送ってよいものは、ここにある型だけ。断片は [`Deposit`] に 1 個しか入らず、
//! 外側の鍵・Vault 鍵・項目の中身を入れる場所はない（`docs/sync-and-custody.md`）。
//!
//! アプリからの要求は、全て端末の鍵（Ed25519）で署名する。署名は、送り先のクラウド・時刻・
//! 1 回限りの値に結び付く。

#![forbid(unsafe_code)]

use crypto_core::encoding;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::{CryptoRng, RngCore};
use serde::{de::DeserializeOwned, Deserialize, Serialize};

/// 復旧の要求から、計算結果を返すまでの待機（72 時間）。短くする操作はない。
pub const WAIT_SECS: u64 = 72 * 60 * 60;
/// 待機が終わった要求が有効な期間。過ぎたら、要求からやり直す。
pub const RELEASE_WINDOW_SECS: u64 = 7 * 24 * 60 * 60;
/// 署名した要求を受け付ける時刻のずれ。
pub const CLOCK_SKEW_SECS: u64 = 5 * 60;
/// 暗号化したバックアップの大きさの上限。
pub const MAX_BACKUP_BYTES: usize = 16 * 1024 * 1024;
/// 1 つのアカウントに登録できる端末の数。
pub const MAX_DEVICES: usize = 16;

const DOMAIN: &[u8] = b"nohack/custody/request/v1";

/// 預けるもの。
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Deposit {
    /// 鍵の世代。前より進んでいなければならない。
    pub epoch: u64,
    /// 復旧断片 1 個。
    pub share: String,
    /// 復旧の包みを作った Vault の識別子（ラベルの照合に使う）。
    pub vault_id: String,
    /// 復旧の包み。クラウドが計算に応じるのは、この 1 つに対してだけ。
    pub envelope: Vec<u8>,
    /// 断片ごとの検証鍵など（公開情報）。復旧する端末に返す。
    pub group: Vec<u8>,
    /// 外側の鍵で暗号化したバックアップ（希望者だけ）。
    pub backup: Option<Vec<u8>>,
}

impl std::fmt::Debug for Deposit {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Deposit(epoch {}, ..)", self.epoch)
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Op {
    /// アカウントを作る。署名した端末が、最初の端末になる。
    Create,
    /// パスキーを登録する Web の画面を開くための、1 回限りの合い言葉を受け取る。
    LinkPasskey,
    /// 断片と包みを預ける（前のものは消える）。
    Deposit(Deposit),
    /// 控えだけを新しくする（項目が変わったとき）。`epoch` は、預けてある断片の世代。
    UpdateBackup { epoch: u64, backup: Vec<u8> },
    /// 端末の一覧を差し替える。署名した端末自身を含むこと。
    SetDevices(Vec<[u8; 32]>),
    /// 断片を今も持っていることの証明を求める。
    ProveHolding { challenge: [u8; 32] },
    /// 預けたものの様子と、進行中の復旧の要求を見る。
    Status,
    /// 復旧の要求を取り消す。
    Cancel { request: String },
    /// 預けたものとアカウントを全て消す。
    Erase,
    /// 復旧する端末が、自分の鍵で作られた要求を探す（アカウントはまだ知らない）。
    FindRequest,
    /// 復旧する端末が、結果を受け取る。`request` を作った画面で確かめた鍵で署名する。
    Collect { request: String },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Body {
    /// 送り先（`https://…`）。別のクラウドへの使い回しを防ぐ。
    pub audience: String,
    pub account: String,
    pub at: u64,
    pub nonce: [u8; 16],
    pub op: Op,
}

/// 署名した要求。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedRequest {
    pub body: Vec<u8>,
    pub key: [u8; 32],
    pub signature: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reply {
    Done,
    Link { token: String },
    Holding { proof: Vec<u8> },
    Status(Status),
    Found { account: String, request: Pending },
    /// まだ待機中。
    Waiting { until: u64 },
    /// 復旧の計算結果（断片そのものではない）と、預けてあったもの。
    Released { assist: Vec<u8>, epoch: u64, vault_id: String, envelope: Vec<u8>, group: Vec<u8>, backup: Option<Vec<u8>> },
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Status {
    pub epoch: Option<u64>,
    pub passkeys: usize,
    /// 登録したパスキーのうち、別の端末へ同期されるものがあるか。なければ、端末を失うと復旧できない。
    pub synced_passkey: bool,
    pub devices: Vec<[u8; 32]>,
    pub pending: Vec<Pending>,
}

/// 進行中の復旧の要求。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Pending {
    pub id: String,
    pub requested_at: u64,
    pub release_at: u64,
}

#[derive(Clone, Copy, Debug, thiserror::Error, PartialEq, Eq, Serialize, Deserialize)]
pub enum Refusal {
    #[error("the request is malformed")]
    Malformed,
    #[error("not authorized")]
    Unauthorized,
    #[error("not found")]
    NotFound,
    #[error("the key epoch must move forward")]
    StaleEpoch,
    #[error("the request was cancelled or has expired")]
    Closed,
    #[error("too many requests")]
    TooMany,
    #[error("the service failed")]
    Internal,
}

pub fn encode<T: Serialize>(value: &T) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).expect("serialization to a Vec cannot fail");
    out
}

pub fn decode<T: DeserializeOwned>(bytes: &[u8]) -> Option<T> {
    ciborium::from_reader(bytes).ok()
}

impl SignedRequest {
    pub fn new(key: &SigningKey, audience: &str, account: &str, at: u64, op: Op, rng: &mut (impl RngCore + CryptoRng)) -> Self {
        let mut nonce = [0u8; 16];
        rng.fill_bytes(&mut nonce);
        let body = encode(&Body { audience: audience.to_owned(), account: account.to_owned(), at, nonce, op });
        let signature = key.sign(&encoding::concat(&[DOMAIN, &body])).to_bytes().to_vec();
        Self { body, key: key.verifying_key().to_bytes(), signature }
    }

    /// 署名と送り先と時刻を確かめて、中身を返す。使い回し（`nonce`）と権限は呼び出し側が確かめる。
    pub fn verify(&self, audience: &str, now: u64) -> Result<Body, Refusal> {
        let key = VerifyingKey::from_bytes(&self.key).map_err(|_| Refusal::Malformed)?;
        let signature = Signature::from_slice(&self.signature).map_err(|_| Refusal::Malformed)?;
        key.verify_strict(&encoding::concat(&[DOMAIN, &self.body]), &signature).map_err(|_| Refusal::Unauthorized)?;
        let body: Body = decode(&self.body).ok_or(Refusal::Malformed)?;
        if body.audience != audience || body.at.abs_diff(now) > CLOCK_SKEW_SECS {
            return Err(Refusal::Unauthorized);
        }
        Ok(body)
    }
}

/// 復旧する端末の鍵を、Web の画面と見比べるための 6 桁。
pub fn check_code(key: &[u8; 32]) -> String {
    let digest = crypto_core::derive_key(key, "nohack/custody/check-code/v1", b"");
    let number = u64::from_le_bytes(digest[..8].try_into().expect("8 bytes")) % 1_000_000;
    format!("{number:06}")
}
