//! 端末と Mac の間でやり取りするメッセージ（CBOR）と、ペアリングのコード。

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const ALPN: &[u8] = b"nohack/approval/1";
/// 1 メッセージの上限。承認の要求は小さいので、これで足りる。
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;
pub const OFFER_PREFIX: &str = "nhq1-";

pub fn encode<T: Serialize>(v: &T) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(v, &mut out).expect("serialization to a Vec cannot fail");
    out
}
pub fn decode<T: for<'de> Deserialize<'de>>(b: &[u8]) -> Option<T> {
    ciborium::from_reader(b).ok()
}

/// 端末 → Mac。
#[derive(Serialize, Deserialize, Debug)]
pub enum Req {
    /// ペアリングへの参加。`secret` は QR にあった 1 回限りの秘密。
    Pair { secret: Vec<u8>, name: String, p256: Vec<u8> },
    PairStatus,
    List,
    Submit { request_id: String, signature: Vec<u8> },
    Deny { request_id: String },
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone, Copy)]
pub enum Refusal {
    /// ペアリング済みの端末ではない（または失効した）。
    NotPaired,
    /// ペアリングが開始されていない・期限切れ・別の端末が参加済み。
    NoSession,
    /// 秘密が違う。
    BadSecret,
    BadRequest,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq, Clone, Copy)]
pub enum PairState {
    /// 参加済みで、Mac での確認待ち。
    Waiting,
    Confirmed,
    Rejected,
    /// このペアリングとは関係がない。
    None,
}

#[derive(Serialize, Deserialize, Debug)]
pub enum Resp {
    Joined,
    Pair(PairState),
    /// 各要素は [`WireView`] の JSON。
    Pending(Vec<String>),
    /// [`signed_approval::SubmitResult`] の番号。
    Submitted(u8),
    Denied(bool),
    Refused(Refusal),
}

pub fn submit_code(r: signed_approval::SubmitResult) -> u8 {
    use signed_approval::SubmitResult::*;
    match r {
        Ok => 0,
        Unknown => 1,
        Expired => 2,
        NotPending => 3,
        BadDevice => 4,
        BadSignature => 5,
    }
}
pub fn submit_from_code(c: u8) -> Option<signed_approval::SubmitResult> {
    use signed_approval::SubmitResult::*;
    Some(match c {
        0 => Ok,
        1 => Unknown,
        2 => Expired,
        3 => NotPending,
        4 => BadDevice,
        5 => BadSignature,
        _ => return None,
    })
}

/// 端末に見せる要求。端末は `operation` から H を自分で計算し直し、`hash` と一致したものだけを扱う。
#[derive(Serialize, Deserialize, Debug, Clone, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub struct WireView {
    pub request_id: String,
    pub nonce: String,
    pub expires_at: u64,
    pub hash: String,
    pub operation: signed_approval::Operation,
}

impl From<&signed_approval::PendingView> for WireView {
    fn from(v: &signed_approval::PendingView) -> Self {
        Self { request_id: v.request_id.clone(), nonce: v.nonce.clone(), expires_at: v.expires_at, hash: v.hash.clone(), operation: v.operation.clone() }
    }
}

impl WireView {
    /// 端末側の検証。Mac が言う H を信じず、中身から計算し直して一致するときだけ真。
    pub fn verified(&self) -> bool {
        signed_approval::request_hash(&self.request_id, &self.nonce, self.expires_at, &self.operation).is_ok_and(|h| h == self.hash)
    }
}

/// QR（またはコード）に入れる、ペアリングの申し出。Mac の接続先と、1 回限りの秘密。
#[derive(Serialize, Deserialize, Debug, Clone)]
pub struct Offer {
    pub addr: Vec<u8>,
    pub secret: Vec<u8>,
}

impl Offer {
    pub fn to_code(&self) -> String {
        format!("{OFFER_PREFIX}{}", hex::encode(encode(self)))
    }
    pub fn parse(text: &str) -> Option<Offer> {
        let o: Offer = decode(&hex::decode(text.trim().strip_prefix(OFFER_PREFIX)?).ok()?)?;
        (o.secret.len() == 16).then_some(o)
    }
}

/// 6 桁の確認コード。両方の画面に出し、人が一致を確かめる。
/// Mac の識別子・端末の識別子・端末の署名鍵・秘密のすべてから導くので、どれかが差し替わると一致しない。
pub fn sas(mac_id: &[u8; 32], phone_id: &[u8; 32], p256: &[u8], secret: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(b"nohack-pair-sas-v1");
    for part in [&mac_id[..], &phone_id[..], p256, secret] {
        h.update((part.len() as u32).to_be_bytes());
        h.update(part);
    }
    let d = h.finalize();
    let n = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) % 1_000_000;
    format!("{n:06}")
}
