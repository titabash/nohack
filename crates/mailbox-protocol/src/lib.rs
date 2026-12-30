//! 郵便受け（中央サーバー）との通信の形。端末とサーバーの両方が使う。
//!
//! サーバーに渡るのは、郵便受けの番号・通し番号・大きさをそろえた暗号文だけ（`docs/central-server.md`）。
//! 郵便受けの番号は、書き込みを確かめる公開鍵そのもの。端末が Vault 鍵から導くので、サーバーは作り手を知らない。
//!
//! 操作は「後ろに足す」と「続きを読む」の 2 つだけ。**消す・閉じる操作は作らない。** 同じ郵便受けの鍵は
//! 盗まれた端末も持っているので、あれば、外したという記録を消したり、全員を締め出したりできる。
//!
//! 未監査。

#![forbid(unsafe_code)]

use crypto_core::encoding;
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use sha2::{Digest, Sha256};

/// 塊の中身の大きさ。必ずどれかに合わせて詰め物をする。
pub const BUCKETS: [usize; 5] = [4 << 10, 16 << 10, 64 << 10, 256 << 10, 1 << 20];
/// 暗号化で増える分（Nonce 24 と認証タグ 16）。
pub const SEAL_OVERHEAD: usize = 24 + 16;
/// 要求 1 つの大きさの上限。
pub const MAX_REQUEST_BYTES: usize = BUCKETS[4] + SEAL_OVERHEAD + HEAD + SIGNATURE;
/// 1 回の応答に入れる塊の合計の上限（1 個目は必ず入る）。
pub const MAX_PAGE_BYTES: usize = 4 << 20;
/// 郵便受け 1 つに預かる量の上限。
pub const MAX_MAILBOX_BYTES: u64 = 64 << 20;
/// 応答 1 つの大きさの上限。
pub const MAX_REPLY_BYTES: usize = MAX_PAGE_BYTES + BUCKETS[4] + 64 * 1024;

const HEAD: usize = 1 + 32 + 8;
const SIGNATURE: usize = 64;
const DOMAIN: &[u8] = b"nohack/mailbox/request/v1";

pub type MailboxId = [u8; 32];

/// `plain` バイトの中身を入れる、いちばん小さい箱。入らなければ None。
pub fn bucket_for(plain: usize) -> Option<usize> {
    BUCKETS.into_iter().find(|b| plain <= *b)
}

/// 決められた大きさの塊か。
pub fn is_sized(blob: &[u8]) -> bool {
    BUCKETS.iter().any(|b| blob.len() == b + SEAL_OVERHEAD)
}

/// 空の郵便受けの、列のハッシュ。
pub fn empty_hash(mailbox: &MailboxId) -> [u8; 32] {
    Sha256::digest(encoding::concat(&[b"nohack/mailbox/chain/v1", mailbox])).into()
}

/// 塊を 1 つ足したあとの、列のハッシュ。
pub fn next_hash(before: &[u8; 32], blob: &[u8]) -> [u8; 32] {
    Sha256::digest(encoding::concat(&[b"nohack/mailbox/chain/v1", before, &Sha256::digest(blob)])).into()
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Op {
    /// `after` より後の塊を読む。
    Read { after: u64 },
    /// `seq` 番目として足す。今の最後が `seq - 1` のときだけ通る。
    Append { seq: u64, blob: Vec<u8> },
}

/// 署名を確かめた要求。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Request {
    pub mailbox: MailboxId,
    pub op: Op,
}

/// 要求を断った理由。ここに、郵便受けがあるかどうかを漏らすものを足さないこと。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refusal {
    Malformed,
    Unauthorized,
    Internal,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Reply {
    /// `head` は最後の通し番号。足りない分は、続けて頼む。
    Page { head: u64, blobs: Vec<Vec<u8>> },
    Accepted,
    /// 先に別の塊が入った。受け取り直してから足す。
    Conflict { head: u64 },
    /// 郵便受けが一杯。
    Full,
    Refused(Refusal),
}

impl Request {
    pub fn sign(op: Op, key: &SigningKey) -> Vec<u8> {
        let mut bytes = Vec::new();
        let (tag, number, blob): (u8, u64, &[u8]) = match &op {
            Op::Read { after } => (0, *after, &[]),
            Op::Append { seq, blob } => (1, *seq, blob),
        };
        bytes.push(tag);
        bytes.extend_from_slice(key.verifying_key().as_bytes());
        bytes.extend_from_slice(&number.to_le_bytes());
        bytes.extend_from_slice(blob);
        let signature = key.sign(&encoding::concat(&[DOMAIN, &bytes]));
        bytes.extend_from_slice(&signature.to_bytes());
        bytes
    }

    /// 形と署名を確かめて読む。
    pub fn verify(bytes: &[u8]) -> Result<Self, Refusal> {
        if bytes.len() < HEAD + SIGNATURE || bytes.len() > MAX_REQUEST_BYTES {
            return Err(Refusal::Malformed);
        }
        let (signed, signature) = bytes.split_at(bytes.len() - SIGNATURE);
        let mailbox: MailboxId = signed[1..33].try_into().expect("32 bytes");
        let number = u64::from_le_bytes(signed[33..HEAD].try_into().expect("8 bytes"));
        let blob = &signed[HEAD..];
        let op = match signed[0] {
            0 if blob.is_empty() => Op::Read { after: number },
            1 if is_sized(blob) && number >= 1 => Op::Append { seq: number, blob: blob.to_vec() },
            _ => return Err(Refusal::Malformed),
        };
        let key = VerifyingKey::from_bytes(&mailbox).map_err(|_| Refusal::Unauthorized)?;
        let signature = Signature::from_slice(signature).map_err(|_| Refusal::Malformed)?;
        key.verify_strict(&encoding::concat(&[DOMAIN, signed]), &signature).map_err(|_| Refusal::Unauthorized)?;
        Ok(Self { mailbox, op })
    }
}

impl Reply {
    pub fn to_bytes(&self) -> Vec<u8> {
        match self {
            Self::Page { head, blobs } => {
                let mut bytes = vec![0];
                bytes.extend_from_slice(&head.to_le_bytes());
                for blob in blobs {
                    bytes.extend_from_slice(&(blob.len() as u32).to_le_bytes());
                    bytes.extend_from_slice(blob);
                }
                bytes
            }
            Self::Accepted => vec![1],
            Self::Conflict { head } => [&[2][..], &head.to_le_bytes()].concat(),
            Self::Full => vec![3],
            Self::Refused(Refusal::Malformed) => vec![4],
            Self::Refused(Refusal::Unauthorized) => vec![5],
            Self::Refused(Refusal::Internal) => vec![6],
        }
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        if bytes.len() > MAX_REPLY_BYTES {
            return None;
        }
        let (tag, rest) = bytes.split_first()?;
        Some(match (tag, rest) {
            (0, rest) => {
                let (head, mut rest) = rest.split_first_chunk::<8>()?;
                let mut blobs = Vec::new();
                while !rest.is_empty() {
                    let (len, more) = rest.split_first_chunk::<4>()?;
                    let len = u32::from_le_bytes(*len) as usize;
                    if len > more.len() {
                        return None;
                    }
                    let (blob, more) = more.split_at(len);
                    if !is_sized(blob) {
                        return None;
                    }
                    blobs.push(blob.to_vec());
                    rest = more;
                }
                Self::Page { head: u64::from_le_bytes(*head), blobs }
            }
            (1, []) => Self::Accepted,
            (2, rest) => Self::Conflict { head: u64::from_le_bytes(rest.try_into().ok()?) },
            (3, []) => Self::Full,
            (4, []) => Self::Refused(Refusal::Malformed),
            (5, []) => Self::Refused(Refusal::Unauthorized),
            (6, []) => Self::Refused(Refusal::Internal),
            _ => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn requests_are_bound_to_the_mailbox_key() {
        let key = SigningKey::generate(&mut OsRng);
        let blob = vec![7; BUCKETS[0] + SEAL_OVERHEAD];
        let op = Op::Append { seq: 3, blob };
        let bytes = Request::sign(op.clone(), &key);
        assert_eq!(Request::verify(&bytes), Ok(Request { mailbox: key.verifying_key().to_bytes(), op }));
        for at in [1, 34, 60, bytes.len() - 1] {
            let mut bad = bytes.clone();
            bad[at] ^= 1;
            assert!(Request::verify(&bad).is_err(), "byte {at}");
        }
        assert_eq!(Request::verify(&[]), Err(Refusal::Malformed));
        // 大きさをそろえていない塊は、量から中身を推し量れるので受け取らない。
        let odd = Request::sign(Op::Append { seq: 1, blob: vec![0; 100] }, &key);
        assert_eq!(Request::verify(&odd), Err(Refusal::Malformed));
        let largest = Request::sign(Op::Append { seq: 1, blob: vec![0; BUCKETS[4] + SEAL_OVERHEAD] }, &key);
        assert!(Request::verify(&largest).is_ok());
    }

    #[test]
    fn replies_survive_the_wire_and_reject_junk() {
        let blob = vec![1; BUCKETS[0] + SEAL_OVERHEAD];
        for reply in [Reply::Page { head: 9, blobs: vec![blob.clone(), blob] }, Reply::Page { head: 0, blobs: vec![] }, Reply::Accepted, Reply::Conflict { head: 4 }, Reply::Full, Reply::Refused(Refusal::Internal)] {
            let bytes = reply.to_bytes();
            assert_eq!(Reply::from_bytes(&bytes), Some(reply));
            assert_eq!(Reply::from_bytes(&[&bytes[..], &[1]].concat()), None);
        }
        assert_eq!(Reply::from_bytes(&[]), None);
        assert_eq!(Reply::from_bytes(&[0, 0, 0, 0, 0, 0, 0, 0, 0, 255, 255, 255, 255]), None);
    }
}
