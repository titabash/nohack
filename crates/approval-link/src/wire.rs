//! 端末と Mac の間でやり取りするメッセージ（CBOR）と、ペアリングのコード。

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const ALPN: &[u8] = b"nohack/approval/1";
/// 1 メッセージの上限。承認の要求は小さいので、これで足りる。
pub const MAX_MESSAGE_BYTES: usize = 64 * 1024;
/// ペアリングの申し出の印。形式を変えたら数字を上げる（古いアプリが新しい QR を読んで、
/// 一致しない確認コードを出すことがないように）。
pub const OFFER_PREFIX: &str = "nhq2-";
/// ペアリングで両者が出す乱数の長さ。
pub const NONCE_LEN: usize = 32;
const SECRET_LEN: usize = 16;
const COMMIT_LEN: usize = 32;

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
    /// `nonce` は端末がこの参加のために作った乱数（32 バイト）。確認コードの材料になる。
    Pair { secret: Vec<u8>, name: String, p256: Vec<u8>, nonce: Vec<u8> },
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
    /// 参加を受け付けた。`nonce` は Mac の乱数（32 バイト）。QR にあった約束の値と合うことを、端末が確かめる。
    Joined { nonce: Vec<u8> },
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

/// QR（またはコード）に入れる、ペアリングの申し出。Mac の接続先、1 回限りの秘密、Mac の乱数への約束。
#[derive(Debug, Clone)]
pub struct Offer {
    pub addr: Vec<u8>,
    pub secret: Vec<u8>,
    /// Mac の乱数のハッシュ（[`commitment`]）。Mac は、端末の乱数を受け取った後で乱数そのものを明かす。
    /// 先に約束しているので、Mac の側に立つ者は、端末の乱数を見てから自分の乱数を選び直せない。
    pub commit: Vec<u8>,
}

/// 申し出のコードを読めなかった理由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfferError {
    /// NoHack のペアリングのコードではない（壊れている場合も含む）。
    NotAnOffer,
    /// ペアリングのコードだが、このアプリとは版が違う。両方の端末でアプリの更新が要る。
    Version,
}

impl Offer {
    /// 並びは、秘密（16）・約束（32）・接続先（残り）。文字にするときは大文字の Base32 にする
    /// （QR の英数字モードに収まるので、16 進より QR が小さくなる）。
    pub fn to_code(&self) -> String {
        let mut raw = Vec::with_capacity(self.secret.len() + self.commit.len() + self.addr.len());
        raw.extend_from_slice(&self.secret);
        raw.extend_from_slice(&self.commit);
        raw.extend_from_slice(&self.addr);
        format!("{OFFER_PREFIX}{}", base32_encode(&raw))
    }

    pub fn parse(text: &str) -> Option<Offer> {
        Self::parse_checked(text).ok()
    }

    /// 読めなかった理由も返す。版が違うコードは [`OfferError::Version`] にして、利用者に更新を案内できるようにする。
    pub fn parse_checked(text: &str) -> Result<Offer, OfferError> {
        let text = text.trim();
        let (prefix, body) = text.split_at_checked(OFFER_PREFIX.len()).ok_or(OfferError::NotAnOffer)?;
        if !prefix.eq_ignore_ascii_case(OFFER_PREFIX) {
            return Err(if is_other_version(prefix) { OfferError::Version } else { OfferError::NotAnOffer });
        }
        let raw = base32_decode(body).ok_or(OfferError::NotAnOffer)?;
        if raw.len() <= SECRET_LEN + COMMIT_LEN {
            return Err(OfferError::NotAnOffer);
        }
        let (secret, rest) = raw.split_at(SECRET_LEN);
        let (commit, addr) = rest.split_at(COMMIT_LEN);
        Ok(Offer { addr: addr.to_vec(), secret: secret.to_vec(), commit: commit.to_vec() })
    }
}

/// `nhq<数字>-` の形で、いまの版ではないもの。
fn is_other_version(prefix: &str) -> bool {
    let b = prefix.as_bytes();
    b.len() == 5 && b[..3].eq_ignore_ascii_case(b"nhq") && b[3].is_ascii_digit() && b[4] == b'-'
}

const BASE32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

fn base32_encode(data: &[u8]) -> String {
    let mut out = String::with_capacity(data.len().div_ceil(5) * 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in data {
        acc = (acc << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(BASE32[((acc >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(BASE32[((acc << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// 大文字・小文字のどちらも受ける。余りのビットが 0 でないもの、長さが合わないものは受けない。
fn base32_decode(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 5 / 8);
    let (mut acc, mut bits) = (0u32, 0u32);
    for c in text.bytes() {
        let v = match c.to_ascii_uppercase() {
            c @ b'A'..=b'Z' => c - b'A',
            c @ b'2'..=b'7' => c - b'2' + 26,
            _ => return None,
        };
        acc = ((acc << 5) | u32::from(v)) & 0xfff;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    (bits < 5 && acc & ((1 << bits) - 1) == 0).then_some(out)
}

/// Mac の乱数への約束。申し出（QR）に入れる。
pub fn commitment(nonce_m: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"nohack-pair-commit-v2");
    h.update((nonce_m.len() as u32).to_be_bytes());
    h.update(nonce_m);
    h.finalize().into()
}

/// 定数時間の比較。
pub(crate) fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    a.len() == b.len() && a.iter().zip(b).fold(0u8, |acc, (x, y)| acc | (x ^ y)) == 0
}

/// 確認コードの材料。どれかが差し替わると、コードは一致しない。
pub struct SasInput<'a> {
    pub mac_id: &'a [u8; 32],
    pub phone_id: &'a [u8; 32],
    /// 端末の署名用公開鍵。
    pub p256: &'a [u8],
    pub secret: &'a [u8],
    /// 申し出にあった、Mac の乱数への約束。
    pub commit: &'a [u8],
    pub nonce_mac: &'a [u8],
    pub nonce_phone: &'a [u8],
}

/// 6 桁の確認コード。両方の画面に出し、人が一致を確かめる。
///
/// 約束してから明かす方式（commit-then-reveal）。Mac は乱数への約束を申し出に入れ、端末の乱数を
/// 受け取ってから乱数を明かす。端末は、Mac の乱数を知る前に自分の乱数を送る。どちらの側に立つ者も、
/// 相手の乱数を見た後で自分の材料を選び直せないので、間に入った者が鍵や乱数を作り直して
/// 同じ 6 桁を探すことはできない（当たるのは 1 回の試みにつき 100 万分の 1）。
pub fn sas(t: &SasInput<'_>) -> String {
    let mut h = Sha256::new();
    h.update(b"nohack-pair-sas-v2");
    for part in [&t.mac_id[..], &t.phone_id[..], t.p256, t.secret, t.commit, t.nonce_mac, t.nonce_phone] {
        h.update((part.len() as u32).to_be_bytes());
        h.update(part);
    }
    let d = h.finalize();
    let n = u32::from_be_bytes([d[0], d[1], d[2], d[3]]) % 1_000_000;
    format!("{n:06}")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base32_round_trips_and_rejects_bad_text() {
        for n in 0..40usize {
            let data: Vec<u8> = (0..n).map(|i| (i * 37 + 11) as u8).collect();
            let text = base32_encode(&data);
            assert_eq!(base32_decode(&text).as_deref(), Some(&data[..]), "{n}");
            assert_eq!(base32_decode(&text.to_lowercase()).as_deref(), Some(&data[..]), "{n} lowercase");
        }
        assert_eq!(base32_encode(b"foobar"), "MZXW6YTBOI");
        for bad in ["A", "MZ1", "MZ=", "MZXW6YTBOJ0", "AB"] {
            assert!(base32_decode(bad).is_none(), "{bad}");
        }
    }

    fn input<'a>(ids: &'a ([u8; 32], [u8; 32]), nm: &'a [u8], np: &'a [u8], commit: &'a [u8]) -> SasInput<'a> {
        SasInput { mac_id: &ids.0, phone_id: &ids.1, p256: &[4u8; 65], secret: &[9u8; 16], commit, nonce_mac: nm, nonce_phone: np }
    }

    #[test]
    fn every_input_changes_the_code() {
        // 6 桁は偶然に一致しうるので、材料ごとにいくつも変えて、ほぼすべてで変わることを確かめる。
        let ids = ([1u8; 32], [2u8; 32]);
        let (nm, np) = ([3u8; 32], [5u8; 32]);
        let commit = commitment(&nm);
        let base = sas(&input(&ids, &nm, &np, &commit));
        assert_eq!(base.len(), 6);
        assert!(base.bytes().all(|b| b.is_ascii_digit()));
        let mut changed = [0u32; 6];
        for i in 1..=200u8 {
            let other = [i.wrapping_add(100); 32];
            let other_ids = (other, ids.1);
            let other_ids2 = (ids.0, other);
            changed[0] += u32::from(sas(&input(&ids, &other, &np, &commit)) != base);
            changed[1] += u32::from(sas(&input(&ids, &nm, &other, &commit)) != base);
            changed[2] += u32::from(sas(&input(&ids, &nm, &np, &other)) != base);
            changed[3] += u32::from(sas(&input(&other_ids, &nm, &np, &commit)) != base);
            changed[4] += u32::from(sas(&input(&other_ids2, &nm, &np, &commit)) != base);
            let mut t = input(&ids, &nm, &np, &commit);
            t.p256 = &other;
            changed[5] += u32::from(sas(&t) != base);
        }
        assert!(changed.iter().all(|&c| c >= 199), "{changed:?}");
    }

    #[test]
    fn fields_are_length_prefixed() {
        // 境目をずらしても同じ入力にならない。
        let ids = ([1u8; 32], [2u8; 32]);
        let a = SasInput { mac_id: &ids.0, phone_id: &ids.1, p256: b"ab", secret: b"c", commit: b"", nonce_mac: b"", nonce_phone: b"" };
        let b = SasInput { mac_id: &ids.0, phone_id: &ids.1, p256: b"a", secret: b"bc", commit: b"", nonce_mac: b"", nonce_phone: b"" };
        assert_ne!(sas(&a), sas(&b));
    }
}
