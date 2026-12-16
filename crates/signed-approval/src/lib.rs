//! 端末の署名による承認（設計書: aegis-vault の docs/iphone-approval.md、段階 1）。
//!
//! 承認済みの端末（iPhone の Secure Enclave 鍵）が、操作の内容全体のハッシュ H に署名する。
//! Mac は、登録済みで失効していない端末の有効な署名があるときだけ先へ進む。
//! - 1 回限り: 1 つの要求は 1 度しか使えない。
//! - 短命: `expires_at`（既定 60 秒）。
//! - 束縛: H は要求 ID・ナンス・期限・操作の全体を覆う。X への承認で Y はできない。
//! - 署名: ECDSA P-256 / SHA-256、`r||s` の 64 バイト（CryptoKit の `rawRepresentation`）。
//!
//! この crate は状態機械だけを持つ。時刻と端末名簿は呼び出し側が渡す（純粋で、テストしやすく、
//! 形式検証した Lean のモデルとの差分テストに向く）。待ち合わせは [`Gate`] が担う。
//!
//! 署名の偽造不可能性（ECDSA）は仮定する。この crate が保証するのは、署名が通ったときの扱いである。

#![forbid(unsafe_code)]

mod canonical;
mod gate;

pub use canonical::{canonical, CanonicalError};
pub use gate::Gate;

use std::collections::HashMap;

use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// 署名するメッセージの前置き（用途の分離）。他の用途の署名と取り違えないための定数。
pub const DOMAIN: &str = "nohack-approval-v1|approve|";
pub const MAX_ATTEMPTS: u32 = 5;
pub const DEFAULT_TTL_MS: u64 = 60_000;

/// 登録した端末。公開鍵は SEC1 の非圧縮形式（65 バイト、先頭 0x04）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DeviceRec {
    pub id: String,
    pub name: String,
    pub public_key: Vec<u8>,
    pub enrolled_at: u64,
    pub revoked_at: Option<u64>,
}

impl DeviceRec {
    fn active(&self) -> bool {
        self.revoked_at.is_none()
    }
}

/// 承認する操作。人が見るべきものは全てここにあり、秘密は含まない。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Operation {
    /// "use"（AI などによる使用）| "admin"（管理操作）
    pub kind: String,
    pub op: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub agent_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub method: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body_hash: Option<String>,
    /// 管理操作の引数（H に含める）。数は整数だけ。
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub params: Option<serde_json::Value>,
    /// 端末に表示する 1 行の説明。H に含むので差し替えられない。
    pub summary: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PendingView {
    pub request_id: String,
    pub nonce: String,
    pub expires_at: u64,
    pub hash: String,
    pub operation: Operation,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SubmitResult {
    Ok,
    Unknown,
    Expired,
    NotPending,
    BadDevice,
    BadSignature,
}

/// H = SHA-256(canonical{v:1, requestId, nonce, expiresAt, operation})。16 進で返す。
pub fn request_hash(request_id: &str, nonce: &str, expires_at: u64, operation: &Operation) -> Result<String, CanonicalError> {
    let op = serde_json::to_value(operation).expect("operation always serialises");
    let v = serde_json::json!({
        "v": 1,
        "requestId": request_id,
        "nonce": nonce,
        "expiresAt": expires_at,
        "operation": op,
    });
    Ok(hex::encode(Sha256::digest(canonical(&v)?.as_bytes())))
}

/// 端末が署名するバイト列。
pub fn signed_message(hash: &str) -> Vec<u8> {
    format!("{DOMAIN}{hash}").into_bytes()
}

/// 公開鍵として妥当か（非圧縮 65 バイトで曲線上の点）。
pub fn valid_public_key(public_key: &[u8]) -> bool {
    public_key.len() == 65 && public_key[0] == 0x04 && VerifyingKey::from_sec1_bytes(public_key).is_ok()
}

/// 署名の検証。`signature` は `r||s` の 64 バイト。s の大小は問わない（端末の実装に依らず受ける）。
pub fn verify_signature(public_key: &[u8], hash: &str, signature: &[u8]) -> bool {
    if public_key.len() != 65 || public_key[0] != 0x04 || signature.len() != 64 {
        return false;
    }
    let Ok(vk) = VerifyingKey::from_sec1_bytes(public_key) else { return false };
    let Ok(sig) = Signature::from_slice(signature) else { return false };
    vk.verify(&signed_message(hash), &sig).is_ok()
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Status {
    Pending,
    Approved,
    Used,
    Denied,
}

struct Entry {
    view: PendingView,
    status: Status,
    attempts: u32,
    device_id: Option<String>,
}

pub struct SignedApprovals {
    entries: HashMap<String, Entry>,
    ttl_ms: u64,
}

fn random_hex(bytes: usize) -> String {
    let mut b = vec![0u8; bytes];
    OsRng.fill_bytes(&mut b);
    hex::encode(b)
}

impl SignedApprovals {
    pub fn new(ttl_ms: u64) -> Self {
        Self { entries: HashMap::new(), ttl_ms }
    }

    /// 有効な端末が 1 台でもあれば真。以後、敏感な操作は全て署名を要する。
    pub fn strict(devices: &[DeviceRec]) -> bool {
        devices.iter().any(DeviceRec::active)
    }

    fn gc(&mut self, now: u64) {
        self.entries.retain(|_, e| {
            !(now > e.view.expires_at.saturating_add(60_000) || e.status == Status::Used || e.status == Status::Denied)
        });
    }

    /// 要求を作る。`request_id`・ナンスは呼び出しごとの乱数。
    pub fn begin(&mut self, now: u64, operation: Operation) -> Result<PendingView, CanonicalError> {
        self.gc(now);
        let request_id = random_hex(12);
        let nonce = random_hex(16);
        let expires_at = now.saturating_add(self.ttl_ms);
        let hash = request_hash(&request_id, &nonce, expires_at, &operation)?;
        let view = PendingView { request_id: request_id.clone(), nonce, expires_at, hash, operation };
        self.entries.insert(request_id, Entry { view: view.clone(), status: Status::Pending, attempts: 0, device_id: None });
        Ok(view)
    }

    pub fn list(&mut self, now: u64) -> Vec<PendingView> {
        self.gc(now);
        self.entries.values().filter(|e| e.status == Status::Pending && now <= e.view.expires_at).map(|e| e.view.clone()).collect()
    }

    /// 端末の署名を受ける。検証する H は、ここに保存したもの（クライアントが送ったものではない）。
    pub fn submit(&mut self, now: u64, devices: &[DeviceRec], request_id: &str, device_id: &str, signature: &[u8]) -> SubmitResult {
        let Some(e) = self.entries.get_mut(request_id) else { return SubmitResult::Unknown };
        if e.status != Status::Pending {
            return SubmitResult::NotPending;
        }
        if now > e.view.expires_at {
            return SubmitResult::Expired;
        }
        let Some(dev) = devices.iter().find(|d| d.id == device_id && d.active()) else { return SubmitResult::BadDevice };
        if !verify_signature(&dev.public_key, &e.view.hash, signature) {
            e.attempts += 1;
            if e.attempts >= MAX_ATTEMPTS {
                e.status = Status::Denied;
            }
            return SubmitResult::BadSignature;
        }
        e.status = Status::Approved;
        e.device_id = Some(device_id.to_owned());
        SubmitResult::Ok
    }

    pub fn deny(&mut self, request_id: &str) -> bool {
        match self.entries.get_mut(request_id) {
            Some(e) if e.status == Status::Pending => {
                e.status = Status::Denied;
                true
            }
            _ => false,
        }
    }

    pub fn deny_all(&mut self) {
        let ids: Vec<String> = self.entries.keys().cloned().collect();
        for id in ids {
            self.deny(&id);
        }
    }

    /// 承認済みの要求を、ちょうど 1 度だけ、この操作に限って使う。
    /// 呼び出し側が実行しようとする操作から H を計算し直すので、X への承認で Y は認可されない。
    /// 操作が違うときは承認を消費しない。署名後に端末が失効していれば無効。成功なら端末 ID を返す。
    pub fn consume(&mut self, now: u64, devices: &[DeviceRec], request_id: &str, operation: &Operation) -> Option<String> {
        let e = self.entries.get_mut(request_id)?;
        if e.status != Status::Approved {
            return None;
        }
        let device_id = e.device_id.clone()?;
        if now > e.view.expires_at {
            return None;
        }
        let h = request_hash(request_id, &e.view.nonce, e.view.expires_at, operation).ok()?;
        if h != e.view.hash {
            return None;
        }
        devices.iter().find(|d| d.id == device_id && d.active())?;
        e.status = Status::Used;
        Some(device_id)
    }

    /// 状態の確認用（待ち合わせが使う）。
    pub(crate) fn is_settled(&self, request_id: &str) -> bool {
        self.entries.get(request_id).is_none_or(|e| e.status != Status::Pending)
    }
}
