use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointAddr, SecretKey};
use signed_approval::SubmitResult;
use tokio::sync::Mutex;

use crate::wire::{self, decode, encode, Offer, PairState, Req, Resp, WireView, ALPN, MAX_MESSAGE_BYTES};
use crate::{endpoint_builder, Connectivity, LinkError};

const CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// 端末側。Mac に接続し、ペアリングと承認のやり取りをする。署名は呼び出し側（Secure Enclave）が行う。
pub struct PhoneLink {
    endpoint: Endpoint,
    mac: EndpointAddr,
    conn: Mutex<Option<Connection>>,
}

impl PhoneLink {
    /// `identity_seed` は端末の接続鍵（保存して使い回す。署名鍵とは別）。
    pub async fn new(identity_seed: &[u8; 32], mac: EndpointAddr, connectivity: Connectivity) -> Result<Self, LinkError> {
        let endpoint = endpoint_builder(connectivity)
            .secret_key(SecretKey::from_bytes(identity_seed))
            .bind()
            .await
            .map_err(|e| LinkError::Bind(e.to_string()))?;
        Ok(Self { endpoint, mac, conn: Mutex::new(None) })
    }

    /// QR のコードから接続する。
    pub async fn from_offer(identity_seed: &[u8; 32], offer: &Offer, connectivity: Connectivity) -> Result<Self, LinkError> {
        let addr: EndpointAddr = decode(&offer.addr).ok_or(LinkError::Protocol)?;
        Self::new(identity_seed, addr, connectivity).await
    }

    pub fn id(&self) -> [u8; 32] {
        *self.endpoint.id().as_bytes()
    }
    pub fn mac_id(&self) -> [u8; 32] {
        *self.mac.id.as_bytes()
    }

    async fn call_once(&self, req: &Req) -> Option<Resp> {
        let mut slot = self.conn.lock().await;
        if slot.is_none() {
            *slot = Some(self.endpoint.connect(self.mac.clone(), ALPN).await.ok()?);
        }
        let conn = slot.as_ref()?;
        let result = async {
            let (mut send, mut recv) = conn.open_bi().await.ok()?;
            send.write_all(&encode(req)).await.ok()?;
            send.finish().ok()?;
            let bytes = recv.read_to_end(MAX_MESSAGE_BYTES).await.ok()?;
            decode::<Resp>(&bytes)
        }
        .await;
        if result.is_none() {
            *slot = None; // 切れた接続は捨てて、次の呼び出しでつなぎ直す。
        }
        result
    }

    async fn call(&self, req: Req) -> Result<Resp, LinkError> {
        for _ in 0..2 {
            if let Ok(Some(r)) = tokio::time::timeout(CALL_TIMEOUT, self.call_once(&req)).await {
                return match r {
                    Resp::Refused(r) => Err(LinkError::Refused(r)),
                    other => Ok(other),
                };
            }
        }
        Err(LinkError::Unreachable)
    }

    /// ペアリングに参加する。`secret` は QR にあったもの、`p256` は端末の署名用公開鍵（65 バイト）。
    pub async fn pair(&self, offer: &Offer, name: &str, p256: &[u8]) -> Result<(), LinkError> {
        match self.call(Req::Pair { secret: offer.secret.clone(), name: name.to_owned(), p256: p256.to_vec() }).await? {
            Resp::Joined => Ok(()),
            _ => Err(LinkError::Protocol),
        }
    }

    /// 端末の画面に出す 6 桁の確認コード。Mac の画面のものと一致することを人が確かめる。
    pub fn sas(&self, offer: &Offer, p256: &[u8]) -> String {
        wire::sas(&self.mac_id(), &self.id(), p256, &offer.secret)
    }

    pub async fn pair_status(&self) -> Result<PairState, LinkError> {
        match self.call(Req::PairStatus).await? {
            Resp::Pair(s) => Ok(s),
            _ => Err(LinkError::Protocol),
        }
    }

    /// 承認待ちの要求。中身から H を計算し直して、一致しないものは捨てる（捨てた数も返す）。
    pub async fn list(&self) -> Result<(Vec<WireView>, usize), LinkError> {
        let Resp::Pending(items) = self.call(Req::List).await? else { return Err(LinkError::Protocol) };
        let mut good = Vec::new();
        let mut dropped = 0;
        for s in items {
            match serde_json::from_str::<WireView>(&s) {
                Ok(v) if v.verified() => good.push(v),
                _ => dropped += 1,
            }
        }
        Ok((good, dropped))
    }

    pub async fn submit(&self, request_id: &str, signature: &[u8]) -> Result<SubmitResult, LinkError> {
        match self.call(Req::Submit { request_id: request_id.to_owned(), signature: signature.to_vec() }).await? {
            Resp::Submitted(c) => wire::submit_from_code(c).ok_or(LinkError::Protocol),
            _ => Err(LinkError::Protocol),
        }
    }

    pub async fn deny(&self, request_id: &str) -> Result<bool, LinkError> {
        match self.call(Req::Deny { request_id: request_id.to_owned() }).await? {
            Resp::Denied(b) => Ok(b),
            _ => Err(LinkError::Protocol),
        }
    }

    pub async fn close(self) {
        self.endpoint.close().await;
    }
}
