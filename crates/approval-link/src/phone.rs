use iroh::endpoint::Connection;
use iroh::{Endpoint, EndpointAddr, SecretKey};
use signed_approval::SubmitResult;
use tokio::sync::Mutex;

use rand_core::{OsRng, RngCore};

use zeroize::Zeroizing;

use crate::wire::{
    self, decode, encode, BackupHead, DepositState, Offer, PairState, Refusal, Req, Resp, RestoreState, SecretText, WireView, ALPN, CHUNK_BYTES,
    MAX_BACKUP_BYTES, MAX_MESSAGE_BYTES, NONCE_LEN,
};
use crate::{endpoint_builder, Connectivity, LinkError};

const CALL_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// 何のための乱数か、端末の乱数、Mac の乱数。
type Nonces = (Purpose, [u8; NONCE_LEN], [u8; NONCE_LEN]);

/// 端末側。Mac に接続し、ペアリングと承認のやり取りをする。署名は呼び出し側（Secure Enclave）が行う。
pub struct PhoneLink {
    endpoint: Endpoint,
    mac: EndpointAddr,
    conn: Mutex<Option<Connection>>,
    /// ペアリング（または復旧）で決まった乱数（端末のもの、Mac のもの）。確認コードの材料。
    nonces: std::sync::Mutex<Option<Nonces>>,
}

/// 乱数を、何のやり取りで決めたか。別のやり取りの確認コードには使わない。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Purpose {
    Pairing,
    Restore,
}

/// [`PhoneLink::fetch_backup`] の結果。
#[derive(Debug, PartialEq, Eq)]
pub enum BackupFetch {
    /// パソコンに、渡せるバックアップがない（または、この端末は復旧断片を預かる端末ではない）。
    Nothing,
    /// 端末が持っているものと同じ。何も受け取っていない。
    Unchanged,
    /// 新しいバックアップ。`hash` は `bytes` の SHA-256（確かめ済み）。端末はこれを保存し、次の
    /// 問い合わせで `hash` を渡す。
    New { vault_id: String, hash: [u8; 32], bytes: Vec<u8> },
}

impl PhoneLink {
    /// `identity_seed` は端末の接続鍵（保存して使い回す。署名鍵とは別）。
    pub async fn new(identity_seed: &[u8; 32], mac: EndpointAddr, connectivity: Connectivity) -> Result<Self, LinkError> {
        let endpoint = endpoint_builder(connectivity)
            .secret_key(SecretKey::from_bytes(identity_seed))
            .bind()
            .await
            .map_err(|e| LinkError::Bind(e.to_string()))?;
        Ok(Self { endpoint, mac, conn: Mutex::new(None), nonces: std::sync::Mutex::new(None) })
    }

    /// QR のコードから接続する。
    pub async fn from_offer(identity_seed: &[u8; 32], offer: &Offer, connectivity: Connectivity) -> Result<Self, LinkError> {
        let addr: EndpointAddr = decode(&offer.addr).ok_or(LinkError::Protocol)?;
        Self::new(identity_seed, addr, connectivity).await
    }

    /// 保存しておいた接続先（申し出の `addr`）から接続する。ペアリング済みの端末が使う。
    pub async fn from_saved_addr(identity_seed: &[u8; 32], addr: &[u8], connectivity: Connectivity) -> Result<Self, LinkError> {
        let addr: EndpointAddr = decode(addr).ok_or(LinkError::Protocol)?;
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
            // 要求にも応答にも復旧断片が入ることがあるので、使い終えたら消す。
            send.write_all(&Zeroizing::new(encode(req))).await.ok()?;
            send.finish().ok()?;
            let bytes = Zeroizing::new(recv.read_to_end(MAX_MESSAGE_BYTES).await.ok()?);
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
    ///
    /// 端末の乱数を作って送り、Mac が明かした乱数が、QR にあった約束と合うことを確かめる。
    /// 合わなければ [`LinkError::CommitmentMismatch`]（QR を出した相手と、応答した相手の言うことが違う）。
    pub async fn pair(&self, offer: &Offer, name: &str, p256: &[u8]) -> Result<(), LinkError> {
        self.join(Purpose::Pairing, offer, name, p256).await
    }

    async fn join(&self, purpose: Purpose, offer: &Offer, name: &str, p256: &[u8]) -> Result<(), LinkError> {
        let mut mine = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut mine);
        *self.nonces_slot() = None;
        let (secret, name, p256, nonce) = (offer.secret.clone(), name.to_owned(), p256.to_vec(), mine.to_vec());
        let req = match purpose {
            Purpose::Pairing => Req::Pair { secret, name, p256, nonce },
            Purpose::Restore => Req::RestoreJoin { secret, name, p256, nonce },
        };
        let Resp::Joined { nonce } = self.call(req).await? else { return Err(LinkError::Protocol) };
        let theirs = <[u8; NONCE_LEN]>::try_from(nonce.as_slice()).map_err(|_| LinkError::Protocol)?;
        if !wire::ct_eq(&wire::commitment(&theirs), &offer.commit) {
            return Err(LinkError::CommitmentMismatch);
        }
        *self.nonces_slot() = Some((purpose, mine, theirs));
        Ok(())
    }

    fn nonces_slot(&self) -> std::sync::MutexGuard<'_, Option<Nonces>> {
        self.nonces.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn sas_for(&self, purpose: Purpose, offer: &Offer, p256: &[u8]) -> String {
        let Some((_, mine, theirs)) = self.nonces_slot().filter(|(decided_for, ..)| *decided_for == purpose) else { return String::new() };
        let (mac_id, phone_id) = (self.mac_id(), self.id());
        let input = wire::SasInput {
            mac_id: &mac_id,
            phone_id: &phone_id,
            p256,
            secret: &offer.secret,
            commit: &offer.commit,
            nonce_mac: &theirs,
            nonce_phone: &mine,
        };
        match purpose {
            Purpose::Pairing => wire::sas(&input),
            Purpose::Restore => wire::restore_sas(&input),
        }
    }

    /// 端末の画面に出す 6 桁の確認コード。Mac の画面のものと一致することを人が確かめる。
    /// [`PhoneLink::pair`] が成功した後にだけ意味がある。それより前は空文字を返す（何とも一致しない）。
    pub fn sas(&self, offer: &Offer, p256: &[u8]) -> String {
        self.sas_for(Purpose::Pairing, offer, p256)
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

    // ---- 復旧断片の預かりと、バックアップの写し（登録済みの端末が、ふだんの問い合わせのついでに行う） ----

    /// この端末宛ての復旧断片の預け入れを尋ねる。
    ///
    /// 端末側の決まり:
    /// - `designated` が偽なら、このパソコンから預かっていた断片を捨てる。
    /// - `pending` があれば、その断片を端末の鍵で封印して保存し（パソコンの識別子・Vault の識別子・
    ///   世代も一緒に覚える）、保存できてから [`PhoneLink::deposit_ack`] を呼ぶ。同じパソコンの
    ///   前の世代の断片は、新しい世代で置き換える（古いものは残さない）。持っている世代と同じか
    ///   古い `pending` は、保存し直さずに受け取りの返事だけを返す。
    pub async fn deposit(&self) -> Result<DepositState, LinkError> {
        match self.call(Req::Deposit).await? {
            Resp::Deposit(state) => Ok(state),
            _ => Err(LinkError::Protocol),
        }
    }

    /// `generation` の預け入れを保存した。真なら、パソコンは手元の写しを消した。
    /// 偽なら、その間に預け直されている（もう一度 [`PhoneLink::deposit`] で尋ねる）。
    pub async fn deposit_ack(&self, generation: u64) -> Result<bool, LinkError> {
        match self.call(Req::DepositAck { generation }).await? {
            Resp::DepositAcked(ok) => Ok(ok),
            _ => Err(LinkError::Protocol),
        }
    }

    /// パソコンが持っている、いちばん新しいバックアップの大きさとハッシュ。
    pub async fn backup_head(&self) -> Result<Option<BackupHead>, LinkError> {
        match self.call(Req::BackupHead).await? {
            Resp::BackupHead(head) => Ok(head),
            _ => Err(LinkError::Protocol),
        }
    }

    /// いちばん新しいバックアップを受け取る。`have` は、端末が持っているバックアップのハッシュ
    /// （なければ None）。同じなら、中身は受け取らない。
    ///
    /// 中身は [`CHUNK_BYTES`] ずつ受け取り、全体の SHA-256 が最初に聞いた値と合うことを確かめる。
    /// 受け取っている途中でバックアップが新しくなったら、最初から取り直す。
    pub async fn fetch_backup(&self, have: Option<&[u8]>) -> Result<BackupFetch, LinkError> {
        for _ in 0..3 {
            let Some(head) = self.backup_head().await? else { return Ok(BackupFetch::Nothing) };
            let hash = <[u8; 32]>::try_from(head.hash.as_slice()).map_err(|_| LinkError::Protocol)?;
            if have.is_some_and(|have| have == hash) {
                return Ok(BackupFetch::Unchanged);
            }
            if head.len == 0 || head.len > MAX_BACKUP_BYTES {
                return Err(LinkError::Protocol);
            }
            let mut bytes = Vec::with_capacity(head.len as usize);
            let mut stale = false;
            while (bytes.len() as u64) < head.len {
                match self.call(Req::BackupChunk { hash: hash.to_vec(), offset: bytes.len() as u64 }).await {
                    Ok(Resp::BackupChunk(chunk)) if !chunk.is_empty() && chunk.len() <= CHUNK_BYTES && bytes.len() as u64 + chunk.len() as u64 <= head.len => {
                        bytes.extend_from_slice(&chunk)
                    }
                    Err(LinkError::Refused(Refusal::Stale)) => {
                        stale = true;
                        break;
                    }
                    Ok(_) => return Err(LinkError::Protocol),
                    Err(e) => return Err(e),
                }
            }
            if stale {
                continue;
            }
            if wire::backup_hash(&bytes) != hash {
                return Err(LinkError::Protocol);
            }
            return Ok(BackupFetch::New { vault_id: head.vault_id, hash, bytes });
        }
        Err(LinkError::Unreachable)
    }

    // ---- スマートフォンから、新しいパソコンへの復旧 ----

    /// 「スマートフォンから復旧」に参加する。`offer` は、新しいパソコンの QR
    /// （[`Offer::parse_restore`] で読んだもの）。確かめることは [`PhoneLink::pair`] と同じ。
    pub async fn restore_join(&self, offer: &Offer, name: &str, p256: &[u8]) -> Result<(), LinkError> {
        self.join(Purpose::Restore, offer, name, p256).await
    }

    /// 復旧の 6 桁の確認コード。新しいパソコンの画面のものと一致することを、利用者が確かめる。
    /// [`PhoneLink::restore_join`] が成功した後にだけ意味がある。それより前は空文字を返す。
    pub fn restore_sas(&self, offer: &Offer, p256: &[u8]) -> String {
        self.sas_for(Purpose::Restore, offer, p256)
    }

    /// 復旧断片とバックアップを、新しいパソコンへ送る。
    ///
    /// 呼んでよいのは、利用者が 6 桁の一致を確かめて端末で「送る」を選び、本人確認（生体認証）を
    /// 通した後だけ。送る相手は、[`PhoneLink::restore_join`] で確かめた相手に限られる。
    pub async fn restore_send(&self, vault_id: &str, shares: &[&str], backup: &[u8]) -> Result<RestoreState, LinkError> {
        if self.nonces_slot().is_none_or(|(decided_for, ..)| decided_for != Purpose::Restore) {
            return Err(LinkError::NoPairing);
        }
        let begin = Req::RestoreBegin {
            vault_id: vault_id.to_owned(),
            shares: shares.iter().map(|s| SecretText::new(s)).collect(),
            backup_len: backup.len() as u64,
            backup_hash: wire::backup_hash(backup).to_vec(),
        };
        let Resp::Restore(mut state) = self.call(begin).await? else { return Err(LinkError::Protocol) };
        for (n, chunk) in backup.chunks(CHUNK_BYTES).enumerate() {
            let req = Req::RestoreChunk { offset: (n * CHUNK_BYTES) as u64, bytes: chunk.to_vec() };
            let Resp::Restore(next) = self.call(req).await? else { return Err(LinkError::Protocol) };
            state = next;
        }
        Ok(state)
    }

    /// 復旧の進み具合。[`RestoreState::Done`] になったら、新しいパソコンはこの端末を登録済み
    /// （端末は、このパソコンの接続先を保存して、以後の問い合わせ先にする）。
    pub async fn restore_status(&self) -> Result<RestoreState, LinkError> {
        match self.call(Req::RestoreStatus).await? {
            Resp::Restore(state) => Ok(state),
            _ => Err(LinkError::Protocol),
        }
    }

    pub async fn close(self) {
        self.endpoint.close().await;
    }
}
