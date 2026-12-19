use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{EndpointAddr, SecretKey};
use rand_core::{OsRng, RngCore};
use signed_approval::{valid_public_key, DeviceRec, Gate};

use zeroize::Zeroizing;

use crate::outbox::Outbox;
use crate::wire::{
    self, decode, encode, BackupHead, DepositState, PairState, Refusal, Req, Resp, RestoreState, SecretText, WireView, ALPN, CHUNK_BYTES,
    MAX_BACKUP_BYTES, MAX_MESSAGE_BYTES, MAX_SHARES, MAX_SHARE_CHARS, NONCE_LEN,
};
use crate::{endpoint_builder, now_ms, Connectivity, LinkError};

const PAIRING_TTL_MS: u64 = 5 * 60_000;
/// 復旧の材料を受け取り終えてから、パソコンが復元を終えるまで待てる時間
/// （クラウドのアカウントへのサインインが要ることがある）。
const RESTORE_RECEIVED_TTL_MS: u64 = 30 * 60_000;
/// 秘密を間違えられる回数（接続元ごと）。超えた接続元は、このペアリングに参加できない。
const MAX_SECRET_FAILURES: u32 = 5;
/// 失敗を数えておく接続元の数の上限（記録が際限なく増えないように）。
const MAX_TRACKED_REMOTES: usize = 256;
/// 1 つの要求を読み終えるまでの上限。送りかけのまま止まる相手に、接続を持たせ続けない。
const STREAM_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// 承認の待ち合わせ。端末名簿は [`Host`] が持つものを参照する。
pub type ApprovalGate = Gate<Box<dyn Fn() -> Vec<DeviceRec> + Send + Sync>>;

/// 登録した端末と、その通信路の識別子（Iroh の接続鍵）。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LinkedDevice {
    pub rec: DeviceRec,
    pub iroh_id: [u8; 32],
}

struct Joined {
    remote: [u8; 32],
    name: String,
    p256: Vec<u8>,
    /// 端末の乱数。参加のときに 1 度だけ決まり、後から変えられない。
    nonce: [u8; NONCE_LEN],
}

/// 申し出（QR）から始まる 1 回のやり取り。ペアリングと「スマートフォンから復旧」の両方で使う。
struct Pairing {
    secret: [u8; 16],
    /// Mac の乱数。申し出には約束（ハッシュ）だけを入れ、端末が参加した後で明かす。
    nonce: [u8; NONCE_LEN],
    expires_at: u64,
    /// 秘密を間違えた回数。接続元ごとに数える（全体で数えると、Mac の識別子を知っているだけの
    /// 他人が、わざと間違えて利用者のペアリングを止められる）。
    failures: HashMap<[u8; 32], u32>,
    joined: Option<Joined>,
    outcome: Option<PairState>,
}

impl Pairing {
    fn start() -> Self {
        let (mut secret, mut nonce) = ([0u8; 16], [0u8; NONCE_LEN]);
        OsRng.fill_bytes(&mut secret);
        OsRng.fill_bytes(&mut nonce);
        Self { secret, nonce, expires_at: now_ms() + PAIRING_TTL_MS, failures: HashMap::new(), joined: None, outcome: None }
    }

    /// 申し出に入れるもの。乱数そのものではなく、約束（ハッシュ）を入れる。
    fn offer(&self, addr: &EndpointAddr) -> wire::Offer {
        wire::Offer { addr: wire::encode(addr), secret: self.secret.to_vec(), commit: wire::commitment(&self.nonce).to_vec() }
    }

    /// 参加の申し込みを確かめる。期限は呼び出し側が先に確かめる。
    fn join(&mut self, remote: [u8; 32], secret: &[u8], name: &str, p256: Vec<u8>, nonce: &[u8]) -> Resp {
        // 間違いを重ねた接続元は、正しい秘密を出しても受けない。ほかの接続元には影響しない。
        if self.failures.get(&remote).is_some_and(|n| *n >= MAX_SECRET_FAILURES) {
            return Resp::Refused(Refusal::NoSession);
        }
        // 定数時間で比べる。
        if !wire::ct_eq(secret, &self.secret) {
            if self.failures.len() < MAX_TRACKED_REMOTES || self.failures.contains_key(&remote) {
                *self.failures.entry(remote).or_insert(0) += 1;
            }
            return Resp::Refused(Refusal::BadSecret);
        }
        let Ok(nonce) = <[u8; NONCE_LEN]>::try_from(nonce) else { return Resp::Refused(Refusal::BadRequest) };
        if !valid_public_key(&p256) {
            return Resp::Refused(Refusal::BadRequest);
        }
        match &self.joined {
            // 同じ端末の同じ内容の再送は受ける。別の端末が先に参加していたら受けない。
            // 鍵や乱数を変えた送り直しも受けない（Mac の乱数を知った後で、材料を選び直せないように）。
            Some(j) if j.remote == remote && j.p256 == p256 && j.nonce == nonce => return Resp::Joined { nonce: self.nonce.to_vec() },
            Some(_) => return Resp::Refused(Refusal::NoSession),
            None => {}
        }
        let name: String = name.chars().filter(|c| !c.is_control()).take(64).collect();
        self.joined = Some(Joined { remote, name, p256, nonce });
        // 端末の鍵と乱数が決まったので、Mac の乱数を明かす。
        Resp::Joined { nonce: self.nonce.to_vec() }
    }

    fn sas_input<'a>(&'a self, mac_id: &'a [u8; 32], commit: &'a [u8; 32], j: &'a Joined) -> wire::SasInput<'a> {
        wire::SasInput { mac_id, phone_id: &j.remote, p256: &j.p256, secret: &self.secret, commit, nonce_mac: &self.nonce, nonce_phone: &j.nonce }
    }
}

/// 端末から受け取っている途中の、復旧の材料。
struct Incoming {
    vault_id: String,
    shares: Vec<SecretText>,
    len: u64,
    hash: [u8; 32],
    backup: Vec<u8>,
    complete: bool,
}

/// 「スマートフォンから復旧」のやり取り。このパソコンが受け取る側。
struct Restore {
    session: Pairing,
    incoming: Option<Incoming>,
    /// 復元が済んだ（真）か、取りやめた（偽）か。
    done: Option<bool>,
}

/// 端末に渡す、いちばん新しいバックアップ。
struct Backup {
    vault_id: String,
    hash: [u8; 32],
    bytes: Vec<u8>,
}

#[derive(Default)]
struct State {
    devices: Vec<LinkedDevice>,
    pairing: Option<Pairing>,
    restore: Option<Restore>,
    outbox: Option<Arc<Outbox>>,
    backup: Option<Arc<Backup>>,
}

/// 「スマートフォンから復旧」の画面に出すもの。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RestoreView {
    pub phone_name: Option<String>,
    /// 端末が参加したら 6 桁の確認コード。端末の画面のものと一致することを、利用者が端末で確かめる。
    pub sas: Option<String>,
    /// 端末から、復旧の材料を全部受け取った。
    pub received: bool,
}

/// 端末から受け取った、復旧の材料。
pub struct RestorePayload {
    pub vault_id: String,
    pub shares: Vec<Zeroizing<String>>,
    /// 暗号化済みのバックアップ（`vault_core::backup` の形式）。
    pub backup: Vec<u8>,
}

/// ペアリング中の画面に出すもの。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingView {
    /// 端末の自己申告の名前。信用しない（確認コードの照合で本人確認する）。
    pub phone_name: Option<String>,
    /// 端末が参加したら 6 桁の確認コード。
    pub sas: Option<String>,
}

type OnChange = Box<dyn Fn(&[LinkedDevice]) + Send + Sync>;

struct Shared {
    state: Arc<Mutex<State>>,
    gate: ApprovalGate,
    on_change: OnChange,
    mac_id: [u8; 32],
}

impl Shared {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn device_for(&self, remote: &[u8; 32]) -> Option<DeviceRec> {
        self.lock().devices.iter().find(|d| &d.iroh_id == remote && d.rec.revoked_at.is_none()).map(|d| d.rec.clone())
    }

    fn handle(&self, remote: [u8; 32], req: Req) -> Resp {
        match req {
            Req::Pair { secret, name, p256, nonce } => self.pair(remote, &secret, &name, p256, &nonce),
            Req::PairStatus => {
                let st = self.lock();
                if let Some(j) = st.pairing.as_ref().and_then(|p| p.joined.as_ref().map(|j| (p, j))) {
                    if j.1.remote == remote {
                        return Resp::Pair(j.0.outcome.unwrap_or(PairState::Waiting));
                    }
                }
                let enrolled = st.devices.iter().any(|d| d.iroh_id == remote && d.rec.revoked_at.is_none());
                Resp::Pair(if enrolled { PairState::Confirmed } else { PairState::None })
            }
            Req::List => {
                if self.device_for(&remote).is_none() {
                    return Resp::Refused(Refusal::NotPaired);
                }
                let views = self.gate.list().iter().filter_map(|v| serde_json::to_string(&WireView::from(v)).ok()).collect();
                Resp::Pending(views)
            }
            Req::Submit { request_id, signature } => match self.device_for(&remote) {
                None => Resp::Refused(Refusal::NotPaired),
                Some(dev) => Resp::Submitted(wire::submit_code(self.gate.submit(&request_id, &dev.id, &signature))),
            },
            Req::Deny { request_id } => match self.device_for(&remote) {
                None => Resp::Refused(Refusal::NotPaired),
                Some(_) => Resp::Denied(self.gate.deny(&request_id)),
            },
            Req::Deposit => match self.device_for(&remote) {
                None => Resp::Refused(Refusal::NotPaired),
                Some(dev) => Resp::Deposit(match self.outbox() {
                    Some(outbox) => outbox.pending_for(&dev.id),
                    None => DepositState { designated: false, generation: 0, pending: None },
                }),
            },
            Req::DepositAck { generation } => match self.device_for(&remote) {
                None => Resp::Refused(Refusal::NotPaired),
                Some(dev) => Resp::DepositAcked(self.outbox().is_some_and(|outbox| outbox.acknowledge(&dev.id, generation))),
            },
            Req::BackupHead => match self.backup_for(&remote) {
                Err(refusal) => Resp::Refused(refusal),
                Ok(backup) => Resp::BackupHead(backup.map(|b| BackupHead { vault_id: b.vault_id.clone(), hash: b.hash.to_vec(), len: b.bytes.len() as u64 })),
            },
            Req::BackupChunk { hash, offset } => match self.backup_for(&remote) {
                Err(refusal) => Resp::Refused(refusal),
                // 端末が見た版と違う（途中で新しくなった・なくなった）。
                Ok(None) => Resp::Refused(Refusal::Stale),
                Ok(Some(b)) if b.hash[..] != hash[..] => Resp::Refused(Refusal::Stale),
                Ok(Some(b)) => {
                    let start = usize::try_from(offset).unwrap_or(usize::MAX).min(b.bytes.len());
                    let end = start.saturating_add(CHUNK_BYTES).min(b.bytes.len());
                    Resp::BackupChunk(b.bytes[start..end].to_vec())
                }
            },
            Req::RestoreJoin { secret, name, p256, nonce } => {
                let mut st = self.lock();
                let Some(r) = st.restore.as_mut().filter(|r| r.done.is_none()) else { return Resp::Refused(Refusal::NoSession) };
                if now_ms() > r.session.expires_at {
                    st.restore = None;
                    return Resp::Refused(Refusal::NoSession);
                }
                r.session.join(remote, &secret, &name, p256, &nonce)
            }
            Req::RestoreBegin { vault_id, shares, backup_len, backup_hash } => self.restore_begin(remote, vault_id, shares, backup_len, &backup_hash),
            Req::RestoreChunk { offset, bytes } => self.restore_chunk(remote, offset, &bytes),
            Req::RestoreStatus => Resp::Restore(self.restore_state(&remote)),
        }
    }

    fn outbox(&self) -> Option<Arc<Outbox>> {
        self.lock().outbox.clone()
    }

    /// バックアップを渡してよい相手なら、いまのバックアップ。登録済みで、復旧断片を預かる端末だけ。
    /// 登録済みでも、預かる端末でなければ「ない」と答える。
    fn backup_for(&self, remote: &[u8; 32]) -> Result<Option<Arc<Backup>>, Refusal> {
        let dev = self.device_for(remote).ok_or(Refusal::NotPaired)?;
        let st = self.lock();
        let designated = st.outbox.as_ref().and_then(|o| o.designated()).is_some_and(|id| id == dev.id);
        Ok(if designated { st.backup.clone() } else { None })
    }

    /// 復旧のやり取りのうち、この接続元が参加しているもの。期限切れは捨てる。
    fn restore_of<'a>(st: &'a mut State, remote: &[u8; 32]) -> Option<&'a mut Restore> {
        if st.restore.as_ref().is_some_and(|r| r.done.is_none() && now_ms() > r.session.expires_at) {
            st.restore = None;
        }
        st.restore.as_mut().filter(|r| r.session.joined.as_ref().is_some_and(|j| &j.remote == remote))
    }

    fn restore_state(&self, remote: &[u8; 32]) -> RestoreState {
        let mut st = self.lock();
        match Self::restore_of(&mut st, remote) {
            None => RestoreState::None,
            Some(Restore { done: Some(true), .. }) => RestoreState::Done,
            Some(Restore { done: Some(false), .. }) => RestoreState::Failed,
            Some(Restore { incoming: None, .. }) => RestoreState::Waiting,
            Some(Restore { incoming: Some(i), .. }) if i.complete => RestoreState::Received,
            Some(_) => RestoreState::Receiving,
        }
    }

    fn restore_begin(&self, remote: [u8; 32], vault_id: String, shares: Vec<SecretText>, len: u64, hash: &[u8]) -> Resp {
        let mut st = self.lock();
        let Some(r) = Self::restore_of(&mut st, &remote).filter(|r| r.done.is_none()) else { return Resp::Refused(Refusal::NoSession) };
        let Ok(hash) = <[u8; 32]>::try_from(hash) else { return Resp::Refused(Refusal::BadRequest) };
        let id_ok = !vault_id.is_empty() && vault_id.len() <= 64 && vault_id.bytes().all(|b| b.is_ascii_alphanumeric());
        let shares_ok = !shares.is_empty() && shares.len() <= MAX_SHARES && shares.iter().all(|s| !s.as_str().is_empty() && s.as_str().len() <= MAX_SHARE_CHARS);
        if !id_ok || !shares_ok || len == 0 || len > MAX_BACKUP_BYTES {
            return Resp::Refused(Refusal::BadRequest);
        }
        // 送り直しは、最初から受け取り直す。
        r.incoming = Some(Incoming { vault_id, shares, len, hash, backup: Vec::new(), complete: false });
        r.session.expires_at = now_ms() + PAIRING_TTL_MS;
        Resp::Restore(RestoreState::Receiving)
    }

    fn restore_chunk(&self, remote: [u8; 32], offset: u64, bytes: &[u8]) -> Resp {
        let mut st = self.lock();
        let Some(r) = Self::restore_of(&mut st, &remote).filter(|r| r.done.is_none()) else { return Resp::Refused(Refusal::NoSession) };
        let Some(i) = r.incoming.as_mut() else { return Resp::Refused(Refusal::BadRequest) };
        if bytes.is_empty() || bytes.len() > CHUNK_BYTES {
            return Resp::Refused(Refusal::BadRequest);
        }
        let have = i.backup.len() as u64;
        let end = offset.saturating_add(bytes.len() as u64);
        // 応答が届かずに送り直された、直前と同じ断片は、受け取り済みとして答える。
        if end == have && i.backup[offset as usize..] == *bytes {
            return Resp::Restore(if i.complete { RestoreState::Received } else { RestoreState::Receiving });
        }
        if i.complete || offset != have || end > i.len {
            return Resp::Refused(Refusal::BadRequest);
        }
        i.backup.extend_from_slice(bytes);
        if end < i.len {
            r.session.expires_at = now_ms() + PAIRING_TTL_MS;
            return Resp::Restore(RestoreState::Receiving);
        }
        // 全部そろった。端末が最初に言ったハッシュと合わなければ、受け取らなかったことにする。
        if !wire::ct_eq(&wire::backup_hash(&i.backup), &i.hash) {
            r.incoming = None;
            return Resp::Refused(Refusal::BadRequest);
        }
        i.complete = true;
        r.session.expires_at = now_ms() + RESTORE_RECEIVED_TTL_MS;
        Resp::Restore(RestoreState::Received)
    }

    fn pair(&self, remote: [u8; 32], secret: &[u8], name: &str, p256: Vec<u8>, nonce: &[u8]) -> Resp {
        let mut st = self.lock();
        let now = now_ms();
        let Some(p) = st.pairing.as_mut() else { return Resp::Refused(Refusal::NoSession) };
        if now > p.expires_at {
            st.pairing = None;
            return Resp::Refused(Refusal::NoSession);
        }
        p.join(remote, secret, name, p256, nonce)
    }
}

struct Handler(Arc<Shared>);

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("nohack approval handler")
    }
}

impl ProtocolHandler for Handler {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        // 相手の識別子は、接続の確立時に検証された鍵から取る。
        let remote = *connection.remote_id().as_bytes();
        while let Ok((mut send, mut recv)) = connection.accept_bi().await {
            let Ok(Ok(bytes)) = tokio::time::timeout(STREAM_READ_TIMEOUT, recv.read_to_end(MAX_MESSAGE_BYTES)).await else { break };
            let shared = Arc::clone(&self.0);
            let bytes = Zeroizing::new(bytes);
            let resp = tokio::task::spawn_blocking(move || match decode::<Req>(&bytes) {
                Some(req) => shared.handle(remote, req),
                None => Resp::Refused(Refusal::BadRequest),
            })
            .await
            .unwrap_or(Resp::Refused(Refusal::BadRequest));
            // 応答には復旧断片が入ることがあるので、送ったら消す。
            let reply = Zeroizing::new(encode(&resp));
            drop(resp);
            if send.write_all(&reply).await.is_err() || send.finish().is_err() {
                break;
            }
        }
        Ok(())
    }
}

/// Mac 側。端末の名簿・ペアリング・承認の待ち合わせを持ち、端末からの接続に応じる。
pub struct Host {
    router: Router,
    shared: Arc<Shared>,
}

impl Host {
    /// `identity_seed` は Mac 側の接続鍵（保存して使い回す）。`devices` は保存済みの名簿。
    /// 名簿が変わるたびに `on_change` を呼ぶので、そこで保存する。
    pub async fn spawn(
        identity_seed: &[u8; 32],
        connectivity: Connectivity,
        devices: Vec<LinkedDevice>,
        on_change: impl Fn(&[LinkedDevice]) + Send + Sync + 'static,
    ) -> Result<Self, LinkError> {
        let secret = SecretKey::from_bytes(identity_seed);
        let endpoint = endpoint_builder(connectivity).secret_key(secret).bind().await.map_err(|e| LinkError::Bind(e.to_string()))?;
        let state = Arc::new(Mutex::new(State { devices, ..State::default() }));
        let for_gate = Arc::clone(&state);
        let gate: ApprovalGate = Gate::new(Box::new(move || {
            for_gate.lock().unwrap_or_else(|e| e.into_inner()).devices.iter().map(|d| d.rec.clone()).collect()
        }));
        let mac_id = *endpoint.id().as_bytes();
        let shared = Arc::new(Shared { state, gate, on_change: Box::new(on_change), mac_id });
        let router = Router::builder(endpoint).accept(ALPN, Handler(Arc::clone(&shared))).spawn();
        Ok(Self { router, shared })
    }

    pub fn id(&self) -> [u8; 32] {
        self.shared.mac_id
    }
    pub fn addr(&self) -> EndpointAddr {
        self.router.endpoint().addr()
    }
    /// 承認の要求を出して待つ側（AI の使用や管理操作）が使う。
    pub fn gate(&self) -> &ApprovalGate {
        &self.shared.gate
    }
    /// 有効な端末が 1 台でもあれば真。以後、敏感な操作は署名を要する。
    pub fn strict(&self) -> bool {
        self.shared.gate.strict()
    }
    pub fn devices(&self) -> Vec<LinkedDevice> {
        self.shared.lock().devices.clone()
    }

    /// ペアリングを始める。QR に入れるコードを返す。前のペアリングは破棄する。
    pub fn start_pairing(&self) -> String {
        let pairing = Pairing::start();
        let code = pairing.offer(&self.addr()).to_code();
        self.shared.lock().pairing = Some(pairing);
        code
    }

    pub fn pairing_view(&self) -> Option<PairingView> {
        let st = self.shared.lock();
        // 確認済み・拒否済みのペアリングは、もう画面に出さない。
        let p = st.pairing.as_ref().filter(|p| now_ms() <= p.expires_at && p.outcome.is_none())?;
        Some(match &p.joined {
            None => PairingView { phone_name: None, sas: None },
            Some(j) => PairingView {
                phone_name: Some(j.name.clone()),
                sas: Some(wire::sas(&p.sas_input(&self.shared.mac_id, &wire::commitment(&p.nonce), j))),
            },
        })
    }

    /// 利用者が確認コードの一致を確かめて承認したとき。端末を名簿に入れる。
    /// 2 台目以降の端末では、呼び出し側が先に既存の端末の署名を要求すること（`device.enroll`）。
    pub fn confirm_pairing(&self) -> Result<DeviceRec, LinkError> {
        let mut st = self.shared.lock();
        let p = st.pairing.as_mut().filter(|p| now_ms() <= p.expires_at).ok_or(LinkError::NoPairing)?;
        let j = p.joined.as_ref().ok_or(LinkError::NoPairing)?;
        let (remote, name, p256) = (j.remote, j.name.clone(), j.p256.clone());
        p.outcome = Some(PairState::Confirmed);
        self.enroll(st, remote, name, p256)
    }

    /// 端末を名簿に入れて保存する。
    fn enroll(&self, mut st: MutexGuard<'_, State>, remote: [u8; 32], name: String, p256: Vec<u8>) -> Result<DeviceRec, LinkError> {
        if st.devices.iter().any(|d| d.iroh_id == remote && d.rec.revoked_at.is_none()) {
            return Err(LinkError::AlreadyPaired);
        }
        let mut id = [0u8; 8];
        OsRng.fill_bytes(&mut id);
        let rec = DeviceRec { id: hex::encode(id), name, public_key: p256, enrolled_at: now_ms(), revoked_at: None };
        st.devices.push(LinkedDevice { rec: rec.clone(), iroh_id: remote });
        let snapshot = st.devices.clone();
        drop(st);
        (self.shared.on_change)(&snapshot);
        Ok(rec)
    }

    /// 端末へ渡す復旧断片の預かり箱をつなぐ。つなぐまでは、端末に「預け入れはない」と答える。
    pub fn attach_outbox(&self, outbox: Arc<Outbox>) {
        self.shared.lock().outbox = Some(outbox);
    }

    pub fn outbox(&self) -> Option<Arc<Outbox>> {
        self.shared.outbox()
    }

    /// 端末に渡すバックアップ（暗号化済みのバイト列）を差し替える。None なら渡すものはない。
    /// 取りに来られるのは、復旧断片を預かる端末だけ。
    pub fn set_backup(&self, backup: Option<(String, Vec<u8>)>) {
        let backup = backup.map(|(vault_id, bytes)| Arc::new(Backup { vault_id, hash: wire::backup_hash(&bytes), bytes }));
        self.shared.lock().backup = backup;
    }

    /// 「スマートフォンから復旧」を始める。QR に入れるコードを返す。前のやり取りは破棄する。
    ///
    /// Vault のない新しいパソコンで使う。端末は、利用者が端末で 6 桁の一致を確かめた後に、
    /// 復旧断片とバックアップを送ってくる。
    pub fn start_restore(&self) -> String {
        let session = Pairing::start();
        let code = session.offer(&self.addr()).to_restore_code();
        self.shared.lock().restore = Some(Restore { session, incoming: None, done: None });
        code
    }

    pub fn restore_view(&self) -> Option<RestoreView> {
        let st = self.shared.lock();
        let r = st.restore.as_ref().filter(|r| r.done.is_none() && now_ms() <= r.session.expires_at)?;
        Some(RestoreView {
            phone_name: r.session.joined.as_ref().map(|j| j.name.clone()),
            sas: r.session.joined.as_ref().map(|j| wire::restore_sas(&r.session.sas_input(&self.shared.mac_id, &wire::commitment(&r.session.nonce), j))),
            received: r.incoming.as_ref().is_some_and(|i| i.complete),
        })
    }

    /// 受け取った復旧の材料の写し。全部そろうまでは None。やり取りは続いたまま
    /// （復元に失敗しても、やり直せる）。終わったら [`Host::finish_restore`] を呼ぶ。
    pub fn restore_payload(&self) -> Option<RestorePayload> {
        let st = self.shared.lock();
        let r = st.restore.as_ref().filter(|r| r.done.is_none() && now_ms() <= r.session.expires_at)?;
        let i = r.incoming.as_ref().filter(|i| i.complete)?;
        Some(RestorePayload {
            vault_id: i.vault_id.clone(),
            shares: i.shares.iter().map(|s| Zeroizing::new(s.as_str().to_owned())).collect(),
            backup: i.backup.clone(),
        })
    }

    /// 復元が済んだ。受け取った材料を捨て、送ってきた端末を名簿に入れる（改めてペアリングしなくてよい）。
    pub fn finish_restore(&self) -> Result<DeviceRec, LinkError> {
        let mut st = self.shared.lock();
        let r = st.restore.as_mut().filter(|r| r.done.is_none()).ok_or(LinkError::NoPairing)?;
        let j = r.session.joined.as_ref().ok_or(LinkError::NoPairing)?;
        let (remote, name, p256) = (j.remote, j.name.clone(), j.p256.clone());
        r.incoming = None;
        r.done = Some(true);
        self.enroll(st, remote, name, p256)
    }

    /// 復旧を取りやめる。受け取った材料を捨てる。端末にも伝わる。
    pub fn cancel_restore(&self) {
        if let Some(r) = self.shared.lock().restore.as_mut().filter(|r| r.done.is_none()) {
            r.incoming = None;
            r.done = Some(false);
        }
    }

    pub fn reject_pairing(&self) {
        if let Some(p) = self.shared.lock().pairing.as_mut() {
            p.outcome = Some(PairState::Rejected);
        }
    }

    /// 端末を失効する。以後その端末の接続は拒否され、署名済みで未使用の承認も無効になる。
    pub fn revoke(&self, device_id: &str) -> bool {
        let mut st = self.shared.lock();
        let Some(d) = st.devices.iter_mut().find(|d| d.rec.id == device_id && d.rec.revoked_at.is_none()) else { return false };
        d.rec.revoked_at = Some(now_ms());
        let snapshot = st.devices.clone();
        drop(st);
        (self.shared.on_change)(&snapshot);
        true
    }

    pub async fn shutdown(self) {
        let _ = self.router.shutdown().await;
    }
}
