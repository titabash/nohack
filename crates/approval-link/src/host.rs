use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use iroh::endpoint::Connection;
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
use iroh::{EndpointAddr, SecretKey};
use rand_core::{OsRng, RngCore};
use signed_approval::{valid_public_key, DeviceRec, Gate};

use crate::wire::{self, decode, encode, PairState, Refusal, Req, Resp, WireView, ALPN, MAX_MESSAGE_BYTES, NONCE_LEN};
use crate::{endpoint_builder, now_ms, Connectivity, LinkError};

const PAIRING_TTL_MS: u64 = 5 * 60_000;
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

#[derive(Default)]
struct State {
    devices: Vec<LinkedDevice>,
    pairing: Option<Pairing>,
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
        }
    }

    fn pair(&self, remote: [u8; 32], secret: &[u8], name: &str, p256: Vec<u8>, nonce: &[u8]) -> Resp {
        let mut st = self.lock();
        let now = now_ms();
        let Some(p) = st.pairing.as_mut() else { return Resp::Refused(Refusal::NoSession) };
        if now > p.expires_at {
            st.pairing = None;
            return Resp::Refused(Refusal::NoSession);
        }
        // 間違いを重ねた接続元は、正しい秘密を出しても受けない。ほかの接続元には影響しない。
        if p.failures.get(&remote).is_some_and(|n| *n >= MAX_SECRET_FAILURES) {
            return Resp::Refused(Refusal::NoSession);
        }
        // 定数時間で比べる。
        if !wire::ct_eq(secret, &p.secret) {
            if p.failures.len() < MAX_TRACKED_REMOTES || p.failures.contains_key(&remote) {
                *p.failures.entry(remote).or_insert(0) += 1;
            }
            return Resp::Refused(Refusal::BadSecret);
        }
        let Ok(nonce) = <[u8; NONCE_LEN]>::try_from(nonce) else { return Resp::Refused(Refusal::BadRequest) };
        if !valid_public_key(&p256) {
            return Resp::Refused(Refusal::BadRequest);
        }
        match &p.joined {
            // 同じ端末の同じ内容の再送は受ける。別の端末が先に参加していたら受けない。
            // 鍵や乱数を変えた送り直しも受けない（Mac の乱数を知った後で、材料を選び直せないように）。
            Some(j) if j.remote == remote && j.p256 == p256 && j.nonce == nonce => return Resp::Joined { nonce: p.nonce.to_vec() },
            Some(_) => return Resp::Refused(Refusal::NoSession),
            None => {}
        }
        let name: String = name.chars().filter(|c| !c.is_control()).take(64).collect();
        p.joined = Some(Joined { remote, name, p256, nonce });
        // 端末の鍵と乱数が決まったので、Mac の乱数を明かす。
        Resp::Joined { nonce: p.nonce.to_vec() }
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
            let resp = tokio::task::spawn_blocking(move || match decode::<Req>(&bytes) {
                Some(req) => shared.handle(remote, req),
                None => Resp::Refused(Refusal::BadRequest),
            })
            .await
            .unwrap_or(Resp::Refused(Refusal::BadRequest));
            if send.write_all(&encode(&resp)).await.is_err() || send.finish().is_err() {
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
        let state = Arc::new(Mutex::new(State { devices, pairing: None }));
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
        let (mut secret, mut nonce) = ([0u8; 16], [0u8; NONCE_LEN]);
        OsRng.fill_bytes(&mut secret);
        OsRng.fill_bytes(&mut nonce);
        self.shared.lock().pairing =
            Some(Pairing { secret, nonce, expires_at: now_ms() + PAIRING_TTL_MS, failures: HashMap::new(), joined: None, outcome: None });
        // 申し出に入れるのは、乱数そのものではなく約束（ハッシュ）。
        wire::Offer { addr: wire::encode(&self.addr()), secret: secret.to_vec(), commit: wire::commitment(&nonce).to_vec() }.to_code()
    }

    pub fn pairing_view(&self) -> Option<PairingView> {
        let st = self.shared.lock();
        // 確認済み・拒否済みのペアリングは、もう画面に出さない。
        let p = st.pairing.as_ref().filter(|p| now_ms() <= p.expires_at && p.outcome.is_none())?;
        Some(match &p.joined {
            None => PairingView { phone_name: None, sas: None },
            Some(j) => PairingView {
                phone_name: Some(j.name.clone()),
                sas: Some(wire::sas(&wire::SasInput {
                    mac_id: &self.shared.mac_id,
                    phone_id: &j.remote,
                    p256: &j.p256,
                    secret: &p.secret,
                    commit: &wire::commitment(&p.nonce),
                    nonce_mac: &p.nonce,
                    nonce_phone: &j.nonce,
                })),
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
