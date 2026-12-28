//! 端末間の P2P 通信（Iroh）。
//!
//! `sync-engine` の要求と応答を、QUIC の接続に載せて運ぶだけの層。
//!
//! - 端末の識別子は Iroh の接続鍵（Ed25519）と同じものを使う。接続時に相手の鍵が検証されるので、
//!   「誰からの要求か」は相手の自己申告ではなく、通信路が保証した値になる。
//! - 通信は端末間で暗号化される（QUIC / TLS 1.3）。リレーを経由しても中身は見えない。
//! - 1 つの要求につき双方向ストリームを 1 本使う。
//! - 他の端末から「項目が変わった」（`Request::SyncNotify`）が届いたら、[`P2pNode::wait_for_changes`]
//!   で待っている同期の処理をすぐ起こす。知らせには中身がなく、取り込みはいつもの手順で行う。
//!
//! 未監査。接続の再利用、再接続、バックグラウンド動作、自前のリレーは未対応。

pub mod share;

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use iroh::endpoint::{presets, Connection};
use iroh::protocol::{AcceptError, ProtocolHandler, Router};
pub use iroh::EndpointAddr;
use iroh::{Endpoint, PublicKey, SecretKey};
use sync_engine::{
    decode, encode, DeviceId, GuardedDecrypt, HardwareKeyProvider, Network, Node, OsRng, Refusal, Request, Response,
    SyncError,
};

/// プロトコルの識別子。互換性のない変更をしたら番号を上げる。
const ALPN: &[u8] = b"nohack/sync/1";
/// 1 メッセージの上限。`sync-engine` は、同期の応答がこれを超えないように分けて返す。
const MAX_MESSAGE_BYTES: usize = sync_engine::MAX_MESSAGE_BYTES;
const CALL_TIMEOUT: Duration = Duration::from_secs(20);
/// 復号シェアの依頼の待ち時間。相手の端末で利用者が確認する時間を含む。
const DECRYPT_TIMEOUT: Duration = Duration::from_secs(90);
/// 「項目が変わった」の知らせの待ち時間。届かなくても定期の取り込みで追いつくので、長く待たない。
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(5);

/// 続けて届いた知らせを 1 回の取り込みにまとめるために、最初の知らせから待つ時間。
const NOTIFY_COALESCE: Duration = Duration::from_millis(150);
/// 同じ端末の知らせで取り込みを始める間隔の下限。知らせを送り続ける端末がいても、取り込みが
/// 続けて走り続けないようにする（間に届いた知らせは捨てずに、次の回へ回す）。
const NOTIFY_MIN_GAP: Duration = Duration::from_millis(500);

/// 他の端末から届いた「項目が変わった」の知らせ。同じ端末からの知らせは 1 つにまとめる。
#[derive(Default)]
struct Changes {
    state: Mutex<ChangesState>,
    arrived: Condvar,
}

#[derive(Default)]
struct ChangesState {
    from: BTreeSet<DeviceId>,
    /// 端末ごとに、最後にその端末の知らせで待ちを起こした時刻。
    last_wake: BTreeMap<DeviceId, std::time::Instant>,
}

impl ChangesState {
    /// 間隔の下限を過ぎた知らせ。
    fn due(&self, now: std::time::Instant) -> Vec<DeviceId> {
        self.from
            .iter()
            .filter(|d| self.last_wake.get(d).is_none_or(|at| now.duration_since(*at) >= NOTIFY_MIN_GAP))
            .copied()
            .collect()
    }
}

impl Changes {
    fn push(&self, from: DeviceId) {
        self.state.lock().unwrap_or_else(|e| e.into_inner()).from.insert(from);
        self.arrived.notify_all();
    }

    fn wait(&self, timeout: Duration) -> Vec<DeviceId> {
        let deadline = std::time::Instant::now() + timeout;
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let now = std::time::Instant::now();
            if !guard.due(now).is_empty() {
                break;
            }
            if now >= deadline {
                return Vec::new();
            }
            // 間隔の下限で待っている知らせがあれば、その時刻に見直す。
            let next = guard.from.iter().filter_map(|d| guard.last_wake.get(d).map(|at| *at + NOTIFY_MIN_GAP)).min();
            let until = next.map_or(deadline, |n| n.min(deadline));
            guard = self.arrived.wait_timeout(guard, until.saturating_duration_since(now)).unwrap_or_else(|e| e.into_inner()).0;
        }
        // 続けて届く知らせ（複数の項目の保存など）を、少しだけ待ってまとめる。
        drop(guard);
        std::thread::sleep(NOTIFY_COALESCE);
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let now = std::time::Instant::now();
        let due = guard.due(now);
        for d in &due {
            guard.from.remove(d);
            guard.last_wake.insert(*d, now);
        }
        due
    }
}

/// 復号シェアを出す前に、この端末の利用者に確認する手段。
///
/// 依頼は検証済みで届く。確認画面を出し、利用者が認めたら [`GuardedDecrypt::share`] で
/// シェアを作って返す。通信のスレッドとは別のスレッドで呼ばれるので、待ってよい。
pub trait DecryptGuard: Send + Sync + 'static {
    fn decide(&self, pending: GuardedDecrypt) -> Result<Vec<u8>, Refusal>;
}

/// つなぎ方。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Connectivity {
    /// リレーも名前解決も使わない。相手のアドレスを直接指定する（同じ LAN、検証用）。
    DirectOnly,
    /// n0 が公開しているリレーと名前解決を使う（NAT 越え）。
    /// 通信の中身は見えないが、端末の識別子と接続元の情報は n0 のサーバーに伝わる。
    PublicRelays,
}

#[derive(Debug, thiserror::Error)]
pub enum TransportError {
    #[error("failed to start the endpoint: {0}")]
    Bind(String),
    #[error("identity key does not match the node")]
    IdentityMismatch,
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// `Node` を通信のタスクから扱うための条件。
pub trait Provider: HardwareKeyProvider + Send + 'static {}
impl<T: HardwareKeyProvider + Send + 'static> Provider for T {}

struct Handler<P: Provider> {
    node: Arc<Mutex<Node<P>>>,
    guard: Option<Arc<dyn DecryptGuard>>,
    changes: Arc<Changes>,
}

fn respond<P: Provider>(
    node: &Mutex<Node<P>>,
    guard: Option<&Arc<dyn DecryptGuard>>,
    from: &DeviceId,
    request: Request,
) -> Response {
    let mut locked = node.lock().unwrap_or_else(|e| e.into_inner());
    match (request, guard) {
        (Request::Decrypt { record, envelope, purpose }, Some(guard)) if locked.is_guarded() => {
            let pending = locked.prepare_decrypt(from, &record, &envelope, purpose, now());
            // 利用者の確認を待つ間は、端末の状態を握らない。
            drop(locked);
            match pending.and_then(|pending| guard.decide(pending)) {
                Ok(share) => Response::DecryptionShare(share),
                Err(refusal) => Response::Refused(refusal),
            }
        }
        (request, _) => locked.handle(from, request, now(), &mut OsRng),
    }
}

impl<P: Provider> Clone for Handler<P> {
    fn clone(&self) -> Self {
        Self { node: Arc::clone(&self.node), guard: self.guard.clone(), changes: Arc::clone(&self.changes) }
    }
}

impl<P: Provider> std::fmt::Debug for Handler<P> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("nohack sync handler")
    }
}

impl<P: Provider> ProtocolHandler for Handler<P> {
    async fn accept(&self, connection: Connection) -> Result<(), AcceptError> {
        // 相手の識別子は、接続の確立時に検証された鍵から取る。
        let from = DeviceId(*connection.remote_id().as_bytes());
        while let Ok((mut send, mut recv)) = connection.accept_bi().await {
            let Ok(bytes) = recv.read_to_end(MAX_MESSAGE_BYTES).await else { break };
            let node = Arc::clone(&self.node);
            let guard = self.guard.clone();
            let changes = Arc::clone(&self.changes);
            // ハードウェア鍵の操作と利用者の確認は待ちが出るので、通信のスレッドを塞がない。
            let response = tokio::task::spawn_blocking(move || match decode::<Request>(&bytes) {
                Some(request) => {
                    let notice = matches!(request, Request::SyncNotify);
                    let response = respond(&node, guard.as_ref(), &from, request);
                    // 名簿の端末からの知らせだけを渡す（`Node` が名簿を確かめて受け付けたもの）。
                    if notice && response == Response::Accepted {
                        changes.push(from);
                    }
                    response
                }
                None => Response::Refused(Refusal::BadRequest),
            })
            .await
            .unwrap_or(Response::Refused(Refusal::Internal));
            if send.write_all(&encode(&response)).await.is_err() || send.finish().is_err() {
                break;
            }
        }
        Ok(())
    }
}

/// 通信につながった端末 1 台。
pub struct P2pNode<P: Provider> {
    router: Router,
    node: Arc<Mutex<Node<P>>>,
    changes: Arc<Changes>,
}

impl<P: Provider> P2pNode<P> {
    /// 端末を通信につなぐ。`identity_seed` は `Node::with_identity` に渡したものと同じ値。
    pub async fn spawn(node: Node<P>, identity_seed: &[u8; 32], connectivity: Connectivity) -> Result<Self, TransportError> {
        Self::spawn_guarded(node, identity_seed, connectivity, None).await
    }

    /// 復号シェアを出す前に利用者に確認する端末として、通信につなぐ。
    pub async fn spawn_guarded(
        node: Node<P>,
        identity_seed: &[u8; 32],
        connectivity: Connectivity,
        guard: Option<Arc<dyn DecryptGuard>>,
    ) -> Result<Self, TransportError> {
        let secret = SecretKey::from_bytes(identity_seed);
        if secret.public().as_bytes() != &node.device_id().0 {
            return Err(TransportError::IdentityMismatch);
        }
        let builder = match connectivity {
            Connectivity::DirectOnly => Endpoint::builder(presets::Minimal),
            Connectivity::PublicRelays => Endpoint::builder(presets::N0),
        };
        let endpoint = builder.secret_key(secret).bind().await.map_err(|e| TransportError::Bind(e.to_string()))?;
        let node = Arc::new(Mutex::new(node));
        let changes = Arc::new(Changes::default());
        let handler = Handler { node: Arc::clone(&node), guard, changes: Arc::clone(&changes) };
        let router = Router::builder(endpoint).accept(ALPN, handler).spawn();
        Ok(Self { router, node, changes })
    }

    /// 他の端末から「項目が変わった」が届くまで、最大 `timeout` 待つ。知らせてきた端末を返す
    /// （届かなければ空）。非同期ランタイムのスレッドの外から呼ぶこと。
    pub fn wait_for_changes(&self, timeout: Duration) -> Vec<DeviceId> {
        self.changes.wait(timeout)
    }

    /// 他の端末に伝える接続先（識別子と、分かっているアドレス）。
    pub fn addr(&self) -> EndpointAddr {
        self.router.endpoint().addr()
    }

    pub fn device_id(&self) -> DeviceId {
        DeviceId(*self.router.endpoint().id().as_bytes())
    }

    /// 端末の状態。利用者の操作（名簿の承認、許可の設定）や、要求側の処理で使う。
    pub fn node(&self) -> Arc<Mutex<Node<P>>> {
        Arc::clone(&self.node)
    }

    /// この端末から他の端末へ要求を送る手段を作る。`peers` は相手の接続先。
    /// 非同期ランタイムの中から呼ぶこと（外から呼ぶ場合は [`Self::network_on`]）。
    pub fn network(&self, peers: impl IntoIterator<Item = EndpointAddr>) -> IrohNetwork {
        self.network_on(tokio::runtime::Handle::current(), peers)
    }

    pub fn network_on(&self, runtime: tokio::runtime::Handle, peers: impl IntoIterator<Item = EndpointAddr>) -> IrohNetwork {
        IrohNetwork {
            endpoint: self.router.endpoint().clone(),
            peers: peers.into_iter().map(|addr| (DeviceId(*addr.id.as_bytes()), addr)).collect(),
            runtime,
        }
    }

    /// ペアリングで他の端末に渡すコード。端末の識別子、鍵断片の受け取り用の公開鍵、接続先を含む。
    /// 秘密は含まない。改ざんされても、名簿の確認コードの読み合わせで気づける。
    pub fn pairing_code(&self) -> String {
        let node = self.node.lock().unwrap_or_else(|e| e.into_inner());
        let me = node.member(1);
        let code = PairingCode { transport_key: me.transport_key, addr: encode(&self.addr()), guarded: me.guarded };
        format!("{PAIRING_PREFIX}{}", hex::encode(encode(&code)))
    }

    pub async fn shutdown(self) {
        let _ = self.router.shutdown().await;
    }
}

const PAIRING_PREFIX: &str = "nhp1-";

#[derive(serde::Serialize, serde::Deserialize)]
struct PairingCode {
    transport_key: Vec<u8>,
    addr: Vec<u8>,
    #[serde(default)]
    guarded: bool,
}

/// ペアリングのコードから読み取った相手の情報。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PairingInfo {
    pub device: DeviceId,
    pub transport_key: Vec<u8>,
    pub addr: EndpointAddr,
    /// 復号に応じる前に、その端末の利用者の確認を求める端末か（相手の申告）。
    pub guarded: bool,
}

/// ペアリングのコードを読み取る。形式が違えば None。
pub fn parse_pairing_code(text: &str) -> Option<PairingInfo> {
    let bytes = hex::decode(text.trim().strip_prefix(PAIRING_PREFIX)?).ok()?;
    let code: PairingCode = decode(&bytes)?;
    let addr: EndpointAddr = decode(&code.addr)?;
    Some(PairingInfo { device: DeviceId(*addr.id.as_bytes()), transport_key: code.transport_key, addr, guarded: code.guarded })
}

/// 接続先を保存・送信用のバイト列にする。
pub fn addr_to_bytes(addr: &EndpointAddr) -> Vec<u8> {
    encode(addr)
}

pub fn addr_from_bytes(bytes: &[u8]) -> Option<EndpointAddr> {
    decode(bytes)
}

/// 他の端末へ要求を送る。非同期ランタイムのスレッドの外（`spawn_blocking` の中など）から使う。
pub struct IrohNetwork {
    endpoint: Endpoint,
    peers: BTreeMap<DeviceId, EndpointAddr>,
    runtime: tokio::runtime::Handle,
}

impl IrohNetwork {
    async fn exchange(endpoint: &Endpoint, addr: EndpointAddr, request: Vec<u8>) -> Option<Vec<u8>> {
        let connection = endpoint.connect(addr, ALPN).await.ok()?;
        let (mut send, mut recv) = connection.open_bi().await.ok()?;
        send.write_all(&request).await.ok()?;
        send.finish().ok()?;
        let response = recv.read_to_end(MAX_MESSAGE_BYTES).await.ok();
        connection.close(0u32.into(), b"done");
        response
    }
}

impl Network for IrohNetwork {
    fn call(&mut self, to: &DeviceId, request: Request) -> Result<Response, SyncError> {
        let unreachable = || SyncError::Unreachable(to.to_hex());
        let addr = self.peers.get(to).cloned().ok_or_else(unreachable)?;
        // 接続先の識別子が、名簿上の端末と同じであることを確かめる。
        if PublicKey::from_bytes(&to.0).ok() != Some(addr.id) {
            return Err(unreachable());
        }
        let limit = match request {
            Request::Decrypt { .. } => DECRYPT_TIMEOUT,
            Request::SyncNotify => NOTIFY_TIMEOUT,
            _ => CALL_TIMEOUT,
        };
        let bytes = self
            .runtime
            .block_on(async { tokio::time::timeout(limit, Self::exchange(&self.endpoint, addr, encode(&request))).await })
            .ok()
            .flatten()
            .ok_or_else(unreachable)?;
        decode(&bytes).ok_or_else(|| SyncError::Protocol(to.to_hex()))
    }
}

#[cfg(all(test, target_os = "macos"))]
mod tests {
    use super::*;
    use hardware_security::SecureEnclave;
    use policy_engine::Grant;
    use sync_engine::{request_decryption_share, run_dkg, RecordRef, Roster};

    async fn device() -> Option<P2pNode<SecureEnclave>> {
        let Ok(se) = SecureEnclave::new() else {
            eprintln!("Secure Enclave is not available here; skipping");
            return None;
        };
        let seed = SecretKey::generate().to_bytes();
        let node = Node::with_identity(se, &seed, hardware_security::KeyProtection::DeviceOnly).unwrap();
        Some(P2pNode::spawn(node, &seed, Connectivity::DirectOnly).await.unwrap())
    }

    fn record(id: &str) -> RecordRef {
        RecordRef { record_id: id.into(), version: 1, schema: 2 }
    }

    /// 確認画面の代わり。サイトが許したものなら、鍵断片を開いてシェアを返す。
    struct Screen {
        seen: Mutex<Vec<Option<sync_engine::Purpose>>>,
    }

    impl DecryptGuard for Screen {
        fn decide(&self, pending: GuardedDecrypt) -> Result<Vec<u8>, Refusal> {
            self.seen.lock().unwrap().push(pending.purpose.clone());
            if pending.purpose.as_ref().is_some_and(|p| p.origin == "https://github.com") {
                pending.share(&SecureEnclave::new().unwrap(), "test", &mut OsRng).map_err(|_| Refusal::Internal)
            } else {
                Err(Refusal::Denied)
            }
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn a_computer_and_a_phone_decrypt_only_when_the_phone_user_confirms() {
        let Some(computer) = device().await else { return };
        // スマートフォン役: 確認を求める端末として作り、確認画面をつなぐ。
        let seed = SecretKey::generate().to_bytes();
        let mut node =
            Node::with_identity(SecureEnclave::new().unwrap(), &seed, hardware_security::KeyProtection::DeviceOnly).unwrap();
        node.guard(&mut OsRng).unwrap();
        let screen = Arc::new(Screen { seen: Mutex::new(Vec::new()) });
        let phone = P2pNode::spawn_guarded(node, &seed, Connectivity::DirectOnly, Some(screen.clone())).await.unwrap();
        // ペアリングのコードで、確認を求める端末であることが伝わる
        assert!(parse_pairing_code(&phone.pairing_code()).unwrap().guarded);
        assert!(!parse_pairing_code(&computer.pairing_code()).unwrap().guarded);

        let roster = Roster {
            vault_id: "vault-2".into(),
            key_epoch: 1,
            threshold: 2,
            members: vec![computer.node().lock().unwrap().member(1), phone.node().lock().unwrap().member(2)],
        };
        assert!(roster.members[1].guarded);
        for d in [&computer, &phone] {
            d.node().lock().unwrap().approve_roster(roster.clone()).unwrap();
        }
        let mut network = computer.network([phone.addr()]);
        let (node_c, roster_for_dkg) = (computer.node(), roster.clone());
        let mut network = tokio::task::spawn_blocking(move || {
            run_dkg(&mut node_c.lock().unwrap(), &roster_for_dkg, &mut network, 0, &mut OsRng).unwrap();
            network
        })
        .await
        .unwrap();
        let wide = Grant { records: [policy_engine::ALL_RECORDS.to_string()].into(), max_per_window: 10, window_secs: 60, max_distinct_records: 10, expires_at: u64::MAX };
        phone.node().lock().unwrap().set_grant(&computer.device_id(), wide);

        let envelope = computer.node().lock().unwrap().wrap(&record("github"), b"dek", &mut OsRng).unwrap();
        let phone_id = phone.device_id();
        let node_c = computer.node();
        let purpose = |origin: &str| sync_engine::Purpose { kind: "agent_fill".into(), agent: "claude".into(), origin: origin.into(), note: String::new() };
        let (ok, other, none) = (purpose("https://github.com"), purpose("https://evil.example"), None);
        tokio::task::spawn_blocking(move || {
            // 利用者が認めた依頼だけ、シェアが返る
            let share = request_decryption_share(&mut network, &phone_id, &record("github"), &envelope, Some(&ok)).unwrap();
            assert_eq!(node_c.lock().unwrap().unwrap(&record("github"), &envelope, &[share], &mut OsRng).unwrap(), b"dek");
            // 認めなかった依頼と、説明のない依頼には返らない
            for p in [Some(&other), none] {
                assert_eq!(
                    request_decryption_share(&mut network, &phone_id, &record("github"), &envelope, p),
                    Err(SyncError::Refused { peer: phone_id.to_hex(), refusal: Refusal::Denied })
                );
            }
        })
        .await
        .unwrap();
        // 確認画面には、依頼の説明がそのまま届いている
        {
            let seen = screen.seen.lock().unwrap();
            assert_eq!(seen.len(), 3);
            assert_eq!(seen[0].as_ref().map(|p| (p.agent.as_str(), p.origin.as_str())), Some(("claude", "https://github.com")));
        }
        computer.shutdown().await;
        phone.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn three_devices_generate_a_key_and_decrypt_over_quic() {
        let (Some(a), Some(b), Some(c)) = (device().await, device().await, device().await) else { return };
        let devices = [&a, &b, &c];
        // 接続鍵と端末の識別子が同じであること
        for d in devices {
            assert_eq!(d.device_id(), d.node().lock().unwrap().device_id());
        }

        // ペアリング: 名簿を作り、各端末で承認する（実際には画面で指紋を読み合わせる）
        let roster = Roster {
            vault_id: "vault-1".into(),
            key_epoch: 1,
            threshold: 2,
            members: devices.iter().enumerate().map(|(i, d)| d.node().lock().unwrap().member(i as u16 + 1)).collect(),
        };
        for d in devices {
            d.node().lock().unwrap().approve_roster(roster.clone()).unwrap();
        }

        // a が取りまとめ役になり、b と c へ実際に QUIC でつないで鍵を作る
        let mut network = a.network([b.addr(), c.addr()]);
        let (node_a, roster_for_dkg) = (a.node(), roster.clone());
        let (group, mut network) = tokio::task::spawn_blocking(move || {
            let mut me = node_a.lock().unwrap();
            let group = run_dkg(&mut me, &roster_for_dkg, &mut network, 0, &mut OsRng).unwrap();
            (group, network)
        })
        .await
        .unwrap();
        for d in devices {
            assert_eq!(d.node().lock().unwrap().group(), Some(&group));
        }

        // b が a に「github」だけを許可する。c は何も許可しない。
        b.node().lock().unwrap().set_grant(
            &a.device_id(),
            Grant {
                records: ["github".to_string()].into(),
                max_per_window: 5,
                window_secs: 60,
                max_distinct_records: 5,
                expires_at: u64::MAX,
            },
        );
        let (node_a, b_id, c_id) = (a.node(), b.device_id(), c.device_id());
        tokio::task::spawn_blocking(move || {
            let me = node_a.lock().unwrap();
            let github = me.wrap(&record("github"), b"dek-bytes", &mut OsRng).unwrap();
            let bank = me.wrap(&record("bank"), b"other", &mut OsRng).unwrap();

            let share = request_decryption_share(&mut network, &b_id, &record("github"), &github, None).unwrap();
            assert_eq!(me.unwrap(&record("github"), &github, &[share], &mut OsRng).unwrap(), b"dek-bytes");

            let refused = |peer: &DeviceId, refusal| Err(SyncError::Refused { peer: peer.to_hex(), refusal });
            assert_eq!(request_decryption_share(&mut network, &b_id, &record("bank"), &bank, None), refused(&b_id, Refusal::Denied));
            assert_eq!(
                request_decryption_share(&mut network, &c_id, &record("github"), &github, None),
                refused(&c_id, Refusal::Denied)
            );
        })
        .await
        .unwrap();

        // 名簿にない端末がつないできても、何も得られない
        let Some(outsider) = device().await else { return };
        let mut from_outside = outsider.network([b.addr()]);
        let request = Request::DkgDeal { roster_hash: roster.hash() };
        let response = tokio::task::spawn_blocking(move || from_outside.call(&b_id, request)).await.unwrap();
        assert_eq!(response, Ok(Response::Refused(Refusal::NotAMember)));

        for d in [a, b, c, outsider] {
            d.shutdown().await;
        }
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn shared_vault_works_over_quic() {
        use storage::Store;
        use sync_engine::shared::SharedVault;
        use sync_engine::distribute_vault_keys;

        let (Some(a), Some(b), Some(c)) = (device().await, device().await, device().await) else { return };
        let devices = [&a, &b, &c];
        let dir = std::path::PathBuf::from(format!("/tmp/nh-p2p-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let db = |i: usize| dir.join(format!("device-{i}.db"));

        let roster = Roster {
            vault_id: "vault-1".into(),
            key_epoch: 1,
            threshold: 2,
            members: devices.iter().enumerate().map(|(i, d)| d.node().lock().unwrap().member(i as u16 + 1)).collect(),
        };
        for (i, d) in devices.iter().enumerate() {
            let node = d.node();
            let mut node = node.lock().unwrap();
            node.approve_roster(roster.clone()).unwrap();
            node.attach_store(Store::open(&db(i)).unwrap());
        }

        // a: 鍵生成 → 一覧用の鍵の配布 → 項目の追加
        let (node_a, mut net_a, roster_a, db_a) = (a.node(), a.network([b.addr(), c.addr()]), roster.clone(), db(0));
        let id = tokio::task::spawn_blocking(move || {
            let mut me = node_a.lock().unwrap();
            run_dkg(&mut me, &roster_a, &mut net_a, 0, &mut OsRng).unwrap();
            assert_eq!(distribute_vault_keys(&mut me, &mut net_a, &mut OsRng).unwrap().0.len(), 3);
            let mut vault = SharedVault::new(Store::open(&db_a).unwrap());
            vault.unlock(&me, "test").unwrap();
            let input = vault_core::ItemInput {
                title: "github".into(),
                username: "tester".into(),
                url: "https://github.com".into(),
                password: "hunter2".into(),
                notes: String::new(),
                totp: String::new(),
            };
            let id = vault.add(&me.vault_context().unwrap(), &input, &mut OsRng).unwrap();
            // 長いメモの項目。1 回の応答にまとめると、1 メッセージの上限を超える。
            for i in 0..5 {
                let mut large = input.clone();
                large.title = format!("z-large-{i}");
                large.notes = "n".repeat(150_000);
                vault.add(&me.vault_context().unwrap(), &large, &mut OsRng).unwrap();
            }
            let stored: usize = Store::open(&db_a).unwrap().records(true).unwrap().iter().map(|r| r.meta.len() + r.secret.len()).sum();
            assert!(stored > MAX_MESSAGE_BYTES / 2, "{stored}");
            id
        })
        .await
        .unwrap();

        // c が b に、この項目だけを許可する
        c.node().lock().unwrap().set_grant(
            &b.device_id(),
            Grant {
                records: [id.clone()].into(),
                max_per_window: 5,
                window_secs: 60,
                max_distinct_records: 5,
                expires_at: u64::MAX,
            },
        );

        // b: a から取り込み、一覧は単独で、パスワードは c の協力で開く
        let (node_b, mut net_b, a_id, db_b) = (b.node(), b.network([a.addr(), c.addr()]), a.device_id(), db(1));
        tokio::task::spawn_blocking(move || {
            let me = node_b.lock().unwrap();
            let mut vault = SharedVault::new(Store::open(&db_b).unwrap());
            vault.unlock(&me, "test").unwrap();
            let ctx = me.vault_context().unwrap();
            // 応答は上限に収まる分ずつ届き、足りない分は頼み直して、全部そろう。
            assert_eq!(vault.pull(&ctx, &mut net_b, &a_id), Ok(6));
            assert_eq!(vault.pull(&ctx, &mut net_b, &a_id), Ok(0));
            assert_eq!(vault.list(&ctx).unwrap()[0].title, "github");
            let unwrap = |r: &RecordRef, e: &[u8], share: Vec<u8>| me.unwrap(r, e, &[share], &mut OsRng);
            assert_eq!(vault.reveal(&ctx, &mut net_b, &unwrap, &id, None).unwrap().password, "hunter2");
        })
        .await
        .unwrap();

        // a が項目を変えて知らせると、b の待ちがすぐ起き、知らせた a から取り込める。
        let (node_a, mut net_a, db_a, peers) = (a.node(), a.network([b.addr(), c.addr()]), db(0), [b.device_id(), c.device_id()]);
        let b = Arc::new(b);
        let waiter = {
            let b = Arc::clone(&b);
            tokio::task::spawn_blocking(move || {
                let started = std::time::Instant::now();
                (b.wait_for_changes(Duration::from_secs(10)), started.elapsed())
            })
        };
        tokio::task::spawn_blocking(move || {
            let me = node_a.lock().unwrap();
            let mut vault = SharedVault::new(Store::open(&db_a).unwrap());
            vault.unlock(&me, "test").unwrap();
            let ctx = me.vault_context().unwrap();
            let id = vault.list(&ctx).unwrap()[0].id.clone();
            let mut input = vault_core::ItemInput::default();
            input.title = "github".into();
            input.password = "changed".into();
            vault.update(&ctx, &id, &input, &mut OsRng).unwrap();
            assert_eq!(sync_engine::notify_peers(&mut net_a, &peers), 2);
        })
        .await
        .unwrap();
        let (from, waited) = waiter.await.unwrap();
        assert_eq!(from, vec![a.device_id()]);
        assert!(waited < Duration::from_secs(5), "{waited:?}");
        // 知らせを受け取ったら、待ちは空に戻る（同じ知らせで二度起きない）。
        assert!(b.wait_for_changes(Duration::from_millis(50)).is_empty());
        let (node_b, mut net_b, a_id, db_b) = (b.node(), b.network([a.addr(), c.addr()]), a.device_id(), db(1));
        tokio::task::spawn_blocking(move || {
            let me = node_b.lock().unwrap();
            let mut vault = SharedVault::new(Store::open(&db_b).unwrap());
            vault.unlock(&me, "test").unwrap();
            let before = vault.changes();
            assert_eq!(vault.pull(&me.vault_context().unwrap(), &mut net_b, &a_id), Ok(1));
            assert_eq!(vault.changes(), before + 1);
        })
        .await
        .unwrap();
        let b = Arc::into_inner(b).expect("no other handles");

        for d in [a, b, c] {
            d.shutdown().await;
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn pairing_code_round_trips() {
        let Some(a) = device().await else { return };
        let code = a.pairing_code();
        let info = parse_pairing_code(&format!("  {code}\n")).unwrap();
        assert_eq!(info.device, a.device_id());
        assert_eq!(info.addr, a.addr());
        assert_eq!(info.transport_key, a.node().lock().unwrap().member(1).transport_key);
        assert_eq!(addr_from_bytes(&addr_to_bytes(&info.addr)), Some(info.addr));
        for bad in ["", "nhp1-", "nhp1-zz", "nhp1-00", &code[5..], &code[..code.len() - 3]] {
            assert_eq!(parse_pairing_code(bad), None, "{bad}");
        }
        a.shutdown().await;
    }

    #[tokio::test(flavor = "multi_thread")]
    async fn identity_must_match_and_unknown_peers_are_unreachable() {
        let Ok(se) = SecureEnclave::new() else { return };
        let seed = SecretKey::generate().to_bytes();
        let other = SecretKey::generate().to_bytes();
        let node = Node::with_identity(se, &seed, hardware_security::KeyProtection::DeviceOnly).unwrap();
        assert!(matches!(
            P2pNode::spawn(node, &other, Connectivity::DirectOnly).await,
            Err(TransportError::IdentityMismatch)
        ));

        let Some(a) = device().await else { return };
        let stranger = DeviceId([7; 32]);
        let mut network = a.network([]);
        let result = tokio::task::spawn_blocking(move || network.call(&stranger, Request::DkgDeal { roster_hash: [0; 32] }))
            .await
            .unwrap();
        assert_eq!(result, Err(SyncError::Unreachable(stranger.to_hex())));
        a.shutdown().await;
    }
}
