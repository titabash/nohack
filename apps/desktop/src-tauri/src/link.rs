//! iPhone などの端末による承認（署名付き承認）。
//!
//! 端末が 1 台でも登録されていると「厳格モード」になり、ブラウザ拡張への入力は、画面の確認ではなく
//! 端末の署名でだけ許可される。端末の追加（2 台目以降）と、承認を弱める設定の変更も署名を要する。
//!
//! 通信（Iroh）は、使うまで始めない。端末が 1 台も登録されておらず、利用者がペアリングも始めていなければ、
//! 外部のリレーに接続しない。
//!
//! 端末名簿と接続鍵は Secure Enclave で封印してデータ置き場に置く。持ち出しても、この Mac 以外では
//! 開けない。ただし、この Mac 上で同じ利用者として動くプログラムがファイルを差し替えることまでは防げない。

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use approval_link::{Connectivity, Host, LinkedDevice};
use i18n::tr;
use hardware_security::PlatformKeys;
use rand_core::{OsRng, RngCore};
use recovery_engine::placement::ShareStore;
use serde::{Deserialize, Serialize};
use signed_approval::{DeviceRec, Operation};
use vault_core::device_store::DeviceShareStore;

const SEED: &str = "approvallinkseed";
const DEVICES: &str = "approvallinkdevices";
const MODE: &str = "approvallinkmode";

/// 通信を伴う処理を、非同期ランタイムの外のスレッドで実行する。
fn off_runtime<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| scope.spawn(f).join().expect("worker thread panicked"))
}

#[derive(Serialize, Deserialize)]
struct Stored {
    id: String,
    name: String,
    public_key: String,
    iroh_id: String,
    enrolled_at: u64,
    revoked_at: Option<u64>,
}

fn to_stored(d: &LinkedDevice) -> Stored {
    Stored {
        id: d.rec.id.clone(),
        name: d.rec.name.clone(),
        public_key: hex::encode(&d.rec.public_key),
        iroh_id: hex::encode(d.iroh_id),
        enrolled_at: d.rec.enrolled_at,
        revoked_at: d.rec.revoked_at,
    }
}

fn from_stored(s: Stored) -> Option<LinkedDevice> {
    let iroh_id: [u8; 32] = hex::decode(&s.iroh_id).ok()?.try_into().ok()?;
    let public_key = hex::decode(&s.public_key).ok().filter(|k| signed_approval::valid_public_key(k))?;
    Some(LinkedDevice { rec: DeviceRec { id: s.id, name: s.name, public_key, enrolled_at: s.enrolled_at, revoked_at: s.revoked_at }, iroh_id })
}

fn store(dir: &Path) -> Result<DeviceShareStore<PlatformKeys>, String> {
    let provider = PlatformKeys::new().map_err(|_| crate::platform::key_store_unavailable())?;
    Ok(DeviceShareStore::new(provider, dir))
}

/// 保存済みの端末が 1 台でもあるか（起動時に、通信を始めるかの判断に使う）。
pub fn has_saved_devices(dir: &Path) -> bool {
    load_devices(dir).iter().any(|d| d.rec.revoked_at.is_none())
}

fn load_devices(dir: &Path) -> Vec<LinkedDevice> {
    let Ok(store) = store(dir) else { return vec![] };
    let Ok(Some(json)) = store.get(DEVICES, 0) else { return vec![] };
    serde_json::from_str::<Vec<Stored>>(&json).map(|v| v.into_iter().filter_map(from_stored).collect()).unwrap_or_default()
}

fn save_devices(dir: &Path, devices: &[LinkedDevice]) {
    let stored: Vec<Stored> = devices.iter().map(to_stored).collect();
    if let (Ok(store), Ok(json)) = (store(dir), serde_json::to_string(&stored)) {
        if store.put(DEVICES, 0, &json).is_err() {
            eprintln!("could not save the approval device list");
        }
    }
}

/// 端末による承認の状態一式。
pub struct Link {
    runtime: Option<tokio::runtime::Runtime>,
    host: Host,
    /// ブラウザ拡張への入力に、端末の署名を求めるか（既定は求める）。
    fill_needs_device: AtomicBool,
    dir: std::path::PathBuf,
}

impl Link {
    pub fn start(dir: &Path, connectivity: Connectivity) -> Result<Arc<Self>, String> {
        let seed: [u8; 32] = match store(dir)?.get(SEED, 0).ok().flatten().and_then(|s| hex::decode(s.as_str()).ok()).and_then(|b| b.try_into().ok()) {
            Some(seed) => seed,
            None => {
                let mut seed = [0u8; 32];
                OsRng.fill_bytes(&mut seed);
                store(dir)?.put(SEED, 0, &hex::encode(seed)).map_err(|_| tr!("接続鍵を保存できませんでした。", "Couldn't save the connection key.").to_string())?;
                seed
            }
        };
        let fill_needs_device = store(dir)?.get(MODE, 0).ok().flatten().is_none_or(|m| m.as_str() != "screen");
        let runtime = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(|e| e.to_string())?;
        let save_dir = dir.to_owned();
        let host = off_runtime(|| {
            runtime.block_on(Host::spawn(&seed, connectivity, load_devices(dir), move |devices| save_devices(&save_dir, devices)))
        })
        .map_err(|e| e.to_string())?;
        Ok(Arc::new(Self { runtime: Some(runtime), host, fill_needs_device: AtomicBool::new(fill_needs_device), dir: dir.to_owned() }))
    }

    pub fn host(&self) -> &Host {
        &self.host
    }

    /// 端末の署名を求める状態か（端末がいて、設定も求める側）。
    pub fn guards_fill(&self) -> bool {
        self.host.strict() && self.fill_needs_device.load(Ordering::SeqCst)
    }

    pub fn fill_needs_device(&self) -> bool {
        self.fill_needs_device.load(Ordering::SeqCst)
    }

    pub fn set_fill_needs_device(&self, on: bool) {
        self.fill_needs_device.store(on, Ordering::SeqCst);
        if let Ok(store) = store(&self.dir) {
            let _ = store.put(MODE, 0, if on { "device" } else { "screen" });
        }
    }

    /// 端末の署名を待つ。許可されたときだけ真。
    pub fn approve(&self, operation: Operation) -> bool {
        self.host.gate().request(operation).is_some()
    }
}

impl Drop for Link {
    fn drop(&mut self) {
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

pub fn use_operation(op: &str, origin: &str, item_id: Option<&str>, title: &str, username: &str) -> Operation {
    let summary = if i18n::is_ja() {
        let what = match op {
            "fill" => "入力",
            "passkey_create" => "パスキーの作成",
            _ => "パスキーでのログイン",
        };
        format!("{origin} に {title}（{username}）を{what}")
    } else {
        match op {
            "fill" => format!("Fill in {title} ({username}) on {origin}"),
            "passkey_create" => format!("Create a passkey for {title} ({username}) on {origin}"),
            _ => format!("Sign in to {origin} with the passkey for {title} ({username})"),
        }
    };
    Operation {
        kind: "use".into(),
        op: op.into(),
        agent_id: None,
        item_id: item_id.map(str::to_owned),
        origin: Some(origin.to_owned()),
        method: None,
        path: None,
        body_hash: None,
        params: None,
        summary,
    }
}

/// AI エージェントの依頼による操作。端末の画面に、エージェントの依頼であることが出る。
/// `op` は "agent_fill"（ログイン情報の入力）| "passkey_create" | "passkey_get"。
/// `purpose` は、エージェントが申告した作業の説明。H に含めるので、途中で差し替えられない。
pub fn agent_operation(op: &str, agent: &str, purpose: &str, origin: &str, item_id: Option<&str>, title: &str, username: &str) -> Operation {
    let summary = if i18n::is_ja() {
        let what = match op {
            "passkey_create" => "のパスキーを作成",
            "passkey_get" => "のパスキーでログイン",
            _ => "でログイン（ユーザー名・パスワード・確認コードを入力）",
        };
        format!("AI エージェント（{agent}）の依頼: {origin} に {title}（{username}）{what}")
    } else {
        let what = match op {
            "passkey_create" => format!("create a passkey for {title} ({username}) on {origin}"),
            "passkey_get" => format!("sign in to {origin} with the passkey for {title} ({username})"),
            _ => format!("sign in to {origin} with {title} ({username}) — fills username, password and 2FA code"),
        };
        format!("Requested by AI agent \"{agent}\": {what}")
    };
    Operation {
        kind: "use".into(),
        op: op.into(),
        agent_id: Some(agent.to_owned()),
        item_id: item_id.map(str::to_owned),
        origin: Some(origin.to_owned()),
        method: None,
        path: None,
        body_hash: None,
        params: (!purpose.is_empty()).then(|| serde_json::json!({ "purpose": purpose })),
        summary,
    }
}

pub fn admin_operation(op: &str, summary: &str, params: serde_json::Value) -> Operation {
    Operation {
        kind: "admin".into(),
        op: op.into(),
        agent_id: None,
        item_id: None,
        origin: None,
        method: None,
        path: None,
        body_hash: None,
        params: Some(params),
        summary: summary.to_owned(),
    }
}

/// ペアリングの QR（SVG）。
pub fn qr_svg(code: &str) -> Option<String> {
    let qr = qrcode::QrCode::new(code.as_bytes()).ok()?;
    Some(qr.render::<qrcode::render::svg::Color>().min_dimensions(240, 240).quiet_zone(true).build())
}
