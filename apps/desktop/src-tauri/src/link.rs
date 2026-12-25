//! iPhone などの端末による承認（署名付き承認）。
//!
//! 端末が 1 台でも登録されていると「厳格モード」になり、ブラウザ拡張への入力は、画面の確認ではなく
//! 端末の署名でだけ許可される。端末の追加（2 台目以降）と、承認を弱める設定の変更も署名を要する。
//!
//! 通信（Iroh）は、使うまで始めない。端末が 1 台も登録されておらず、利用者がペアリングも始めていなければ、
//! 外部のリレーに接続しない。
//!
//! 登録した端末は、復旧断片の置き場所の 1 つにもなる（[`PhoneShareStore`]）。端末宛ての断片は、端末が
//! 取りに来るまで預かり箱（`approval_link::Outbox`）に置き、端末が保存したと答えたら消す。預かり箱も
//! Secure Enclave で封印して置く。あわせて、暗号化済みのバックアップを端末に写す（このパソコンを
//! 失ったときに、Vault のデータを端末から戻せるように）。
//!
//! 端末名簿と接続鍵は Secure Enclave で封印してデータ置き場に置く。持ち出しても、この Mac 以外では
//! 開けない。ただし、この Mac 上で同じ利用者として動くプログラムがファイルを差し替えることまでは防げない。

use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use approval_link::{Connectivity, Host, LinkedDevice, Outbox, SealedSlot};
use i18n::tr;
use hardware_security::PlatformKeys;
use rand_core::{OsRng, RngCore};
use recovery_engine::placement::{Provider, ShareStore, StoreError};
use serde::{Deserialize, Serialize};
use signed_approval::{DeviceRec, Operation};
use vault_core::device_store::DeviceShareStore;
use zeroize::Zeroizing;

const SEED: &str = "approvallinkseed";
const DEVICES: &str = "approvallinkdevices";
const MODE: &str = "approvallinkmode";
/// 端末へ渡す復旧断片の預かり箱。
const OUTBOX: &str = "approvallinkoutbox";
/// 端末に写すバックアップ（暗号化済み）。起動し直した後、解錠の前でも端末が取りに来られるように置いておく。
const PHONE_BACKUP: &str = "phone-backup.nhbackup";

/// 預かり箱の保存先。名簿と同じく、このパソコンの鍵で封印して置く。
struct OutboxFile(std::path::PathBuf);

impl SealedSlot for OutboxFile {
    fn load(&self) -> Option<Zeroizing<Vec<u8>>> {
        let text = store(&self.0).ok()?.get(OUTBOX, 0).ok().flatten()?;
        Some(Zeroizing::new(text.as_bytes().to_vec()))
    }

    fn save(&self, bytes: &[u8]) -> bool {
        let Ok(text) = std::str::from_utf8(bytes) else { return false };
        store(&self.0).is_ok_and(|store| store.put(OUTBOX, 0, text).is_ok())
    }
}

/// 登録したスマートフォンを、復旧断片の置き場所として扱う。
///
/// 預けた断片は、いったん預かり箱に集まる。置き終えたら [`PhoneShareStore::publish`] を呼ぶと、
/// 端末が次に問い合わせてきたときに渡る。端末が受け取った断片は、もうここからは読めない
/// （`get` は、まだこのパソコンに残っている分だけを返す）。
pub struct PhoneShareStore {
    outbox: Arc<Outbox>,
    available: bool,
}

impl PhoneShareStore {
    /// 集めた断片を、新しい預け入れとして端末に見せる。
    pub fn publish(&self) {
        self.outbox.publish();
    }
}

impl ShareStore for PhoneShareStore {
    fn label(&self) -> &str {
        "登録したスマートフォン"
    }

    fn provider(&self) -> Provider {
        Provider::Phone
    }

    fn is_available(&self) -> bool {
        self.available
    }

    /// 認証された直接の通信路で渡し、端末の鍵で封印して置く。途中のどの提供元にも中身は見えない。
    fn is_end_to_end_encrypted(&self) -> bool {
        true
    }

    fn put(&self, vault_id: &str, slot: u8, share: &str) -> Result<(), StoreError> {
        if !self.available {
            return Err(StoreError::Unavailable);
        }
        self.outbox.stage(vault_id, slot, share).then_some(()).ok_or_else(|| StoreError::Failed("the outbox could not be saved".into()))
    }

    fn get(&self, vault_id: &str, slot: u8) -> Result<Option<Zeroizing<String>>, StoreError> {
        Ok(self.outbox.get(vault_id, slot))
    }

    fn remove(&self, vault_id: &str, slot: u8) -> Result<(), StoreError> {
        self.outbox.remove(vault_id, slot);
        Ok(())
    }
}

/// 本人だけが読めるファイルとして、置き換えで書く。
fn write_private(path: &Path, bytes: &[u8]) -> std::io::Result<()> {
    use std::io::Write;
    let temp = path.with_extension("tmp");
    let _ = std::fs::remove_file(&temp);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let written = options.open(&temp).and_then(|mut file| {
        file.write_all(bytes)?;
        file.sync_all()
    });
    let replaced = written.and_then(|()| std::fs::rename(&temp, path));
    if replaced.is_err() {
        let _ = std::fs::remove_file(&temp);
    }
    replaced
}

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
    /// 端末へ渡す復旧断片の預かり箱。
    outbox: Arc<Outbox>,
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
        let outbox = Arc::new(Outbox::open(Box::new(OutboxFile(dir.to_owned()))));
        host.attach_outbox(Arc::clone(&outbox));
        let link = Self { runtime: Some(runtime), host, outbox, fill_needs_device: AtomicBool::new(fill_needs_device), dir: dir.to_owned() };
        // 以前の版で登録した端末がある場合や、預かる端末が失効していた場合に、預かる端末を決め直す。
        if link.recovery_phone().is_none() {
            link.designate_latest();
        }
        // 前回までに作ったバックアップを、端末が取りに来られるようにする。
        if link.recovery_phone().is_some() {
            if let Ok(bytes) = std::fs::read(dir.join(PHONE_BACKUP)) {
                if let Some((vault_id, _)) = vault_core::backup::peek(&bytes) {
                    link.host.set_backup(Some((vault_id, bytes)));
                }
            }
        }
        Ok(Arc::new(link))
    }

    pub fn outbox(&self) -> &Outbox {
        &self.outbox
    }

    /// 復旧断片を預かる端末（名簿にあって、失効していないもの）。
    pub fn recovery_phone(&self) -> Option<DeviceRec> {
        let id = self.outbox.designated()?;
        self.host.devices().into_iter().map(|d| d.rec).find(|rec| rec.id == id && rec.revoked_at.is_none())
    }

    /// 復旧断片を預かる端末を決める。呼び出し側は、続けて復旧鍵を作り直して預け直すこと
    /// （前の端末が持っている断片を無効にする）。
    pub fn designate(&self, device_id: &str) {
        self.outbox.designate(Some(device_id));
    }

    /// いちばん最近に登録した有効な端末を、復旧断片を預かる端末にする。端末がなければ、預けない
    /// ことにして、端末向けのバックアップも捨てる。替わったら真。
    pub fn designate_latest(&self) -> bool {
        let latest = self.host.devices().into_iter().map(|d| d.rec).filter(|rec| rec.revoked_at.is_none()).max_by_key(|rec| rec.enrolled_at);
        let changed = self.outbox.designate(latest.as_ref().map(|rec| rec.id.as_str()));
        if latest.is_none() {
            self.host.set_backup(None);
            let _ = std::fs::remove_file(self.dir.join(PHONE_BACKUP));
        }
        changed
    }

    /// 登録したスマートフォンの置き場所。預かる端末がなければ「使えない」置き場所になる。
    pub fn phone_store(&self) -> PhoneShareStore {
        PhoneShareStore { outbox: Arc::clone(&self.outbox), available: self.recovery_phone().is_some() }
    }

    /// 端末に写すバックアップ（暗号化済み）を差し替える。預かる端末がなければ何もしない。
    pub fn set_phone_backup(&self, vault_id: &str, bytes: &[u8]) {
        if self.recovery_phone().is_none() {
            return;
        }
        if write_private(&self.dir.join(PHONE_BACKUP), bytes).is_err() {
            eprintln!("could not save the backup for the phone");
        }
        self.host.set_backup(Some((vault_id.to_owned(), bytes.to_vec())));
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
/// `op` は "agent_fill"（ログイン情報の入力）| "agent_signup"（アカウントの作成）| "passkey_create" | "passkey_get"。
/// `purpose` は、エージェントが申告した作業の説明。H に含めるので、途中で差し替えられない。
pub fn agent_operation(op: &str, agent: &str, purpose: &str, origin: &str, item_id: Option<&str>, title: &str, username: &str) -> Operation {
    let summary = if i18n::is_ja() {
        let what = match op {
            "passkey_create" => "のパスキーを作成",
            "passkey_get" => "のパスキーでログイン",
            "agent_2fa" => "の 2 段階認証を登録（キーを保存し、確認コードを入力）",
            "agent_2fa_replace" => "の 2 段階認証を登録（保存済みの設定を置き換え、確認コードを入力）",
            "agent_signup" => "のアカウントを作成（パスワードを作って保存し、登録フォームに入力）",
            _ => "でログイン（ユーザー名・パスワード・確認コードを入力）",
        };
        format!("AI エージェント（{agent}）の依頼: {origin} に {title}（{username}）{what}")
    } else {
        let what = match op {
            "passkey_create" => format!("create a passkey for {title} ({username}) on {origin}"),
            "passkey_get" => format!("sign in to {origin} with the passkey for {title} ({username})"),
            "agent_2fa" => format!("set up 2FA for {title} ({username}) on {origin} — saves the key and fills in a code"),
            "agent_2fa_replace" => format!("set up 2FA for {title} ({username}) on {origin} — replaces the saved 2FA setup and fills in a code"),
            "agent_signup" => format!("create an account for {username} on {origin}, saved as {title} — makes, saves and fills in a new password"),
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
