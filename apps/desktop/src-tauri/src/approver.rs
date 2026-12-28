//! このパソコンを「承認する側」として使う。
//!
//! ほかのパソコン（AI エージェントを動かしているものなど）の操作を、このパソコンの前の利用者が許可する。
//! 役割も手順もスマートフォンと同じで、処理は `mobile-core` のものをそのまま使う。
//!
//! - **承認（署名）**: 相手のパソコンに端末として登録し、届いた要求に、本人確認つきのハードウェア鍵で
//!   署名する。あわせて、相手の復旧断片とバックアップを預かる。
//! - **確認（鍵を分けて持つ）**: 相手のパソコンと鍵を分けて持ち、項目を開くたびに、本人確認をして
//!   その 1 項目分の復号シェアだけを返す。
//!
//! つなぐのに QR は要らない。相手の画面のコードを貼り付ける（または、このパソコンのコードを渡す）。
//! 自分の Vault の有無や施錠とは関係なく使える。状態は、自分の Vault とは別のフォルダに置く。
//!
//! 預かった復旧断片は、このパソコンの中だけに置く（iCloud キーチェーンには置かない。同じアカウントの
//! スマートフォンが預かっているものと、置き場所と目印がぶつかるため）。
//!
//! `mobile-core` の処理は通信を待つので、非同期ランタイムの外のスレッドで呼ぶ。未監査。

use std::collections::HashSet;
use std::path::Path;
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use approval_link::Offer;
use i18n::tr;
use mobile_core::{
    scan_kind, ApprovalDevice, DecryptRequest, DeviceOptions, MobileError, PairingPhase, PendingApproval, RestorePhase, ScanKind, SharedDevice, SharedProposal,
};
use serde::Serialize;

const POLL: Duration = Duration::from_millis(1500);
/// 預かっている復旧の備えを新しくする間隔。
const GUARD_SYNC: Duration = Duration::from_secs(20);

/// ほかのパソコンから届いて、答えを待っている要求。画面は、自分の確認と同じく最優先で出す。
#[derive(Clone, Serialize, PartialEq, Debug)]
pub struct RemoteRequest {
    /// "sign"（署名で許可する）| "share"（鍵を分けて持つ側として許可する）
    pub way: &'static str,
    pub id: String,
    /// 画面に出した中身のハッシュ（"sign" のとき）。これと違う中身には署名しない。
    pub hash: String,
    /// "fill" | "agent_fill" | "agent_signup" | "passkey_create" | "passkey_get" | "device.enroll" など
    pub kind: String,
    /// 相手のパソコンが付けた説明（"sign" のとき）。
    pub summary: String,
    pub title: String,
    pub username: String,
    pub origin: String,
    pub agent: String,
    pub purpose: String,
    pub seconds_left: u64,
}

#[derive(Clone, Default, PartialEq)]
enum Pairing {
    #[default]
    None,
    /// 相手の画面での確認を待っている。起動し直した後は、番号が分からないので空。
    Waiting(Option<String>),
    Paired,
}

#[derive(Clone, Serialize, PartialEq)]
pub struct RestoreView {
    pub sas: String,
    /// "confirm" | "sending" | "waiting"
    pub phase: &'static str,
}

#[derive(Serialize)]
pub struct Split {
    /// 相手のパソコンに渡す、このパソコンのコード。
    pub code: String,
    /// 相手から届いて、確認を待っている構成の確認コード。
    pub proposal: Option<String>,
    pub approved: bool,
    pub ready: bool,
    pub unlocked: bool,
}

#[derive(Serialize, Default)]
pub struct ApproverStatus {
    /// "none" | "waiting" | "paired"
    pub link: &'static str,
    pub sas: Option<String>,
    /// 相手に届かないときなどの説明。
    pub problem: Option<String>,
    /// 相手の復旧の備えを預かっているか。
    pub holds_recovery: bool,
    /// 新しいパソコンへの復旧の途中。
    pub restore: Option<RestoreView>,
    /// 鍵を分けて持つ側としての状態。始めていなければ None。
    pub split: Option<Split>,
}

#[derive(Default)]
struct State {
    pairing: Pairing,
    problem: Option<String>,
    pending: Vec<PendingApproval>,
    /// 答え終わった要求。入れ違いに届いた古い一覧で、もう一度出さないために覚えておく。
    answered: HashSet<String>,
    restore: Option<RestoreView>,
}

pub struct Approver {
    link: Arc<ApprovalDevice>,
    split: Arc<SharedDevice>,
    direct_only: bool,
    state: Mutex<State>,
}

fn text(e: MobileError) -> String {
    match e {
        MobileError::Failed { detail } => detail,
        MobileError::Locked => "locked".into(),
        _ => tr!("本人確認が完了しませんでした。もう一度お試しください。", "Verification wasn't completed. Please try again.").into(),
    }
}

/// `mobile-core` は自分のランタイムで通信を待つ。コマンドの非同期ランタイムの上では待てないので、外で呼ぶ。
fn off_runtime<T: Send>(f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|scope| scope.spawn(f).join().expect("worker thread panicked"))
}

/// 相手の画面に出す、このパソコンの名前。
pub fn computer_name() -> String {
    #[cfg(target_os = "macos")]
    let found = std::process::Command::new("/usr/sbin/scutil")
        .args(["--get", "ComputerName"])
        .output()
        .ok()
        .and_then(|out| String::from_utf8(out.stdout).ok());
    #[cfg(not(target_os = "macos"))]
    let found = std::env::var("COMPUTERNAME").ok();
    found.map(|name| name.trim().to_owned()).filter(|name| !name.is_empty()).unwrap_or_else(|| crate::platform::DEVICE.to_owned())
}

impl Approver {
    /// 前に始めた「承認する側」の状態が残っているか（起動時に、通信を始めるかの判断に使う）。
    pub fn exists(dir: &Path) -> bool {
        dir.join("approval-signing.key").is_file() || dir.join("shared.db").is_file()
    }

    /// `on_request` は、新しい要求が届いたときに呼ぶ（ウィンドウを出す）。
    pub fn start(dir: &Path, options: DeviceOptions, on_request: impl Fn() + Send + 'static) -> Result<Arc<Self>, String> {
        std::fs::create_dir_all(dir).map_err(|_| tr!("データ置き場を作れませんでした。", "Couldn't create the data folder.").to_string())?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700));
        }
        let link = ApprovalDevice::open(dir, options).map_err(text)?;
        let split = SharedDevice::open(dir, options).map_err(text)?;
        if split.exists() {
            if let Err(e) = off_runtime(|| split.start(options.direct_only)) {
                eprintln!("the shared-key approver is unavailable: {}", text(e));
            }
        }
        // 登録が済んでいるかは、相手に問い合わせて決める。
        let pairing = if link.is_paired() { Pairing::Waiting(None) } else { Pairing::None };
        let approver = Arc::new(Self { link, split, direct_only: options.direct_only, state: Mutex::new(State { pairing, ..State::default() }) });

        // 相手への問い合わせは、届かないと長く待つ。鍵を分けて持つ側の処理とは、別のスレッドにする。
        let weak = Arc::downgrade(&approver);
        std::thread::spawn(move || poll_link(&weak));
        let weak = Arc::downgrade(&approver);
        std::thread::spawn(move || {
            while let Some(approver) = weak.upgrade() {
                approver.split.tick();
                drop(approver);
                std::thread::sleep(Duration::from_secs(2));
            }
        });
        let weak = Arc::downgrade(&approver);
        std::thread::spawn(move || {
            let mut seen = HashSet::new();
            while let Some(approver) = weak.upgrade() {
                let now: HashSet<String> = approver.requests().into_iter().map(|r| r.id).collect();
                drop(approver);
                if now.iter().any(|id| !seen.contains(id)) {
                    on_request();
                }
                seen = now;
                std::thread::sleep(Duration::from_millis(500));
            }
        });
        Ok(approver)
    }

    fn state(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn status(&self) -> ApproverStatus {
        let holds_recovery = self.link.recovery_guard_status().holding;
        let shared = self.split.status();
        let split = shared.started.then(|| Split {
            code: self.split.pairing_code().unwrap_or_default(),
            proposal: self.split.proposal().map(|p: SharedProposal| p.fingerprint),
            approved: shared.approved,
            ready: shared.ready,
            unlocked: shared.unlocked,
        });
        let state = self.state();
        let (link, sas) = match &state.pairing {
            Pairing::None => ("none", None),
            Pairing::Waiting(sas) => ("waiting", sas.clone()),
            Pairing::Paired => ("paired", None),
        };
        ApproverStatus { link, sas, problem: state.problem.clone(), holds_recovery, restore: state.restore.clone(), split }
    }

    /// 答えを待っている要求。
    pub fn requests(&self) -> Vec<RemoteRequest> {
        let now = SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
        let mut found: Vec<RemoteRequest> = self
            .state()
            .pending
            .iter()
            .map(|p| RemoteRequest {
                way: "sign",
                id: p.request_id.clone(),
                hash: p.hash.clone(),
                kind: p.op.clone(),
                summary: p.summary.clone(),
                title: String::new(),
                username: String::new(),
                origin: p.origin.clone(),
                agent: p.agent.clone(),
                purpose: p.purpose.clone(),
                // 相手の時計がずれていても、もとの期限（60 秒）より長くは見せない。
                seconds_left: (p.expires_at_ms.saturating_sub(now) / 1000).min(60),
            })
            .collect();
        found.extend(self.split.pending().into_iter().map(|r: DecryptRequest| RemoteRequest {
            way: "share",
            id: r.id,
            hash: String::new(),
            kind: r.kind,
            summary: String::new(),
            title: r.title,
            username: r.username,
            origin: if r.origin.is_empty() { r.url } else { r.origin },
            agent: r.agent,
            purpose: r.purpose,
            seconds_left: r.seconds_left,
        }));
        found
    }

    /// 要求に答える。許可するときは、ここで本人確認が出る。
    pub fn answer(&self, way: &str, id: String, hash: String, allow: bool) -> Result<(), String> {
        if way == "share" {
            if !allow {
                self.split.deny(id);
                return Ok(());
            }
            return off_runtime(|| self.split.approve(id)).map_err(text);
        }
        let answered = id.clone();
        off_runtime(|| if allow { self.link.approve(id, hash) } else { self.link.deny(id) }).map_err(text)?;
        let mut state = self.state();
        state.pending.retain(|p| p.request_id != answered);
        state.answered.insert(answered);
        Ok(())
    }

    /// 相手のパソコンのコードを受けて、登録（または、新しいパソコンへの復旧）に参加する。
    /// `own` は、このパソコン自身の承認の識別子。自分を自分に登録しても守りにならないので、断る。
    pub fn join(&self, code: &str, own: Option<[u8; 32]>) -> Result<(), String> {
        let code = code.trim().to_owned();
        let kind = scan_kind(code.clone());
        let offer = match kind {
            ScanKind::Restore => Offer::parse_restore(&code),
            _ => Offer::parse(&code),
        };
        if own.is_some() && offer.and_then(|o| o.computer_id()) == own {
            return Err(tr!(
                "これは、このパソコン自身のコードです。承認してもらいたい、別のパソコンのコードを貼り付けてください。",
                "That's this computer's own code. Paste the code from the other computer."
            )
            .into());
        }
        if self.state().restore.is_some() {
            return Err(tr!("復旧の途中です。先に取りやめてください。", "A restore is in progress. Cancel it first.").into());
        }
        if kind == ScanKind::Restore {
            let sas = off_runtime(|| self.link.begin_restore(code, computer_name())).map_err(text)?;
            self.state().restore = Some(RestoreView { sas, phase: "confirm" });
            return Ok(());
        }
        if self.state().pairing != Pairing::None {
            return Err(tr!("すでに別のパソコンとつながっています。先に解除してください。", "You're already connected to another computer. Disconnect it first.").into());
        }
        let sas = off_runtime(|| self.link.begin_pairing(code, computer_name())).map_err(text)?;
        let mut state = self.state();
        state.pairing = Pairing::Waiting(Some(sas));
        state.problem = None;
        Ok(())
    }

    /// 登録を解除する（相手の側の登録は、相手で失効する）。
    pub fn leave(&self) {
        off_runtime(|| self.link.forget());
        *self.state() = State::default();
    }

    /// 復旧の 6 桁が同じだと、利用者が確かめた。本人確認をして、預かっているものを送る。
    pub fn send_restore(&self) -> Result<(), String> {
        if let Some(restore) = self.state().restore.as_mut() {
            restore.phase = "sending";
        }
        let sent = off_runtime(|| self.link.confirm_restore()).map_err(text);
        if let Some(restore) = self.state().restore.as_mut() {
            restore.phase = if sent.is_ok() { "waiting" } else { "confirm" };
        }
        sent
    }

    pub fn cancel_restore(&self) {
        off_runtime(|| self.link.cancel_restore());
        self.state().restore = None;
    }

    // ---- 鍵を分けて持つ側 ----

    pub fn split_start(&self) -> Result<(), String> {
        off_runtime(|| self.split.start(self.direct_only)).map_err(text)
    }

    pub fn split_cancel(&self) -> Result<(), String> {
        if off_runtime(|| self.split.cancel_setup()) {
            return Ok(());
        }
        Err(tr!("鍵の作成後は取りやめられません。", "You can't cancel after the keys have been created.").into())
    }

    pub fn split_answer(&self, accept: bool) -> Result<(), String> {
        if accept {
            return off_runtime(|| self.split.accept_proposal()).map_err(text);
        }
        self.split.reject_proposal();
        Ok(())
    }

    /// 題名を出せるように、一覧を開く（本人確認が出る）。
    pub fn split_unlock(&self) -> Result<(), String> {
        off_runtime(|| self.split.unlock()).map_err(text)
    }

    /// この承認役のコードか（同じパソコンの Vault の相手に選ばせないため）。
    pub fn is_own_code(&self, code: &str) -> bool {
        let info = |code: &str| p2p_transport::parse_pairing_code(code).map(|i| i.device);
        let own = self.split.pairing_code().ok().and_then(|own| info(&own));
        own.is_some() && own == info(code)
    }

    pub fn lock(&self) {
        self.split.lock();
    }

    /// 相手への問い合わせ 1 回分。
    fn poll_once(&self, guard_synced: &mut Option<Instant>) {
        // 状態は、通信を待つ間は握らない。
        let restoring = self.state().restore.clone();
        if let Some(restore) = restoring {
            if restore.phase == "waiting" {
                match self.link.restore_phase() {
                    Ok(RestorePhase::Done) => {
                        let mut state = self.state();
                        state.restore = None;
                        state.pairing = Pairing::Paired;
                        state.problem = None;
                    }
                    Ok(RestorePhase::Failed | RestorePhase::Unknown) => {
                        let mut state = self.state();
                        state.restore = None;
                        state.problem = Some(tr!("復旧が取り消されました。相手のパソコンで、もう一度やり直してください。", "The restore was cancelled. Start it again on the other computer.").into());
                    }
                    Ok(_) | Err(_) => {}
                }
            }
            return;
        }
        let pairing = self.state().pairing.clone();
        match pairing {
            Pairing::None => {}
            Pairing::Waiting(_) => match self.link.pairing_phase() {
                Ok(PairingPhase::Waiting) => self.state().problem = None,
                Ok(PairingPhase::Confirmed) => {
                    let mut state = self.state();
                    if matches!(state.pairing, Pairing::Waiting(_)) {
                        state.pairing = Pairing::Paired;
                        state.problem = None;
                    }
                }
                Ok(PairingPhase::Rejected | PairingPhase::Unknown) => {
                    self.link.forget();
                    let mut state = self.state();
                    state.pairing = Pairing::None;
                    state.problem = Some(tr!("相手のパソコンに登録されていません（番号が違う・期限切れ・失効など）。もう一度つないでください。", "The other computer hasn't registered this one (mismatch, expired, or revoked). Connect again.").into());
                }
                Err(e) => self.state().problem = Some(text(e)),
            },
            Pairing::Paired => match self.link.pending() {
                Ok(found) => {
                    {
                        let mut state = self.state();
                        if state.pairing != Pairing::Paired {
                            return;
                        }
                        state.problem = None;
                        // もう相手が出していない要求は、覚えておかなくてよい。
                        state.answered.retain(|id| found.iter().any(|p| &p.request_id == id));
                        let answered = state.answered.clone();
                        state.pending = found.into_iter().filter(|p| !answered.contains(&p.request_id)).collect();
                    }
                    if guard_synced.is_none_or(|at| at.elapsed() >= GUARD_SYNC) {
                        *guard_synced = Some(Instant::now());
                        if let Err(e) = self.link.sync_recovery_guard() {
                            eprintln!("could not refresh the recovery data kept for the other computer: {}", text(e));
                        }
                    }
                }
                Err(e) => {
                    let mut state = self.state();
                    state.pending.clear();
                    if state.pairing == Pairing::Paired {
                        state.problem = Some(text(e));
                    }
                }
            },
        }
    }
}

fn poll_link(weak: &Weak<Approver>) {
    let mut guard_synced = None;
    while let Some(approver) = weak.upgrade() {
        approver.poll_once(&mut guard_synced);
        drop(approver);
        std::thread::sleep(POLL);
    }
}
