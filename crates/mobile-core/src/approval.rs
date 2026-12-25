//! この端末を「承認する端末」として使う（Mac への署名付き承認）。
//!
//! Mac が出した QR を読み取ってペアリングし、以後、Mac が出した要求（ブラウザ拡張への入力など）を
//! 画面に出して、利用者が Face ID で承認したときだけ、Secure Enclave の鍵で署名して返す。
//!
//! - 署名鍵は Secure Enclave の鍵で、使うたびに本人確認を求める。取り出せない。
//! - 要求の中身から H を計算し直し、Mac が言う H と一致したものだけを扱う（`approval-link`）。
//! - 通信路の鍵（Iroh）と接続先は、Secure Enclave で封印して保存する。
//!
//! 通信を伴うので、Swift からはメインスレッドの外で呼ぶこと（ブロックする）。
//! アプリを閉じている間の通知（APNs）は未対応。未監査。

use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use approval_link::{BackupFetch, Connectivity, LinkError, Offer, OfferError, OfferKind, PairState, PhoneLink, Refusal, RestoreState};
use hardware_security::{HardwareError, HardwareKeyProvider, KeyHandle, KeyPurpose};
use p256::ecdsa::Signature;
use rand_core::{OsRng, RngCore};
use recovery_engine::placement::ShareStore;
use signed_approval::{signed_message, SubmitResult};
use vault_core::device_store::DeviceShareStore;
use zeroize::Zeroizing;

use crate::guard::Guard;
use crate::{platform, DeviceOptions, MobileError};

const SEED: &str = "approvalphoneseed";
const MAC: &str = "approvalphonemac";
const KEY_FILE: &str = "approval-signing.key";
/// ペアリングしているパソコンの識別子（接続鍵。16 進）。秘密ではない。
const COMPUTER_FILE: &str = "paired-computer.id";

/// 承認待ちの要求。端末の画面に出す。
#[derive(uniffi::Record)]
pub struct PendingApproval {
    pub request_id: String,
    /// "use"（入力などの使用）| "admin"（管理操作）
    pub kind: String,
    /// "fill" | "passkey_create" | "passkey_get" | "device.enroll" ...
    pub op: String,
    /// Mac が付けた説明（ハッシュに含まれるので、差し替えられていない）。
    pub summary: String,
    /// 対象のオリジン。なければ空。
    pub origin: String,
    /// AI エージェントの依頼なら、エージェントが名乗った名前。なければ空。
    pub agent: String,
    /// AI エージェントが申告した作業の説明（ハッシュに含まれる）。なければ空。
    pub purpose: String,
    /// 期限（Unix 時刻、ミリ秒）。
    pub expires_at_ms: u64,
    /// 要求の中身のハッシュ（H）。承認するときにそのまま返してもらい、画面に出したものと
    /// 同じ中身にだけ署名する。
    pub hash: String,
}

#[derive(uniffi::Enum)]
pub enum PairingPhase {
    /// Mac で、利用者が確認コードの一致を確かめるのを待っている。
    Waiting,
    Confirmed,
    Rejected,
    /// このペアリングに覚えがない（期限切れなど）。
    Unknown,
}

/// 読み取ったコードの種類。
#[derive(uniffi::Enum, Debug, PartialEq, Eq)]
pub enum ScanKind {
    /// パソコンへの登録（ペアリング）。
    Pairing,
    /// このスマートフォンから、新しいパソコンへの復旧。
    Restore,
    Unknown,
}

/// 読み取ったコードが、登録のものか、復旧のものか。中身までは確かめない（版の違うコードも、
/// 種類は答える。進めたときに、更新の案内を返す）。
#[uniffi::export]
pub fn scan_kind(code: String) -> ScanKind {
    let text = code.trim();
    let starts = |prefix: &str| text.get(..prefix.len()).is_some_and(|p| p.eq_ignore_ascii_case(prefix));
    match Offer::kind(text) {
        Some(OfferKind::Pairing) => ScanKind::Pairing,
        Some(OfferKind::Restore) => ScanKind::Restore,
        None if starts("nhq") => ScanKind::Pairing,
        None if starts("nhx") => ScanKind::Restore,
        None => ScanKind::Unknown,
    }
}

/// このスマートフォンが預かっている、パソコンの復旧の備え。
#[derive(uniffi::Record, Debug)]
pub struct RecoveryGuardStatus {
    /// 復旧断片を預かっているか。
    pub holding: bool,
    /// 預かっているのが、いまペアリングしているパソコンのものか。偽なら、前のパソコンのもの
    /// （新しいパソコンへの復旧には使える）。
    pub current_computer: bool,
    pub generation: u64,
    pub shares: u32,
    /// "cloud"（OS の、端末間で暗号化される同期の置き場所）| "device"（この端末の中）| ""
    pub place: String,
    /// 暗号化済みのバックアップ（Vault のデータ）も預かっているか。
    pub backup: bool,
    /// 最後に受け取った時刻（Unix 時刻、ミリ秒）。
    pub updated_at_ms: u64,
}

/// 新しいパソコンへの復旧の進み具合。
#[derive(uniffi::Enum, Debug, PartialEq, Eq)]
pub enum RestorePhase {
    /// 番号の確認を待っている（まだ何も送っていない）。
    Waiting,
    /// 送っている途中。
    Sending,
    /// パソコンが受け取った。パソコンでの復元を待っている。
    Received,
    /// 復元が済んだ。このスマートフォンは、新しいパソコンに登録された。
    Done,
    Failed,
    /// この復旧に覚えがない（期限切れ・取りやめ）。
    Unknown,
}

/// 進行中の「新しいパソコンへの復旧」。メモリの中だけに置く。
struct RestoreSession {
    link: Arc<PhoneLink>,
    offer: Offer,
    /// 新しいパソコンに登録する、この端末の署名鍵（本人確認つき）。
    key: KeyHandle,
    sas: String,
}

#[derive(uniffi::Object)]
pub struct ApprovalDevice {
    dir: PathBuf,
    options: DeviceOptions,
    rt: tokio::runtime::Runtime,
    link: Mutex<Option<Arc<PhoneLink>>>,
    restore: Mutex<Option<RestoreSession>>,
    /// 預かり場所の読み書きを、1 つずつにする。
    guard_lock: Mutex<()>,
    #[cfg(test)]
    cloud: Mutex<Option<Arc<dyn crate::cloud_store::PlatformCloudStore>>>,
}

fn failed(message: &str) -> MobileError {
    MobileError::Failed { detail: message.to_owned() }
}

fn link_error(e: LinkError) -> MobileError {
    failed(match e {
        LinkError::Unreachable => i18n::tr!("パソコンに接続できません。パソコンで NoHack が起動しているか確かめてください。", "Cannot reach your computer. Check that NoHack is running on it."),
        LinkError::Refused(Refusal::NotPaired) => i18n::tr!("この端末は パソコンに登録されていません（失効された可能性があります）。", "This device is not registered with your computer (it may have been revoked)."),
        LinkError::Refused(Refusal::BadSecret | Refusal::NoSession) => i18n::tr!("この QR（コード）は使えません。パソコンで登録をやり直してください。", "This code cannot be used. Start the registration again on your computer."),
        LinkError::CommitmentMismatch => i18n::tr!(
            "パソコンからの応答が、読み取った QR と合いません。安全のため、登録を中止しました。パソコンの画面に出ている QR を直接読み取って、やり直してください。",
            "The reply from your computer does not match the QR code you scanned, so registration was stopped to keep you safe. Scan the QR code shown on your computer's screen directly and try again."
        ),
        LinkError::Refused(Refusal::BadRequest) | LinkError::Protocol => i18n::tr!("パソコンからの応答を解釈できません。", "Could not understand the reply from your computer."),
        _ => i18n::tr!("通信に失敗しました。", "The connection failed."),
    })
}

fn offer_error(e: OfferError) -> MobileError {
    failed(match e {
        OfferError::NotAnOffer => i18n::tr!("これは NoHack のペアリングのコードではありません。", "This is not a NoHack pairing code."),
        // 版が違う QR では、確認コードが合わないまま進めないように、ここで止めて更新を案内する。
        OfferError::Version => i18n::tr!(
            "この QR は、この端末のアプリとは版が合いません。パソコンとこの端末の両方で NoHack を最新版に更新してから、パソコンで登録をやり直してください。",
            "This QR code was made by a different version of NoHack. Update NoHack to the latest version on both your computer and this device, then start the registration again on your computer."
        ),
    })
}

fn hw_error(e: HardwareError) -> MobileError {
    match e {
        HardwareError::UserVerification => MobileError::Cancelled,
        _ => failed(crate::key_store_failed()),
    }
}

/// DER 形式の署名を、端末と Mac の取り決めの `r||s`（64 バイト）にする。
fn raw_signature(der: &[u8]) -> Result<Vec<u8>, MobileError> {
    let sig = Signature::from_der(der).map_err(|_| failed(i18n::tr!("署名の形式が正しくありません。", "The signature is not valid.")))?;
    Ok(sig.to_bytes().to_vec())
}

impl ApprovalDevice {
    fn store(&self) -> Result<DeviceShareStore<crate::Platform>, MobileError> {
        Ok(DeviceShareStore::new(platform()?, &self.dir))
    }

    fn slot(&self) -> MutexGuard<'_, Option<Arc<PhoneLink>>> {
        self.link.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn key_path(&self) -> PathBuf {
        self.dir.join(KEY_FILE)
    }

    fn load_key(&self) -> Option<KeyHandle> {
        std::fs::read(self.key_path()).ok().map(|b| KeyHandle::from_bytes(KeyPurpose::Signing, b))
    }

    fn seed(&self) -> Result<[u8; 32], MobileError> {
        let store = self.store()?;
        if let Some(seed) = store.get(SEED, 0).ok().flatten().and_then(|s| hex::decode(s.as_str()).ok()).and_then(|b| <[u8; 32]>::try_from(b).ok()) {
            return Ok(seed);
        }
        let mut seed = [0u8; 32];
        OsRng.fill_bytes(&mut seed);
        store.put(SEED, 0, &hex::encode(seed)).map_err(|_| failed(i18n::tr!("接続鍵を保存できません。", "Could not save the connection key.")))?;
        Ok(seed)
    }

    fn mac_addr(&self) -> Option<Vec<u8>> {
        hex::decode(self.store().ok()?.get(MAC, 0).ok().flatten()?.as_str()).ok()
    }

    /// 既定は n0 の公開リレーを使う。同じ LAN や検証では NOHACK_P2P=direct で直接接続だけにする
    /// （Mac のアプリと同じ指定）。
    fn connectivity(&self) -> Connectivity {
        if self.options.direct_only || std::env::var("NOHACK_P2P").as_deref() == Ok("direct") {
            Connectivity::DirectOnly
        } else {
            Connectivity::PublicRelays
        }
    }

    /// 接続（まだなら作る）。ペアリング済みであること。
    fn connected(&self) -> Result<Arc<PhoneLink>, MobileError> {
        let mut slot = self.slot();
        if let Some(link) = slot.as_ref() {
            return Ok(Arc::clone(link));
        }
        let addr = self.mac_addr().ok_or_else(|| failed(i18n::tr!("パソコンとペアリングしていません。", "Not paired with a computer.")))?;
        let seed = self.seed()?;
        let link = self.rt.block_on(PhoneLink::from_saved_addr(&seed, &addr, self.connectivity())).map_err(link_error)?;
        let link = Arc::new(link);
        *slot = Some(Arc::clone(&link));
        Ok(link)
    }

    fn call<T>(&self, f: impl std::future::Future<Output = Result<T, LinkError>>) -> Result<T, MobileError> {
        self.call_within(Duration::from_secs(30), f)
    }

    fn call_within<T>(&self, limit: Duration, f: impl std::future::Future<Output = Result<T, LinkError>>) -> Result<T, MobileError> {
        self.rt.block_on(async { tokio::time::timeout(limit, f).await }).map_err(|_| link_error(LinkError::Unreachable))?.map_err(link_error)
    }

    // ---- パソコンの復旧の備えを預かる ----

    /// OS の、同期される置き場所（iOS は iCloud キーチェーン、Android は Block Store）。
    fn synced_store(&self) -> Option<Box<dyn ShareStore>> {
        if !self.options.synced_storage {
            return None;
        }
        #[cfg(test)]
        return self.cloud.lock().unwrap_or_else(|e| e.into_inner()).clone().map(|c| Box::new(crate::cloud_store::BlockStoreShareStore(c)) as Box<dyn ShareStore>);
        #[cfg(not(test))]
        crate::os_cloud()
    }

    /// 預かり場所を開いて、`f` を実行する。
    fn with_guard<T>(&self, f: impl FnOnce(&Guard<'_>) -> T) -> Result<T, MobileError> {
        let device = self.store()?;
        let synced = self.synced_store();
        let _held = self.guard_lock.lock().unwrap_or_else(|e| e.into_inner());
        Ok(f(&Guard { dir: &self.dir, device: &device, synced: synced.as_deref() }))
    }

    fn restore_slot(&self) -> MutexGuard<'_, Option<RestoreSession>> {
        self.restore.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn restoring(&self) -> bool {
        self.restore_slot().is_some()
    }

    fn computer_path(&self) -> PathBuf {
        self.dir.join(COMPUTER_FILE)
    }

    /// ペアリングしているパソコンの識別子を覚える（預かっているものが、どのパソコンのものかを見分ける）。
    fn remember_computer(&self, computer: &str) {
        if std::fs::read_to_string(self.computer_path()).is_ok_and(|saved| saved == computer) {
            return;
        }
        let _ = std::fs::write(self.computer_path(), computer);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(self.computer_path(), std::fs::Permissions::from_mode(0o600));
        }
    }

    /// 預け入れを尋ねて、決まりのとおりに扱う（[`PhoneLink::deposit`] の説明のとおり）。本人確認は求めない。
    ///
    /// - 預かる端末でなくなっていたら、このパソコンから預かっていた断片とバックアップを捨てる。
    /// - 新しい世代の預け入れがあれば、全部を保存し直してから、受け取ったと答える。
    /// - 持っているものと同じか古い世代なら、保存し直さずに答えだけ返す。
    fn guard_deposit(&self, link: &PhoneLink) -> Result<(), MobileError> {
        let computer = hex::encode(link.mac_id());
        let tag = hex::encode(&link.id()[..4]);
        self.remember_computer(&computer);
        // 答えている間に預け直されたら、もう一度尋ねる。
        for _ in 0..3 {
            let state = self.call(link.deposit())?;
            if !state.designated {
                return self.with_guard(|guard| guard.discard(&computer));
            }
            let Some(deposit) = state.pending else { return Ok(()) };
            let stored = self.with_guard(|guard| {
                let newer = guard.meta().filter(|held| held.computer == computer).is_none_or(|held| deposit.generation > held.generation);
                if !newer {
                    return Ok(());
                }
                let shares: Vec<Zeroizing<String>> = deposit.shares.iter().map(|s| Zeroizing::new(s.as_str().to_owned())).collect();
                guard.store(&computer, &tag, &deposit.vault_id, deposit.generation, &shares).map(|_| ())
            })?;
            // 保存できなかったら、受け取ったとは答えない（パソコンは写しを持ち続け、次の問い合わせでやり直す）。
            stored.map_err(|_| failed(i18n::tr!("パソコンの復旧の備えを保存できませんでした。", "Could not save your computer's recovery data.")))?;
            if self.call(link.deposit_ack(deposit.generation))? {
                return Ok(());
            }
        }
        Ok(())
    }

    /// 置き場所の手入れと、バックアップの受け取り。
    fn guard_backup(&self, link: &PhoneLink) -> Result<(), MobileError> {
        let computer = hex::encode(link.mac_id());
        let have = self.with_guard(|guard| {
            guard.tend();
            guard.backup_meta().filter(|b| b.computer == computer).map(|b| b.hash)
        })?;
        // 大きなバックアップは、小分けで何往復もする。
        match self.call_within(Duration::from_secs(600), link.fetch_backup(have.as_deref()))? {
            BackupFetch::New { vault_id, hash, bytes } => self
                .with_guard(|guard| guard.store_backup(&computer, &vault_id, &hash, &bytes))?
                .map_err(|_| failed(i18n::tr!("パソコンのバックアップを保存できませんでした。", "Could not save your computer's backup."))),
            BackupFetch::Nothing | BackupFetch::Unchanged => Ok(()),
        }
    }

    /// 復旧で新しいパソコンへ送るもの（Vault の識別子、断片、バックアップ）がそろっているか。
    /// `unseal` が偽なら、あるかどうかだけを確かめる（断片は読み出さない）。
    fn restore_material(&self, unseal: bool) -> Result<(String, Vec<Zeroizing<String>>, Vec<u8>), MobileError> {
        let nothing = || failed(i18n::tr!("この端末は、パソコンの復旧の備えを預かっていません。", "This device is not holding recovery data for a computer."));
        let no_backup = || {
            failed(i18n::tr!(
                "この端末には、パソコンのバックアップ（Vault のデータ）がありません。前に登録していた端末が手元にあれば、そちらで復旧してください。",
                "This device does not have your computer's backup (the vault data). If you still have the device you used before, restore from it instead."
            ))
        };
        self.with_guard(|guard| {
            let meta = guard.adopt().ok_or_else(nothing)?;
            let backup = guard.backup_meta().filter(|b| b.computer == meta.computer && b.vault_id == meta.vault_id).ok_or_else(no_backup)?;
            if !unseal {
                return Ok((meta.vault_id, Vec::new(), Vec::new()));
            }
            let shares = guard.shares(&meta).ok_or_else(nothing)?;
            let bytes = guard.backup(&backup).ok_or_else(no_backup)?;
            Ok((meta.vault_id, shares, bytes))
        })?
    }

    fn drop_restore(&self) {
        *self.restore_slot() = None;
    }

    /// 置き場所と、鍵の守り方などを指定して開く。パソコンのアプリが、承認する側として使うとき用。
    pub fn open(dir: &Path, options: DeviceOptions) -> Result<Arc<Self>, MobileError> {
        std::fs::create_dir_all(dir).map_err(|_| failed(i18n::tr!("データ置き場を作れません。", "Could not create the data folder.")))?;
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(|_| failed(i18n::tr!("通信を始められません。", "Could not start the connection.")))?;
        Ok(Arc::new(Self {
            dir: dir.to_owned(),
            options,
            rt,
            link: Mutex::new(None),
            restore: Mutex::new(None),
            guard_lock: Mutex::new(()),
            #[cfg(test)]
            cloud: Mutex::new(None),
        }))
    }
}

#[uniffi::export]
impl ApprovalDevice {
    #[uniffi::constructor]
    pub fn new(data_dir: String) -> Result<Arc<Self>, MobileError> {
        Self::open(Path::new(&data_dir), DeviceOptions::default())
    }

    /// Mac とペアリング済みか（確認の完了は問わない。`pairing_phase` で確かめる）。
    pub fn is_paired(&self) -> bool {
        self.load_key().is_some() && self.mac_addr().is_some()
    }

    /// Mac の QR（またはコード）を受けて、ペアリングに参加する。
    /// 返す 6 桁を、Mac の画面のものと見比べてもらう。署名鍵は、ここで新しく作る。
    pub fn begin_pairing(&self, code: String, device_name: String) -> Result<String, MobileError> {
        let offer = Offer::parse_checked(&code).map_err(offer_error)?;
        let provider = platform()?;
        let key = provider.generate(KeyPurpose::Signing, self.options.protection).map_err(hw_error)?;
        let public = provider.public_key(&key).map_err(hw_error)?;
        let seed = self.seed()?;
        let link = Arc::new(self.rt.block_on(PhoneLink::from_offer(&seed, &offer, self.connectivity())).map_err(link_error)?);
        let name: String = device_name.chars().filter(|c| !c.is_control()).take(64).collect();
        self.call(link.pair(&offer, &name, &public))?;
        let sas = link.sas(&offer, &public);
        // 参加できたので、新しい鍵と接続先を保存する（古いペアリングは置き換わる）。
        std::fs::write(self.key_path(), key.as_bytes()).map_err(|_| failed(i18n::tr!("鍵の参照を保存できません。", "Could not save the key reference.")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(self.key_path(), std::fs::Permissions::from_mode(0o600));
        }
        self.store()?.put(MAC, 0, &hex::encode(&offer.addr)).map_err(|_| failed(i18n::tr!("接続先を保存できません。", "Could not save the connection address.")))?;
        self.remember_computer(&hex::encode(link.mac_id()));
        self.drop_restore();
        *self.slot() = Some(link);
        Ok(sas)
    }

    /// Mac で登録が確認されたか。拒否・期限切れなら、保存したペアリングを消す。
    pub fn pairing_phase(&self) -> Result<PairingPhase, MobileError> {
        let link = self.connected()?;
        let phase = match self.call(link.pair_status())? {
            PairState::Waiting => PairingPhase::Waiting,
            PairState::Confirmed => PairingPhase::Confirmed,
            PairState::Rejected => PairingPhase::Rejected,
            PairState::None => PairingPhase::Unknown,
        };
        if matches!(phase, PairingPhase::Rejected) {
            self.forget();
        }
        Ok(phase)
    }

    /// 承認待ちの要求。中身から H を計算し直して一致しないものは、出さない。
    ///
    /// ついでに、このスマートフォン宛ての復旧断片の預け入れを受け取る（本人確認は求めない）。
    pub fn pending(&self) -> Result<Vec<PendingApproval>, MobileError> {
        // 新しいパソコンへの復旧の途中は、前のパソコンへは問い合わせない。
        if self.restoring() {
            return Ok(Vec::new());
        }
        let link = self.connected()?;
        let (views, _dropped) = self.call(link.list())?;
        // 預け入れの受け取りに失敗しても、承認は止めない（次の問い合わせでやり直す）。
        let _ = self.guard_deposit(&link);
        Ok(views
            .into_iter()
            .map(|v| PendingApproval {
                request_id: v.request_id,
                kind: v.operation.kind,
                op: v.operation.op,
                summary: v.operation.summary,
                origin: v.operation.origin.unwrap_or_default(),
                agent: v.operation.agent_id.clone().unwrap_or_default(),
                purpose: v
                    .operation
                    .params
                    .as_ref()
                    .and_then(|p| p.get("purpose"))
                    .and_then(|p| p.as_str())
                    .map(browser_protocol::tidy_purpose)
                    .unwrap_or_default(),
                expires_at_ms: v.expires_at,
                hash: v.hash,
            })
            .collect())
    }

    /// 承認する。ここで本人確認（Face ID）を求め、署名して Mac に返す。
    /// `hash` は、画面に出した要求（`pending` が返したもの）の H。同じ番号の要求でも、
    /// 中身が画面に出したものと違っていれば、署名しない。
    pub fn approve(&self, request_id: String, hash: String) -> Result<(), MobileError> {
        let link = self.connected()?;
        // 署名するのは、いま Mac に問い合わせて、自分で H を確かめた要求だけ。
        let (views, _) = self.call(link.list())?;
        let view = views.into_iter().find(|v| v.request_id == request_id).ok_or_else(|| failed(i18n::tr!("この要求は、もう有効ではありません。", "This request is no longer valid.")))?;
        if view.hash != hash {
            return Err(failed(i18n::tr!("要求の内容が、画面に出したものから変わりました。内容を確かめて、もう一度お試しください。", "The request changed after it was shown. Check it and try again.")));
        }
        let key = self.load_key().ok_or_else(|| failed(i18n::tr!("署名鍵がありません。ペアリングし直してください。", "No signing key. Pair this device again.")))?;
        let der = platform()?
            .sign(&key, &signed_message(&view.hash), i18n::tr!("パソコンへの操作を承認", "Approve the action on your computer"))
            .map_err(hw_error)?;
        let result = self.call(link.submit(&request_id, &raw_signature(&der)?))?;
        match result {
            SubmitResult::Ok => Ok(()),
            SubmitResult::Expired => Err(failed(i18n::tr!("期限が切れました。", "The request expired."))),
            SubmitResult::NotPending | SubmitResult::Unknown => Err(failed(i18n::tr!("この要求は、もう有効ではありません。", "This request is no longer valid."))),
            SubmitResult::BadDevice => Err(failed(i18n::tr!("この端末は パソコンに登録されていません。", "This device is not registered with your computer."))),
            SubmitResult::BadSignature => Err(failed(i18n::tr!("署名が受け付けられませんでした。", "The signature was not accepted."))),
        }
    }

    pub fn deny(&self, request_id: String) -> Result<(), MobileError> {
        let link = self.connected()?;
        self.call(link.deny(&request_id)).map(|_| ())
    }

    /// この端末のペアリングを消す（Mac 側の登録は、Mac で失効する）。
    ///
    /// 預かっている復旧断片とバックアップは消さない（パソコンを失ったあとで、新しいパソコンへの
    /// 復旧に使えるように）。別のパソコンから新しい預け入れが届いたときに、置き換わる。
    pub fn forget(&self) {
        self.drop_restore();
        *self.slot() = None;
        let _ = std::fs::remove_file(self.key_path());
        let _ = std::fs::remove_file(self.computer_path());
        if let Ok(store) = self.store() {
            let _ = store.remove(MAC, 0);
        }
    }

    // ---- パソコンの復旧の備え ----

    /// 預け入れの受け取り・置き場所の手入れ・バックアップの受け取りを、まとめて行う。
    /// 前面に来たときと、開いている間ときどき呼ぶ（[`ApprovalDevice::pending`] は預け入れだけを見る。
    /// バックアップは大きいことがあるので、承認の問い合わせとは別にする）。本人確認は求めない。
    pub fn sync_recovery_guard(&self) -> Result<(), MobileError> {
        if self.restoring() || !self.is_paired() {
            return Ok(());
        }
        let link = self.connected()?;
        self.guard_deposit(&link)?;
        self.guard_backup(&link)
    }

    /// このスマートフォンが預かっているもの。通信はしない。
    ///
    /// この端末に覚えがなくても、同じアカウントの前のスマートフォンが OS の同期される置き場所に
    /// 預けていた断片があれば、引き継ぐ。置き場所を読むので、メインスレッドの外で呼ぶこと。
    pub fn recovery_guard_status(&self) -> RecoveryGuardStatus {
        let paired = std::fs::read_to_string(self.computer_path()).ok();
        self.with_guard(|guard| {
            let meta = guard.adopt();
            let backup = guard.backup_meta();
            match meta {
                Some(meta) => RecoveryGuardStatus {
                    holding: true,
                    current_computer: paired.as_deref().is_some_and(|p| p == meta.computer),
                    generation: meta.generation,
                    shares: u32::from(meta.count),
                    place: if meta.synced { "cloud" } else { "device" }.to_owned(),
                    backup: backup.as_ref().is_some_and(|b| b.computer == meta.computer && b.vault_id == meta.vault_id),
                    updated_at_ms: meta.updated_ms.max(backup.map_or(0, |b| b.updated_ms)),
                },
                None => RecoveryGuardStatus { holding: false, current_computer: false, generation: 0, shares: 0, place: String::new(), backup: false, updated_at_ms: 0 },
            }
        })
        .unwrap_or(RecoveryGuardStatus { holding: false, current_computer: false, generation: 0, shares: 0, place: String::new(), backup: false, updated_at_ms: 0 })
    }

    // ---- 新しいパソコンへの復旧 ----

    /// 新しいパソコンの「スマートフォンから復旧」の QR（またはコード）を受けて、復旧に参加する。
    /// 返す 6 桁を、パソコンの画面のものと見比べてもらう。ここでは何も送らない。
    pub fn begin_restore(&self, code: String, device_name: String) -> Result<String, MobileError> {
        let offer = Offer::parse_restore(&code).ok_or_else(|| {
            // 「nhx」で始まるが、いまの版（nhx1-）ではないコードは、更新を案内する。
            let other_version = Offer::kind(&code).is_none() && scan_kind(code.clone()) == ScanKind::Restore;
            offer_error(if other_version { OfferError::Version } else { OfferError::NotAnOffer })
        })?;
        // 送るものがなければ、パソコンに参加する前に止める。
        self.restore_material(false)?;
        let provider = platform()?;
        let key = provider.generate(KeyPurpose::Signing, self.options.protection).map_err(hw_error)?;
        let public = provider.public_key(&key).map_err(hw_error)?;
        let seed = self.seed()?;
        // 同じ接続鍵の接続を 2 つ持たないように、前のパソコンへの接続は閉じる（要るときに、つなぎ直す）。
        self.drop_restore();
        *self.slot() = None;
        let link = Arc::new(self.rt.block_on(PhoneLink::from_offer(&seed, &offer, self.connectivity())).map_err(link_error)?);
        let name: String = device_name.chars().filter(|c| !c.is_control()).take(64).collect();
        self.call(link.restore_join(&offer, &name, &public))?;
        let sas = link.restore_sas(&offer, &public);
        *self.restore_slot() = Some(RestoreSession { link, offer, key, sas: sas.clone() });
        Ok(sas)
    }

    /// 利用者が、6 桁がパソコンの画面と同じだと確かめた。ここで本人確認（生体認証）を求め、通ったら
    /// 預かっている復旧断片を読み出して、バックアップと一緒に新しいパソコンへ送る。
    ///
    /// 送り終えるまで戻らない。その後の進み具合は [`ApprovalDevice::restore_phase`] で確かめる。
    pub fn confirm_restore(&self) -> Result<(), MobileError> {
        let gone = || failed(i18n::tr!("この復旧は、もう有効ではありません。パソコンで、もう一度やり直してください。", "This restore is no longer valid. Start it again on your computer."));
        let (link, key, sas) = {
            let slot = self.restore_slot();
            let session = slot.as_ref().ok_or_else(gone)?;
            (Arc::clone(&session.link), KeyHandle::from_bytes(KeyPurpose::Signing, session.key.as_bytes().to_vec()), session.sas.clone())
        };
        // 本人確認。承認と同じく、本人確認つきの鍵で署名できたことを、確認が通った印にする
        // （署名は、この復旧の相手と 6 桁に結び付けた文に対して行う。送りはしない）。
        let mut message = b"nohack/restore-confirm/v1".to_vec();
        message.extend_from_slice(&link.mac_id());
        message.extend_from_slice(sas.as_bytes());
        platform()?.sign(&key, &message, i18n::tr!("パソコンの復旧を承認", "Approve restoring your computer")).map_err(hw_error)?;
        // 断片を読み出すのは、本人確認が通ったあと。
        let (vault_id, shares, backup) = self.restore_material(true)?;
        let refs: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
        let sent = self.call_within(Duration::from_secs(900), link.restore_send(&vault_id, &refs, &backup));
        match sent {
            Ok(RestoreState::Failed | RestoreState::None) => {
                self.drop_restore();
                Err(gone())
            }
            Ok(_) => Ok(()),
            Err(e) => Err(e),
        }
    }

    /// 復旧の進み具合。済んだら、このスマートフォンは新しいパソコンに登録されている
    /// （ふだんの問い合わせ先が、新しいパソコンになる）。
    pub fn restore_phase(&self) -> Result<RestorePhase, MobileError> {
        let Some(link) = self.restore_slot().as_ref().map(|s| Arc::clone(&s.link)) else { return Ok(RestorePhase::Unknown) };
        Ok(match self.call(link.restore_status())? {
            RestoreState::Waiting => RestorePhase::Waiting,
            RestoreState::Receiving => RestorePhase::Sending,
            RestoreState::Received => RestorePhase::Received,
            RestoreState::Done => {
                self.adopt_restored()?;
                RestorePhase::Done
            }
            RestoreState::Failed => {
                self.drop_restore();
                RestorePhase::Failed
            }
            RestoreState::None => {
                self.drop_restore();
                RestorePhase::Unknown
            }
        })
    }

    /// 復旧を取りやめる（端末の側だけ。パソコンの側は、パソコンで取りやめる）。
    pub fn cancel_restore(&self) {
        self.drop_restore();
    }
}

impl ApprovalDevice {
    /// 復旧が済んだ。新しいパソコンは、復旧で使った署名鍵でこの端末を登録済みにしている。
    /// 鍵と接続先を保存して、以後の問い合わせ先にする（前のペアリングは置き換わる）。
    fn adopt_restored(&self) -> Result<(), MobileError> {
        let Some(session) = self.restore_slot().take() else { return Ok(()) };
        std::fs::write(self.key_path(), session.key.as_bytes()).map_err(|_| failed(i18n::tr!("鍵の参照を保存できません。", "Could not save the key reference.")))?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let _ = std::fs::set_permissions(self.key_path(), std::fs::Permissions::from_mode(0o600));
        }
        self.store()?.put(MAC, 0, &hex::encode(&session.offer.addr)).map_err(|_| failed(i18n::tr!("接続先を保存できません。", "Could not save the connection address.")))?;
        self.remember_computer(&hex::encode(session.link.mac_id()));
        *self.slot() = Some(session.link);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use approval_link::Host;
    use signed_approval::Operation;

    fn op(item: &str) -> Operation {
        Operation {
            kind: "use".into(),
            op: "fill".into(),
            agent_id: None,
            item_id: Some(item.into()),
            origin: Some("https://github.com".into()),
            method: None,
            path: None,
            body_hash: None,
            params: None,
            summary: format!("https://github.com に {item} を入力"),
        }
    }

    /// 実際の Mac 側（Host）と Iroh でつないで、ペアリングから承認までを通す。
    /// 署名はこの crate のテスト用のソフトウェア鍵（実機では Secure Enclave）。
    #[test]
    fn pairs_and_approves_against_a_real_host() {
        std::env::set_var("NOHACK_P2P", "direct");
        let host_rt = tokio::runtime::Runtime::new().unwrap();
        let host = Arc::new(host_rt.block_on(Host::spawn(&[7u8; 32], Connectivity::DirectOnly, vec![], |_| {})).unwrap());
        let dir = std::env::temp_dir().join(format!("nohack-mobile-approval-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let phone = ApprovalDevice::new(dir.to_string_lossy().into_owned()).unwrap();
        assert!(!phone.is_paired());

        // ペアリング: 6 桁が両方の画面で一致し、Mac が確認すると端末にも伝わる。
        let sas = phone.begin_pairing(host.start_pairing(), "テストの iPhone\n".into()).unwrap();
        assert!(phone.is_paired());
        let view = host.pairing_view().unwrap();
        assert_eq!(view.sas.as_deref(), Some(sas.as_str()));
        assert_eq!(view.phone_name.as_deref(), Some("テストの iPhone"), "control characters are stripped");
        assert!(matches!(phone.pairing_phase().unwrap(), PairingPhase::Waiting));
        let rec = host.confirm_pairing().unwrap();
        assert!(matches!(phone.pairing_phase().unwrap(), PairingPhase::Confirmed));
        assert!(host.strict());

        // 承認: Mac 側で要求を出して待ち、端末が承認すると通る。
        let h = Arc::clone(&host);
        let waiter = std::thread::spawn(move || h.gate().request(op("it1")));
        let pending = loop {
            let p = phone.pending().unwrap();
            if let Some(first) = p.into_iter().next() {
                break first;
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        assert_eq!((pending.op.as_str(), pending.origin.as_str()), ("fill", "https://github.com"));
        assert!(pending.summary.contains("it1"));
        // 画面に出したものと違う中身（H）には、署名しない。
        assert!(phone.approve(pending.request_id.clone(), "0".repeat(pending.hash.len())).is_err());
        phone.approve(pending.request_id, pending.hash).unwrap();
        assert_eq!(waiter.join().unwrap().as_deref(), Some(rec.id.as_str()));

        // 拒否は、待っている側にすぐ伝わる。
        let h = Arc::clone(&host);
        let waiter = std::thread::spawn(move || h.gate().request(op("it2")));
        let pending = loop {
            if let Some(first) = phone.pending().unwrap().into_iter().next() {
                break first;
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        phone.deny(pending.request_id.clone()).unwrap();
        assert_eq!(waiter.join().unwrap(), None);
        // 使い終わった要求を、もう一度承認することはできない。
        assert!(phone.approve(pending.request_id, pending.hash).is_err());

        // Mac で失効されると、端末は何も見られない。
        assert!(host.revoke(&rec.id));
        assert!(phone.pending().is_err());

        // 端末側の「忘れる」で、ペアリングの状態が消える。
        phone.forget();
        assert!(!phone.is_paired());
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// パソコンの預かり箱の保存先（テストではメモリの中）。
    #[derive(Default)]
    struct Slot(Mutex<Option<Vec<u8>>>);

    impl approval_link::SealedSlot for Slot {
        fn load(&self) -> Option<Zeroizing<Vec<u8>>> {
            self.0.lock().unwrap().clone().map(Zeroizing::new)
        }
        fn save(&self, bytes: &[u8]) -> bool {
            *self.0.lock().unwrap() = Some(bytes.to_vec());
            true
        }
    }

    fn computer(seed: u8) -> (tokio::runtime::Runtime, Arc<Host>, Arc<approval_link::Outbox>) {
        std::env::set_var("NOHACK_P2P", "direct");
        let rt = tokio::runtime::Runtime::new().unwrap();
        let host = Arc::new(rt.block_on(Host::spawn(&[seed; 32], Connectivity::DirectOnly, vec![], |_| {})).unwrap());
        let outbox = Arc::new(approval_link::Outbox::open(Box::new(Slot::default())));
        host.attach_outbox(Arc::clone(&outbox));
        (rt, host, outbox)
    }

    fn phone(name: &str) -> (Arc<ApprovalDevice>, PathBuf) {
        let dir = std::env::temp_dir().join(format!("nohack-mobile-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        (ApprovalDevice::new(dir.to_string_lossy().into_owned()).unwrap(), dir)
    }

    /// 預かっている断片（テストで中身を確かめるため）。
    fn held(phone: &ApprovalDevice) -> Vec<String> {
        phone.with_guard(|g| g.meta().and_then(|m| g.shares(&m)).unwrap_or_default().iter().map(|s| s.to_string()).collect()).unwrap()
    }

    fn deposit(outbox: &approval_link::Outbox, vault_id: &str, shares: &[&str]) -> u64 {
        for (slot, share) in shares.iter().enumerate() {
            assert!(outbox.stage(vault_id, slot as u8, share));
        }
        outbox.publish().unwrap()
    }

    /// 預け入れは、ふだんの問い合わせのついでに受け取り、保存してから答える。新しい世代は前のものを
    /// 置き換え、預かる端末でなくなったら捨てる。バックアップは、変わったときだけ受け取る。
    #[test]
    fn deposits_and_the_backup_are_kept_for_the_computer() {
        let (_rt, host, outbox) = computer(11);
        let (phone, dir) = phone("guard");
        phone.begin_pairing(host.start_pairing(), "phone".into()).unwrap();
        let rec = host.confirm_pairing().unwrap();
        assert!(matches!(phone.pairing_phase().unwrap(), PairingPhase::Confirmed));

        // 預かる端末に決まるまでは、何も持っていない。
        phone.pending().unwrap();
        assert!(!phone.recovery_guard_status().holding);

        outbox.designate(Some(&rec.id));
        let first = deposit(&outbox, "vault1", &["nhr1-share-a", "nhr1-share-b"]);
        assert!(!outbox.status().delivered());
        // ふだんの問い合わせ 1 回で、保存して、受け取ったと答える（パソコンは写しを消す）。
        phone.pending().unwrap();
        let status = phone.recovery_guard_status();
        assert!(status.holding && status.current_computer && !status.backup);
        assert_eq!((status.generation, status.shares, status.place.as_str()), (first, 2, "device"));
        assert_eq!(held(&phone), ["nhr1-share-a", "nhr1-share-b"]);
        assert!(outbox.status().delivered());
        // 端末の中のファイルに、断片はそのままの形では入っていない。
        for entry in std::fs::read_dir(&dir).unwrap() {
            let raw = std::fs::read(entry.unwrap().path()).unwrap();
            assert!(!raw.windows(12).any(|w| w == b"nhr1-share-a"));
        }

        // 作り直し: 新しい世代が、前の世代をまるごと置き換える（2 個目は残さない）。
        std::thread::sleep(Duration::from_millis(5));
        let second = deposit(&outbox, "vault1", &["nhr1-share-c"]);
        assert!(second > first);
        phone.pending().unwrap();
        let status = phone.recovery_guard_status();
        assert_eq!((status.generation, status.shares), (second, 1));
        assert_eq!(held(&phone), ["nhr1-share-c"]);
        assert!(outbox.status().delivered());

        // バックアップは 1 回だけ受け取る。同じ内容なら、受け取り直さない。
        let backup = vec![7u8; approval_link::CHUNK_BYTES + 100];
        host.set_backup(Some(("vault1".into(), backup.clone())));
        phone.sync_recovery_guard().unwrap();
        let status = phone.recovery_guard_status();
        assert!(status.backup);
        let saved = phone.with_guard(|g| g.backup_meta().unwrap()).unwrap();
        assert_eq!(phone.with_guard(|g| g.backup(&saved)).unwrap().as_deref(), Some(backup.as_slice()));
        std::thread::sleep(Duration::from_millis(5));
        phone.sync_recovery_guard().unwrap();
        assert_eq!(phone.with_guard(|g| g.backup_meta().unwrap()).unwrap().updated_ms, saved.updated_ms, "an unchanged backup is not fetched again");
        // 内容が変われば、受け取り直す。
        host.set_backup(Some(("vault1".into(), b"a newer backup".to_vec())));
        phone.sync_recovery_guard().unwrap();
        let newer = phone.with_guard(|g| g.backup_meta().unwrap()).unwrap();
        assert_eq!(phone.with_guard(|g| g.backup(&newer)).unwrap().as_deref(), Some(b"a newer backup".as_slice()));

        // OS の同期される置き場所が使えるようになったら、そちらへ移す。
        let cloud = crate::cloud_store::fake::FakeCloud::new(true);
        *phone.cloud.lock().unwrap() = Some(cloud.clone());
        phone.sync_recovery_guard().unwrap();
        assert_eq!(phone.recovery_guard_status().place, "cloud");
        assert!(cloud.holds("nhr1-share-c"));
        assert_eq!(held(&phone), ["nhr1-share-c"]);

        // 預かる端末でなくなったら、断片もバックアップも捨てる。
        outbox.designate(None);
        phone.pending().unwrap();
        let status = phone.recovery_guard_status();
        assert!(!status.holding && !status.backup);
        assert!(held(&phone).is_empty());
        assert_eq!(cloud.len(), 0);
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// パソコンを失ったあと、このスマートフォンから新しいパソコンへ復旧する。
    #[test]
    fn a_new_computer_is_restored_from_this_phone() {
        let (_old_rt, old, outbox) = computer(21);
        let (phone, dir) = phone("restore");

        // 預かっていなければ、新しいパソコンには参加しない。
        let (_new_rt, new, new_outbox) = computer(22);
        assert!(phone.begin_restore(new.start_restore(), "phone".into()).is_err());
        assert_eq!(new.restore_view().unwrap().sas, None);

        phone.begin_pairing(old.start_pairing(), "phone".into()).unwrap();
        let rec = old.confirm_pairing().unwrap();
        outbox.designate(Some(&rec.id));
        let generation = deposit(&outbox, "vault1", &["nhr1-share-a", "nhr1-share-b"]);
        phone.pending().unwrap();
        // 断片だけでは復旧できない（バックアップも要る）。
        assert!(phone.begin_restore(new.start_restore(), "phone".into()).is_err());
        let backup = vec![3u8; 2 * approval_link::CHUNK_BYTES + 5];
        old.set_backup(Some(("vault1".into(), backup.clone())));
        phone.sync_recovery_guard().unwrap();
        assert!(phone.recovery_guard_status().backup);

        // 新しいパソコンの QR を読み取る。種類は、読み取った文字で見分ける。
        let code = new.start_restore();
        assert_eq!(scan_kind(code.clone()), ScanKind::Restore);
        assert_eq!(scan_kind(old.start_pairing()), ScanKind::Pairing);
        assert_eq!(scan_kind("otpauth://totp/x".into()), ScanKind::Unknown);
        // 登録の QR では復旧に進めず、復旧の QR では登録に進めない。
        assert!(phone.begin_restore(old.start_pairing(), "phone".into()).is_err());
        assert!(phone.begin_pairing(code.clone(), "phone".into()).is_err());
        assert!(matches!(phone.restore_phase().unwrap(), RestorePhase::Unknown));
        assert!(phone.confirm_restore().is_err(), "nothing is sent without a restore in progress");

        let sas = phone.begin_restore(code, "My phone\n".into()).unwrap();
        let view = new.restore_view().unwrap();
        assert_eq!(view.sas.as_deref(), Some(sas.as_str()));
        assert_eq!(view.phone_name.as_deref(), Some("My phone"));
        // 利用者が端末で確かめるまでは、何も送らない。
        assert!(matches!(phone.restore_phase().unwrap(), RestorePhase::Waiting));
        assert!(new.restore_payload().is_none());
        // 復旧の途中は、前のパソコンへ問い合わせない。
        assert!(phone.pending().unwrap().is_empty());

        phone.confirm_restore().unwrap();
        let payload = new.restore_payload().unwrap();
        assert_eq!(payload.vault_id, "vault1");
        assert_eq!(payload.shares.iter().map(|s| s.as_str()).collect::<Vec<_>>(), ["nhr1-share-a", "nhr1-share-b"]);
        assert_eq!(payload.backup, backup);
        assert!(matches!(phone.restore_phase().unwrap(), RestorePhase::Received));

        // パソコンが復元を済ませると、このスマートフォンは新しいパソコンに登録されている。
        let enrolled = new.finish_restore().unwrap();
        assert!(matches!(phone.restore_phase().unwrap(), RestorePhase::Done));
        assert!(matches!(phone.restore_phase().unwrap(), RestorePhase::Unknown));
        assert!(phone.is_paired());
        // 前のパソコンの断片は、新しい預け入れが届くまで持っている。
        let status = phone.recovery_guard_status();
        assert!(status.holding && !status.current_computer);
        assert_eq!(status.generation, generation);

        // ふだんの問い合わせが新しいパソコンに向き、新しい世代の預け入れが前のものを置き換える。
        new_outbox.designate(Some(&enrolled.id));
        let fresh = deposit(&new_outbox, "vault1", &["nhr1-share-new"]);
        assert!(phone.pending().unwrap().is_empty());
        let status = phone.recovery_guard_status();
        assert!(status.holding && status.current_computer);
        assert_eq!((status.generation, status.shares), (fresh, 1));
        assert_eq!(held(&phone), ["nhr1-share-new"]);
        assert!(new_outbox.status().delivered());
        // 承認も、新しいパソコンのものを扱える（復旧で登録した署名鍵で署名する）。
        let h = Arc::clone(&new);
        let waiter = std::thread::spawn(move || h.gate().request(op("it1")));
        let pending = loop {
            if let Some(first) = phone.pending().unwrap().into_iter().next() {
                break first;
            }
            std::thread::sleep(Duration::from_millis(25));
        };
        phone.approve(pending.request_id, pending.hash).unwrap();
        assert_eq!(waiter.join().unwrap().as_deref(), Some(enrolled.id.as_str()));
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// パソコンで復旧を取りやめたら、端末にも伝わる。端末で取りやめたら、何も送らない。
    #[test]
    fn a_cancelled_restore_sends_nothing() {
        let (_old_rt, old, outbox) = computer(31);
        let (_new_rt, new, _) = computer(32);
        let (phone, dir) = phone("restore-cancel");
        phone.begin_pairing(old.start_pairing(), "phone".into()).unwrap();
        let rec = old.confirm_pairing().unwrap();
        outbox.designate(Some(&rec.id));
        deposit(&outbox, "vault1", &["nhr1-share-a"]);
        old.set_backup(Some(("vault1".into(), b"backup".to_vec())));
        phone.sync_recovery_guard().unwrap();

        phone.begin_restore(new.start_restore(), "phone".into()).unwrap();
        phone.cancel_restore();
        assert!(phone.confirm_restore().is_err());
        assert!(new.restore_payload().is_none());

        phone.begin_restore(new.start_restore(), "phone".into()).unwrap();
        new.cancel_restore();
        assert!(matches!(phone.restore_phase().unwrap(), RestorePhase::Failed));
        assert!(phone.confirm_restore().is_err());
        assert!(new.restore_payload().is_none());
        // 取りやめたあとは、前のパソコンとのやり取りに戻る（預かっているものは、そのまま）。
        assert!(phone.pending().unwrap().is_empty());
        assert_eq!(held(&phone), ["nhr1-share-a"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_wrong_code_is_rejected_without_touching_the_network() {
        let dir = std::env::temp_dir().join(format!("nohack-mobile-approval-bad-{}", std::process::id()));
        let phone = ApprovalDevice::new(dir.to_string_lossy().into_owned()).unwrap();
        for bad in ["", "hello", "nhq2-zz", "nhq2-00", "nhr1-1-abcd"] {
            assert!(phone.begin_pairing(bad.into(), "x".into()).is_err(), "{bad}");
        }
        assert!(!phone.is_paired());
        // 古い版（や、まだ知らない新しい版）の QR は、「両方を更新する」案内で止める。確認コードは出さない。
        let not_an_offer = phone.begin_pairing("hello".into(), "x".into()).err().map(|e| e.to_string());
        for other in ["nhq1-a2646164647240", "NHQ1-A264", "nhq3-ABCD"] {
            let e = phone.begin_pairing(other.into(), "x".into()).err().map(|e| e.to_string());
            assert!(e.is_some() && e != not_an_offer, "{other}: {e:?}");
            assert!(e.as_deref().is_some_and(|m| m.contains("update") || m.contains("Update") || m.contains("更新")), "{other}: {e:?}");
        }
        assert!(!phone.is_paired());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
