//! 端末間の同期（どの端末でも単独で開ける方式）を、スマートフォンの Vault につなぐ。
//!
//! 通信と名簿は `device-sync` が受け持つ。**アプリ本体だけが呼ぶ**（自動入力の拡張から始めると、
//! 同じ端末として二重に通信してしまう）。施錠すると止まり、解錠のあとの [`MobileVault::sync_resume`] で
//! 続ける。通信を伴う処理はブロックするので、画面のスレッドの外で呼ぶこと。未監査。

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use device_sync::{Engine, Group, InviteView, Join, MailboxState, Shared, SyncError};
use i18n::tr;
use p2p_transport::Connectivity;
use rand_core::OsRng;
use vault_core::device_store::DeviceShareStore;
use recovery_engine::placement::{self, ShareStore};
use vault_core::Vault;
use zeroize::Zeroizing;

use crate::passkey_prompt::{self, prompt};
use crate::{kit, platform, MobileError, MobileVault, Platform, RecoveryInfo, PROTECTION};

/// 端末の署名鍵の種の保存先の名前（端末のハードウェア鍵で封印して置く）。
const SEED: &str = "devicesyncseed";

/// 開いている Vault と、その同期の名簿。
#[derive(Default)]
pub(crate) struct Inner {
    pub vault: Option<Vault<Platform>>,
    pub group: Option<Group>,
}

/// 同期の仕組みに Vault を貸し出す。
pub(crate) struct Lender(Arc<Mutex<Inner>>);

impl Shared<Platform> for Lender {
    fn with<R>(&self, f: impl FnOnce(&mut Vault<Platform>, &mut Group) -> R) -> Option<R> {
        let mut inner = lock(&self.0);
        let Inner { vault, group } = &mut *inner;
        Some(f(vault.as_mut()?, group.as_mut()?))
    }
}

type PhoneEngine = Engine<Platform, Lender>;

/// 動いている同期と、参加の途中の状態。
#[derive(Default)]
pub(crate) struct SyncSlot {
    engine: Mutex<Option<Arc<PhoneEngine>>>,
    joining: Mutex<Option<Join>>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn failure(e: SyncError) -> MobileError {
    MobileError::failed(match e {
        SyncError::Locked => return MobileError::Locked,
        SyncError::NotFound => tr!("コードの形式が正しくありません。もう一度読み取ってください。", "That code isn't valid. Scan it again."),
        SyncError::Unreachable(_) => tr!(
            "相手の端末に接続できませんでした。2 台を同じ Wi-Fi につなぎ、相手の端末で NoHack を開いたまま、もう一度お試しください。",
            "Couldn't reach the other device. Put both devices on the same Wi-Fi, keep NoHack open there, and try again."
        ),
        SyncError::NotAMember => tr!("このコードは使えません。相手の端末でコードを出し直してください。", "This code can't be used. Show a new code on the other device."),
        SyncError::NotReady => tr!("時間内に確認が終わりませんでした。最初からやり直してください。", "Verification wasn't finished in time. Please start over."),
        SyncError::Forked => tr!("端末の一覧が 2 通りに分かれています。同期を止めました。", "Your devices disagree about the device list, so syncing has stopped."),
        SyncError::Hardware => crate::key_store_failed(),
        SyncError::InvalidRoster => tr!("この端末は加えられません（既に加わっているか、上限の 16 台に達しています）。", "This device can't be added. It's already in the list, or you've reached the limit of 16."),
        SyncError::PasskeyCanceled => return MobileError::Cancelled,
        SyncError::PasskeyUnavailable if !passkey_prompt::ready() => tr!(
            "この版の NoHack では、まだパスキーを使えないので、端末の一覧を変えられません。",
            "This version of NoHack can't use passkeys yet, so the device list can't be changed."
        ),
        SyncError::PasskeyUnavailable => tr!(
            "パスキーを使えませんでした。登録済みのパスキーか確かめて、もう一度お試しください。",
            "Couldn't use the passkey. Check that it's one you registered, then try again."
        ),
        SyncError::Outdated => tr!(
            "確認している間に、端末の一覧が変わりました。一覧を見直して、もう一度お試しください。",
            "Your device list changed in the meantime. Check the list, then try again."
        ),
        SyncError::MailboxUnreachable => tr!(
            "NoHack のクラウドにつながりませんでした。インターネットの接続を確かめて、もう一度お試しください。",
            "Couldn't reach the NoHack cloud. Check your internet connection, then try again."
        ),
        SyncError::MailboxFull => tr!(
            "NoHack のクラウドの置き場所が一杯です。復旧の設定で鍵を作り直すと、空の置き場所に移ります。",
            "Your NoHack cloud space is full. Make new keys in the recovery settings to move to an empty one."
        ),
        _ => tr!("処理に失敗しました。もう一度お試しください。", "Something went wrong. Please try again."),
    })
}

/// 郵便受けのサーバーの住所（ビルド時に指定する）。IP アドレスを隠す中継ができるまで、配布版には入れない。
fn mailbox_origin() -> Option<&'static str> {
    option_env!("NOHACK_MAILBOX_URL").filter(|o| !o.trim().is_empty())
}

fn receive_reason() -> &'static str {
    tr!("別の端末で作り直された鍵を受け取る", "Receive the new keys made on your other device")
}

fn connectivity() -> Connectivity {
    if cfg!(test) {
        Connectivity::DirectOnly
    } else {
        Connectivity::PublicRelays
    }
}

#[derive(uniffi::Record)]
pub struct SyncPeer {
    pub id: String,
    pub name: String,
    /// 最後に取り込めた時刻（UNIX 秒）。
    pub synced_at: Option<u64>,
    /// この端末を足した端末の名前。1 台目なら空。
    pub added_by: String,
    /// この端末が足した端末（その先も含む）。
    pub brought: Vec<SyncBrought>,
    /// 端末の一覧が食い違っていて、同期を止めている。
    pub split: bool,
}

#[derive(uniffi::Record)]
pub struct SyncBrought {
    pub id: String,
    pub name: String,
}

/// ほかの端末が、端末を足した・外したという知らせ。
#[derive(uniffi::Record)]
pub struct SyncNotice {
    pub added: bool,
    /// 端末ではなく、パスキーが変わった。`name` は空。
    pub passkey: bool,
    pub name: String,
    pub by: String,
}

/// 端末の一覧を変えられるパスキー。
#[derive(uniffi::Record)]
pub struct SyncPasskey {
    pub id: String,
    /// 足した端末の名前。もう一覧にいなければ空。
    pub added_by: String,
}

#[derive(uniffi::Record)]
pub struct SyncInvite {
    /// "waiting" | "check"（6 桁を見比べる）| "confirmed" | "joined"
    pub state: String,
    pub name: String,
    pub code: String,
}

#[derive(uniffi::Record)]
pub struct SyncState {
    /// "off"（この端末だけ）| "on" | "removed"（外された）
    pub state: String,
    pub peers: Vec<SyncPeer>,
    pub invite: Option<SyncInvite>,
    pub notices: Vec<SyncNotice>,
    /// 同期を始めていなければ空。
    pub passkeys: Vec<SyncPasskey>,
    /// パスキーを 1 つ失っても困らないか。
    pub passkeys_safe: bool,
    /// この版でパスキーを使えるか。
    pub passkeys_ready: bool,
    /// NoHack のクラウド（郵便受け）の様子。"off" | "on" | "stale"（長くつながっていない）| "full"
    pub mailbox: String,
    /// クラウドか、ほかの端末が、正しくないデータを送ってきた。
    pub mailbox_doubt: bool,
    /// この版でクラウドを使えるか。
    pub mailbox_ready: bool,
}

/// 参加するときに見せる、相手の名前と見比べる 6 桁。
#[derive(uniffi::Record)]
pub struct SyncJoin {
    pub name: String,
    pub code: String,
}

/// QR コードの升目（1 行ずつ左から。真が黒）。余白は含まない。
#[derive(uniffi::Record)]
pub struct QrModules {
    pub size: u32,
    pub dark: Vec<bool>,
}

/// 端末を加えるためのコードか（QR を読み取るときに、ほかの QR と見分ける）。
#[uniffi::export]
pub fn is_sync_code(text: String) -> bool {
    device_sync::is_invite_code(&text)
}

#[uniffi::export]
pub fn qr_modules(text: String) -> Option<QrModules> {
    let code = qrcode::QrCode::with_error_correction_level(text.as_bytes(), qrcode::EcLevel::L).ok()?;
    Some(QrModules { size: code.width() as u32, dark: code.to_colors().into_iter().map(|c| c == qrcode::Color::Dark).collect() })
}

impl MobileVault {
    fn seeds(&self) -> Result<DeviceShareStore<Platform>, MobileError> {
        Ok(DeviceShareStore::new(platform()?, &self.dir))
    }

    fn sync_seed(&self) -> Result<Option<Zeroizing<[u8; 32]>>, MobileError> {
        let stored = self.seeds()?.get(SEED, 0).map_err(|_| failure(SyncError::Hardware))?;
        Ok(stored.and_then(|text| device_sync::parse_seed(&text)).map(Zeroizing::new))
    }

    fn new_sync_seed(&self) -> Result<Zeroizing<[u8; 32]>, MobileError> {
        let (seed, text) = device_sync::new_seed();
        self.seeds()?.put(SEED, 0, &text).map_err(|_| failure(SyncError::Hardware))?;
        Ok(seed)
    }

    fn engine(&self) -> Option<Arc<PhoneEngine>> {
        lock(&self.sync.engine).clone()
    }

    fn start_engine(&self, seed: &[u8; 32]) -> Result<Arc<PhoneEngine>, MobileError> {
        let mut slot = lock(&self.sync.engine);
        if let Some(engine) = slot.as_ref() {
            return Ok(Arc::clone(engine));
        }
        let engine = Arc::new(Engine::start(Arc::new(Lender(Arc::clone(&self.inner))), seed, connectivity(), device_sync::mailbox(mailbox_origin(), receive_reason()), &self.dir).map_err(failure)?);
        *slot = Some(Arc::clone(&engine));
        Ok(engine)
    }

    /// 郵便受けを使うかが変わったら、つなぎ方を変えるために始め直す。
    fn restart_if_needed(&self, engine: &PhoneEngine) -> Result<(), MobileError> {
        if engine.needs_restart() {
            if let Some(seed) = self.sync_seed()? {
                let old = lock(&self.sync.engine).take();
                if let Some(old) = old {
                    old.stop();
                }
                self.start_engine(&seed)?;
            }
        }
        Ok(())
    }

    /// 施錠・復旧の前に呼ぶ。Vault を先に閉じてから止める（止めている間に貸し出さない）。
    pub(crate) fn close(&self) {
        *self.lock_state() = Inner::default();
        // 通信の後始末を待つ間、置き場所の鍵を握らない。
        let engine = lock(&self.sync.engine).take();
        if let Some(engine) = engine {
            engine.learn_addresses();
            std::thread::spawn(move || engine.stop());
        }
    }

    /// 復旧で鍵が全て変わったあと。前の名簿は使えないので、この端末だけの状態に戻す。
    pub(crate) fn forget_group(&self) {
        let mut inner = self.lock_state();
        inner.group = None;
        if let Some(vault) = inner.vault.as_ref() {
            let _ = Group::forget(vault.store());
        }
    }

    /// 項目が変わったことを、ほかの端末に知らせる（裏で）。届かなくても、相手の見回りで追いつく。
    pub(crate) fn changed(&self) {
        if let Some(engine) = self.engine() {
            std::thread::spawn(move || engine.announce());
        }
    }

    /// 復旧鍵を作り直す。同期していれば、ほかの端末と一緒に全ての鍵を作り直す。
    pub(crate) fn renew_recovery(&self) -> Result<Vec<Zeroizing<String>>, MobileError> {
        self.sync_resume()?;
        let grouped = self.lock_state().group.is_some();
        match self.engine().filter(|_| grouped) {
            Some(engine) => {
                let shares = engine.renew(&[], prompt()).map_err(failure)?.shares;
                self.changed();
                Ok(shares)
            }
            None => self.with_vault(|v| v.rotate_recovery(&mut OsRng)),
        }
    }

    fn verify(&self, reason: &str) -> Result<(), MobileError> {
        let mut vault = Vault::open(&self.path(), platform()?)?;
        vault.unlock(reason)?;
        vault.lock();
        Ok(())
    }

    fn vault_id(&self) -> Result<String, MobileError> {
        self.with_vault(|v| Ok(v.vault_id().to_owned()))
    }

    /// この端末を 1 台目として、名簿を作る。`passkeys` がなければ、新しいパスキーを作ってもらう。
    /// `renew` なら鍵も作り直し、新しい復旧断片を返す。利用者を待つ間は、Vault も前の名簿もそのまま。
    fn start_over_with(&self, seed: &[u8; 32], name: &str, passkeys: Option<Vec<device_sync::Passkey>>, renew: bool) -> Result<Vec<Zeroizing<String>>, MobileError> {
        let passkeys = match passkeys {
            Some(passkeys) => passkeys,
            None => vec![prompt().create(&[]).map_err(failure)?],
        };
        let draft = {
            let inner = self.lock_state();
            // 初めてなら、使えるビルドでは標準で使う。やり直すときは、前の選び方を引き継ぐ。
            let mailbox = mailbox_origin().is_some() && inner.group.as_ref().is_none_or(Group::uses_mailbox);
            device_sync::draft_first(inner.vault.as_ref().ok_or(MobileError::Locked)?, seed, passkeys, renew, mailbox).map_err(failure)?
        };
        let first = draft.authorize(prompt()).map_err(failure)?;
        let engine = lock(&self.sync.engine).take();
        if let Some(engine) = engine {
            engine.stop();
        }
        let mut inner = self.lock_state();
        let Inner { vault, group } = &mut *inner;
        let vault = vault.as_mut().ok_or(MobileError::Locked)?;
        let (fresh, renewed) = device_sync::create_group(vault, seed, name, first).map_err(failure)?;
        *group = Some(fresh);
        Ok(renewed.map(|r| r.shares).unwrap_or_default())
    }

    /// 別の端末が鍵を作り直した。この端末の中の古い復旧断片を片付ける。
    /// クラウドの分は、作り直した端末が同じ場所へ書いた新しいものかもしれないので触らない。
    fn drop_stale_shares(&self) -> Result<(), MobileError> {
        let device = self.seeds()?;
        placement::clear(&self.vault_id()?, &[&device]);
        kit::clear_pending(&self.dir);
        Ok(())
    }
}

#[uniffi::export]
impl MobileVault {
    /// 解錠のあとに呼ぶ。同期を使っていれば続きを始める。使っていなければ何もしない。
    pub fn sync_resume(&self) -> Result<(), MobileError> {
        let Some(seed) = self.sync_seed()? else { return Ok(()) };
        {
            let mut inner = self.lock_state();
            let Inner { vault, group } = &mut *inner;
            let vault = vault.as_ref().ok_or(MobileError::Locked)?;
            if group.is_none() {
                *group = device_sync::load_group(vault, &seed).map_err(failure)?;
            }
            if group.is_none() {
                return Ok(());
            }
        }
        self.start_engine(&seed).map(|_| ())
    }

    /// 画面が定期的に呼ぶ。通信はしない。
    pub fn sync_state(&self) -> SyncState {
        let state = match self.lock_state().group.as_ref() {
            None => "off",
            Some(g) if !g.is_member() => "removed",
            Some(g) if g.peers().is_empty() => "off",
            Some(_) => "on",
        };
        let engine = self.engine();
        let invite = engine.as_ref().and_then(|e| e.invite_view()).map(|view| {
            let made = |state: &str, name: String, code: String| SyncInvite { state: state.to_owned(), name, code };
            match view {
                InviteView::Waiting => made("waiting", String::new(), String::new()),
                InviteView::Check { name, code } => made("check", name, code),
                InviteView::Confirmed { name } => made("confirmed", name, String::new()),
                InviteView::Joined { name, .. } => made("joined", name, String::new()),
            }
        });
        let peers = engine.filter(|_| state == "on").map(|e| e.peers()).unwrap_or_default();
        let (notices, passkeys, passkeys_safe, (mailbox, mailbox_doubt)) = {
            let inner = self.lock_state();
            let group = inner.group.as_ref();
            (group.map(device_sync::notices).unwrap_or_default(), group.map(device_sync::passkeys).unwrap_or_default(), group.is_none_or(Group::passkeys_are_safe),
                inner.vault.as_ref().zip(group).map_or((MailboxState::Off, false), |(v, g)| device_sync::mailbox_state(v, g)))
        };
        let peer = |p: device_sync::Peer| SyncPeer {
            id: p.id,
            name: p.name,
            synced_at: p.synced_at,
            added_by: p.added_by,
            brought: p.brought.into_iter().map(|b| SyncBrought { id: b.id, name: b.name }).collect(),
            split: p.split,
        };
        SyncState {
            state: state.to_owned(),
            peers: peers.into_iter().map(peer).collect(),
            invite,
            notices: notices.into_iter().map(|n| SyncNotice { added: n.added, passkey: n.passkey, name: n.name, by: n.by }).collect(),
            passkeys: passkeys.into_iter().map(|p| SyncPasskey { id: p.id, added_by: p.added_by }).collect(),
            passkeys_safe,
            passkeys_ready: passkey_prompt::ready(),
            mailbox: match mailbox {
                MailboxState::Off => "off",
                MailboxState::On => "on",
                MailboxState::Stale => "stale",
                MailboxState::Full => "full",
            }
            .to_owned(),
            mailbox_doubt,
            mailbox_ready: mailbox_origin().is_some(),
        }
    }

    /// 端末を足すためのコードを出す。初めてなら、先にパスキーを作ってもらう。`name` は、この端末の呼び名（ほかの端末に見せる）。
    pub fn sync_invite(&self, name: String) -> Result<String, MobileError> {
        let seed = match self.sync_seed()? {
            Some(seed) => seed,
            None => self.new_sync_seed()?,
        };
        if self.lock_state().group.is_none() {
            self.verify(tr!("端末間の同期を始める", "Start syncing across devices"))?;
            self.start_over_with(&seed, &name, None, false)?;
        }
        Ok(self.start_engine(&seed)?.start_invite())
    }

    /// 6 桁が相手の画面と同じだと、利用者が確かめた。パスキーで承認してもらってから、鍵を渡す。
    pub fn sync_invite_confirm(&self, code: String) -> Result<(), MobileError> {
        let engine = self.engine().ok_or(MobileError::Locked)?;
        if engine.confirm_invite(&code, prompt()).map_err(failure)? {
            Ok(())
        } else {
            Err(failure(SyncError::NotAMember))
        }
    }

    pub fn sync_invite_cancel(&self) {
        if let Some(engine) = self.engine() {
            engine.cancel_invite();
        }
    }

    /// ほかの端末からの知らせを待つ（最長 `seconds` 秒）。届いたら真。
    pub fn sync_wait(&self, seconds: u32) -> bool {
        let timeout = Duration::from_secs(u64::from(seconds));
        match self.engine() {
            Some(engine) => engine.wait_for_changes(timeout),
            None => {
                std::thread::sleep(timeout);
                false
            }
        }
    }

    /// 全ての相手から取り込む。一覧を読み直す必要があれば真。
    pub fn sync_pull(&self) -> Result<bool, MobileError> {
        let Some(engine) = self.engine() else { return Ok(false) };
        let report = engine.sync_all(receive_reason()).map_err(failure)?;
        self.restart_if_needed(&engine)?;
        if report.rekeyed {
            self.drop_stale_shares()?;
        }
        Ok(report.imported > 0 || report.rekeyed)
    }

    /// 「ほかの端末が端末を足した・外した」という知らせを、利用者が確かめた。
    pub fn sync_notices_seen(&self) -> Result<(), MobileError> {
        let mut inner = self.lock_state();
        let Inner { vault, group } = &mut *inner;
        match (vault.as_ref(), group.as_mut()) {
            (Some(vault), Some(group)) => group.clear_notices(vault.store()).and_then(|()| group.clear_mailbox_doubt(vault.store())).map_err(failure),
            _ => Ok(()),
        }
    }

    /// NoHack のクラウドを使うか・やめるか。パスキーを求める。
    pub fn sync_mailbox(&self, on: bool) -> Result<(), MobileError> {
        let engine = self.engine().ok_or(MobileError::Locked)?;
        if on && mailbox_origin().is_none() {
            return Err(failure(SyncError::MailboxUnreachable));
        }
        engine.use_mailbox(on, prompt()).map_err(failure)?;
        // つなぎ方を変える前に、ほかの端末に知らせる。
        engine.announce();
        self.restart_if_needed(&engine)?;
        self.changed();
        Ok(())
    }

    /// パスキーを足す。
    pub fn sync_passkey_add(&self) -> Result<(), MobileError> {
        self.engine().ok_or(MobileError::Locked)?.add_passkey(prompt()).map_err(failure)?;
        self.changed();
        Ok(())
    }

    /// パスキーを外す。最後の 1 つは外せない。
    pub fn sync_passkey_remove(&self, id: String) -> Result<(), MobileError> {
        self.engine().ok_or(MobileError::Locked)?.remove_passkey(&id, prompt()).map_err(failure)?;
        self.changed();
        Ok(())
    }

    /// 端末を外し（何台でも一度に）、鍵を全て作り直して、復旧断片を預け直す。パスキーを求める。
    pub fn sync_remove(&self, ids: Vec<String>) -> Result<RecoveryInfo, MobileError> {
        let engine = self.engine().ok_or(MobileError::Locked)?;
        // 相手の新しい変更を先に取り込む。つながらなくても続ける（失くした端末のことが多い）。
        let _ = self.sync_pull();
        let renewed = engine.renew(&ids, prompt()).map_err(failure)?;
        let info = self.place_shares(&self.vault_id()?, renewed.shares)?;
        self.changed();
        Ok(info)
    }

    /// 新しい端末の側: 相手のコードで参加を始め、見比べる 6 桁を返す。
    pub fn sync_join_start(&self, code: String, name: String) -> Result<SyncJoin, MobileError> {
        if Vault::<Platform>::exists(&self.path()) {
            return Err(MobileError::failed(tr!("この端末には既に Vault があります。", "This device already has a vault.")));
        }
        if !device_sync::is_invite_code(&code) {
            return Err(failure(SyncError::NotFound));
        }
        let seed = self.new_sync_seed()?;
        let join = Join::start(&platform()?, PROTECTION, &code, &seed, &name, connectivity()).map_err(failure)?;
        let view = SyncJoin { name: join.inviter_name.clone(), code: join.check.clone() };
        *lock(&self.sync.joining) = Some(join);
        Ok(view)
    }

    /// 新しい端末の側: 6 桁を確かめた。相手の確認を待って Vault を作り、項目を取り込む。
    pub fn sync_join_finish(&self) -> Result<(), MobileError> {
        let join = lock(&self.sync.joining).take().ok_or_else(|| failure(SyncError::NotReady))?;
        let seed = self.sync_seed()?.ok_or_else(|| failure(SyncError::NotReady))?;
        let reason = tr!("この端末で Vault を使えるようにする", "Set up your vault on this device");
        let (vault, group) = join.finish(&self.path(), platform()?, reason).map_err(failure)?;
        *self.lock_state() = Inner { vault: Some(vault), group: Some(group) };
        self.start_engine(&seed)?;
        // 取り込めなくても、参加は済んでいる。見回りが続ける。
        let _ = self.sync_pull();
        Ok(())
    }

    pub fn sync_join_cancel(&self) {
        *lock(&self.sync.joining) = None;
    }

    /// 名簿が分かれたとき、別の端末に勝手に外されたとき: この端末を正しいものとして、名簿と鍵を作り直す。ほかの端末は足し直す。
    /// `new_passkey` は、登録済みのパスキーを全て失ったとき。新しいパスキーでやり直す。
    pub fn sync_reset(&self, name: String, new_passkey: bool) -> Result<RecoveryInfo, MobileError> {
        self.verify(tr!("端末の一覧と鍵を作り直す", "Reset your device list and keys"))?;
        let seed = self.sync_seed()?.ok_or(MobileError::Locked)?;
        let passkeys = self.lock_state().group.as_ref().filter(|_| !new_passkey).map(|g| g.passkeys().to_vec());
        let shares = self.start_over_with(&seed, &name, passkeys, true);
        // 失敗しても、前の名簿で続ける。
        self.start_engine(&seed)?;
        let shares = shares?;
        self.place_shares(&self.vault_id()?, shares)
    }

    /// 外された端末・名簿が分かれた端末で、最初の画面からやり直す（もう一度参加できるようにする）。
    /// 今の Vault は消さずに、別の名前のファイルにして残す。
    pub fn sync_start_over(&self) -> Result<(), MobileError> {
        if !self.lock_state().group.as_ref().is_some_and(|g| g.is_forked() || !g.is_member()) {
            return Err(MobileError::failed(tr!("この端末は同期を続けられます。やり直す必要はありません。", "This device can keep syncing. There's no need to start over.")));
        }
        self.verify(tr!("この端末の設定をやり直す", "Start over on this device"))?;
        self.close();
        let at = crate::now();
        // 本体を先に移すと、残りが別の Vault のものと取り違えられる。付属のファイルから移す。
        for suffix in ["-wal", "-shm", ""] {
            let from = self.dir.join(format!("vault.db{suffix}"));
            if from.exists() {
                std::fs::rename(&from, self.dir.join(format!("vault-old-{at}.db{suffix}")))
                    .map_err(|_| MobileError::failed(tr!("Vault のファイルを移せませんでした。", "Couldn't move the vault file.")))?;
            }
        }
        kit::clear_pending(&self.dir);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ItemForm;
    use std::time::Instant;

    fn form(title: &str, password: &str) -> ItemForm {
        ItemForm { title: title.into(), username: "me".into(), url: "https://example.com".into(), password: password.into(), notes: String::new(), totp: String::new() }
    }

    fn until(what: &str, mut done: impl FnMut() -> bool) {
        let start = Instant::now();
        while !done() {
            assert!(start.elapsed() < Duration::from_secs(20), "timed out: {what}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    #[test]
    fn two_phones_share_items_open_alone_and_one_can_be_removed() {
        let root = std::env::temp_dir().join(format!("nohack-mobile-sync-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root);
        let open = |name: &str| MobileVault::new(root.join(name).to_string_lossy().into_owned()).unwrap();
        let (old, new) = (open("old"), open("new"));
        old.create().unwrap();
        old.add(form("GitHub", "first")).unwrap();
        old.sync_resume().unwrap();
        assert_eq!(old.sync_state().state, "off");

        let code = old.sync_invite("Old phone".into()).unwrap();
        assert!(qr_modules(code.clone()).is_some_and(|q| q.dark.len() == (q.size * q.size) as usize));
        assert!(new.sync_join_start("nonsense".into(), "New phone".into()).is_err());
        let join = new.sync_join_start(code, "New phone".into()).unwrap();
        assert_eq!(join.name, "Old phone");
        until("the 6 digits", || old.sync_state().invite.is_some_and(|i| i.state == "check"));
        let shown = old.sync_state().invite.unwrap();
        assert_eq!((shown.name.as_str(), &shown.code), ("New phone", &join.code));
        assert!(old.sync_invite_confirm("000000x".into()).is_err());
        old.sync_invite_confirm(shown.code).unwrap();
        new.sync_join_finish().unwrap();
        assert_eq!(new.list().unwrap().len(), 1);
        assert_eq!(new.sync_state().peers[0].name, "Old phone");

        // 片方で変えると、もう片方に届く。相手が施錠していても、単独で開ける。
        let id = new.list().unwrap()[0].id.clone();
        new.update(id.clone(), form("GitHub", "second")).unwrap();
        until("the change", || old.sync_pull().is_ok() && old.reveal(id.clone()).unwrap().password == "second");
        // 片方ずつ開き直す（直接の接続だけの設定では、両方が同時に変わると互いの住所が分からなくなる）。
        new.lock();
        new.unlock().unwrap();
        assert_eq!(new.reveal(id.clone()).unwrap().password, "second");
        new.sync_resume().unwrap();
        new.sync_pull().unwrap();
        old.lock();
        assert_eq!(new.reveal(id.clone()).unwrap().password, "second");

        // 開き直しても続きから。新しい端末を外すと、あとの変更は届かない。
        old.unlock().unwrap();
        old.sync_resume().unwrap();
        assert_eq!(old.sync_state().state, "on");
        assert!(old.sync_start_over().is_err());
        old.sync_pull().unwrap();
        let lost = old.sync_state().peers[0].id.clone();
        old.sync_remove(vec![lost]).unwrap();
        old.update(id.clone(), form("GitHub", "third")).unwrap();
        until("the removal", || new.sync_pull().is_err() || new.sync_state().state == "removed");
        assert_eq!(new.reveal(id.clone()).unwrap().password, "second");
        assert_eq!(old.reveal(id).unwrap().password, "third");
        new.sync_start_over().unwrap();
        assert!(!new.status().exists);

        // 復旧の備えの作り直しも、同期の仕組みを通る。
        old.refresh_recovery().unwrap();
        // 最後の 1 つのパスキーは外せない。パスキーを失くしても、端末があれば作り直せる。
        let state = old.sync_state();
        assert_eq!((state.passkeys.len(), state.passkeys_safe), (1, false));
        assert!(old.sync_passkey_remove(state.passkeys[0].id.clone()).is_err());
        old.sync_reset("Old phone".into(), true).unwrap();
        assert_eq!(old.reveal(old.list().unwrap()[0].id.clone()).unwrap().password, "third");
        old.lock();
        let _ = std::fs::remove_dir_all(&root);
    }
}
