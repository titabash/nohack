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

use approval_link::{Connectivity, LinkError, Offer, OfferError, PairState, PhoneLink, Refusal};
use hardware_security::{HardwareError, HardwareKeyProvider, KeyHandle, KeyPurpose};
use p256::ecdsa::Signature;
use rand_core::{OsRng, RngCore};
use recovery_engine::placement::ShareStore;
use signed_approval::{signed_message, SubmitResult};
use vault_core::device_store::DeviceShareStore;

use crate::{platform, MobileError, PROTECTION};

const SEED: &str = "approvalphoneseed";
const MAC: &str = "approvalphonemac";
const KEY_FILE: &str = "approval-signing.key";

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

#[derive(uniffi::Object)]
pub struct ApprovalDevice {
    dir: PathBuf,
    rt: tokio::runtime::Runtime,
    link: Mutex<Option<Arc<PhoneLink>>>,
}

fn failed(message: &str) -> MobileError {
    MobileError::Failed { detail: message.to_owned() }
}

fn link_error(e: LinkError) -> MobileError {
    failed(match e {
        LinkError::Unreachable => i18n::tr!("パソコンに接続できません。パソコンで NoHack が起動しているか確かめてください。", "Cannot reach your computer. Check that NoHack is running on it."),
        LinkError::Refused(Refusal::NotPaired) => i18n::tr!("この端末は パソコンに登録されていません（失効された可能性があります）。", "This device is not registered with your computer (it may have been revoked)."),
        LinkError::Refused(Refusal::BadSecret | Refusal::NoSession) => i18n::tr!("この QR は使えません。パソコンで登録をやり直してください。", "This QR code cannot be used. Start the registration again on your computer."),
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
        OfferError::NotAnOffer => i18n::tr!("これは NoHack のペアリングの QR ではありません。", "This is not a NoHack pairing QR code."),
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
    fn connectivity() -> Connectivity {
        match std::env::var("NOHACK_P2P").as_deref() {
            Ok("direct") => Connectivity::DirectOnly,
            _ => Connectivity::PublicRelays,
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
        let link = self.rt.block_on(PhoneLink::from_saved_addr(&seed, &addr, Self::connectivity())).map_err(link_error)?;
        let link = Arc::new(link);
        *slot = Some(Arc::clone(&link));
        Ok(link)
    }

    fn call<T>(&self, f: impl std::future::Future<Output = Result<T, LinkError>>) -> Result<T, MobileError> {
        self.rt.block_on(async { tokio::time::timeout(Duration::from_secs(30), f).await }).map_err(|_| link_error(LinkError::Unreachable))?.map_err(link_error)
    }
}

#[uniffi::export]
impl ApprovalDevice {
    #[uniffi::constructor]
    pub fn new(data_dir: String) -> Result<Arc<Self>, MobileError> {
        let dir = Path::new(&data_dir).to_owned();
        std::fs::create_dir_all(&dir).map_err(|_| failed(i18n::tr!("データ置き場を作れません。", "Could not create the data folder.")))?;
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().map_err(|_| failed(i18n::tr!("通信を始められません。", "Could not start the connection.")))?;
        Ok(Arc::new(Self { dir, rt, link: Mutex::new(None) }))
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
        let key = provider.generate(KeyPurpose::Signing, PROTECTION).map_err(hw_error)?;
        let public = provider.public_key(&key).map_err(hw_error)?;
        let seed = self.seed()?;
        let link = Arc::new(self.rt.block_on(PhoneLink::from_offer(&seed, &offer, Self::connectivity())).map_err(link_error)?);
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
    pub fn pending(&self) -> Result<Vec<PendingApproval>, MobileError> {
        let link = self.connected()?;
        let (views, _dropped) = self.call(link.list())?;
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
    pub fn forget(&self) {
        *self.slot() = None;
        let _ = std::fs::remove_file(self.key_path());
        if let Ok(store) = self.store() {
            let _ = store.remove(MAC, 0);
        }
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
