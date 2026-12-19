//! 端末（iPhone）の署名による承認を、Iroh の上で運ぶ層。
//!
//! 役割は 2 つ。
//! - [`Host`]（Mac 側）: 端末の名簿・ペアリング・承認の要求を持ち、端末からの接続に応じる。
//! - [`PhoneLink`]（端末側）: Mac に接続して、ペアリング・要求の取得・署名の提出を行う。
//!   署名そのもの（Secure Enclave）は呼び出し側が行う。
//!
//! 信頼の置き方:
//! - 通信相手の識別子は Iroh の接続鍵（Ed25519）で、接続時に検証される。端末は、QR で受け取った Mac の
//!   識別子にだけつなぎ、Mac は、ペアリングで確認した端末の識別子の接続にだけ応じる。
//!   このため、要求に Mac の署名を別に付ける必要がない。
//! - 承認の権限は、端末の Secure Enclave 鍵（P-256）の署名にある。通信路の鍵が盗まれても、署名は偽造できない。
//! - 端末は、Mac が言うハッシュを信じず、要求の中身から計算し直して一致したものだけを扱う。
//! - ペアリングは、QR の 1 回限りの秘密、6 桁の確認コードの照合、Mac での利用者の確認の 3 つで成り立つ。
//!   確認コードは「約束してから明かす」方式で作る。Mac は乱数のハッシュ（約束）を QR に入れ、端末は
//!   自分の乱数を付けて参加し、Mac はそれを受けてから乱数を明かす。端末は約束と合うことを確かめる。
//!   どちらも相手の乱数を見てから自分の材料を選べないので、QR を差し替えて間に入った者が、鍵を
//!   作り直して同じ 6 桁を探すことはできない（当たる見込みは 1 回の試みにつき 100 万分の 1）。
//!
//! 承認のほかに、復旧のための 2 つのことも、同じ通信路で運ぶ。
//! - 復旧断片の預け入れ: 登録した端末は、ふだんの問い合わせのついでに、自分宛ての復旧断片
//!   （[`Deposit`]）を受け取り、自分の鍵で封印して保存してから、受け取ったと答える。Mac は、
//!   答えが来るまで [`Outbox`] に置いておき、来たら消す。あわせて、暗号化済みのバックアップも
//!   端末に写しておく（Mac を失ったときに、Vault のデータを端末から戻せるように）。
//! - スマートフォンからの復旧: Vault のない新しいパソコンが QR（[`RESTORE_OFFER_PREFIX`]）を出し、
//!   端末が読み取って、6 桁の確認コードを利用者が端末で確かめた後に、復旧断片とバックアップを送る。
//!   確認コードの作り方はペアリングと同じ（約束してから明かす）。
//!
//! 通信は端末側からの問い合わせ（ポーリング）だけで、Mac から端末へは接続しない。
//! アプリを閉じている間の通知（APNs）は別の層で行う。未監査。

#![forbid(unsafe_code)]

mod host;
mod outbox;
mod phone;
mod wire;

pub use host::{ApprovalGate, Host, LinkedDevice, PairingView, RestorePayload, RestoreView};
pub use outbox::{Outbox, OutboxStatus, SealedSlot};
pub use phone::{BackupFetch, PhoneLink};
pub use wire::{
    backup_hash, commitment, restore_sas, sas, BackupHead, Deposit, DepositState, Offer, OfferError, OfferKind, PairState, Refusal, RestoreState,
    SasInput, SecretText, WireView, ALPN, CHUNK_BYTES, MAX_BACKUP_BYTES, MAX_SHARES, NONCE_LEN, OFFER_PREFIX, RESTORE_OFFER_PREFIX,
};

pub use iroh::EndpointAddr;

/// つなぎ方。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Connectivity {
    /// リレーも名前解決も使わない。相手のアドレスを直接指定する（同じ LAN、検証用）。
    DirectOnly,
    /// n0 の公開リレーと名前解決を使う（NAT 越え）。
    PublicRelays,
}

#[derive(Debug, thiserror::Error)]
pub enum LinkError {
    #[error("failed to start the endpoint: {0}")]
    Bind(String),
    #[error("the other device could not be reached")]
    Unreachable,
    #[error("unexpected message")]
    Protocol,
    /// Mac が明かした乱数が、申し出（QR）にあった約束と合わない。
    #[error("the reply does not match the pairing code")]
    CommitmentMismatch,
    #[error("refused: {0:?}")]
    Refused(Refusal),
    #[error("no pairing in progress")]
    NoPairing,
    #[error("this device is already paired")]
    AlreadyPaired,
}

fn now_ms() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64)
}

pub(crate) fn endpoint_builder(c: Connectivity) -> iroh::endpoint::Builder {
    use iroh::endpoint::presets;
    match c {
        Connectivity::DirectOnly => iroh::Endpoint::builder(presets::Minimal),
        Connectivity::PublicRelays => iroh::Endpoint::builder(presets::N0),
    }
}
