//! 閾値公開鍵復号の PoC（Ristretto255 上の TDH2 型構成）。
//!
//! 設計書 §4: Advanced 以上では完全な復号鍵を単一端末に置かない。分散鍵生成（DKG）で
//! 鍵を作り、項目鍵（DEK）は閾値数の端末が出す復号シェアを合成して取り出す。
//! 閾値秘密鍵そのものは、鍵生成時にも復号時にもどの端末にも現れない。
//!
//! - [`dkg`] — Feldman VSS を全員が配る型の分散鍵生成（所持証明つき）
//! - [`tpke`] — ラベル付き閾値復号。暗号文と復号シェアの正当性を DLEQ 証明で検証する
//! - [`shamir`] — スカラー体上の多項式とラグランジュ係数
//!
//! 未監査の PoC。方式・実装とも第三者監査の対象であり、実際の認証情報に使わないこと。
//! 既知の制約は README の「PoC の限界」を参照。

#![forbid(unsafe_code)]

pub mod dkg;
pub mod shamir;
pub mod tpke;

mod dleq;

pub use curve25519_dalek::ristretto::RistrettoPoint;
pub use curve25519_dalek::scalar::Scalar;
pub use dleq::{DleqProof, SchnorrProof};

/// 参加者の識別子。多項式の評価点として使うため 0 は不可。
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ParticipantId(u16);

impl ParticipantId {
    pub fn new(id: u16) -> Option<Self> {
        (id != 0).then_some(Self(id))
    }

    pub fn get(self) -> u16 {
        self.0
    }

    pub(crate) fn scalar(self) -> Scalar {
        Scalar::from(u64::from(self.0))
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ThresholdError {
    #[error("invalid parameters: {0}")]
    InvalidParameters(&'static str),
    #[error("dealer {0} sent an invalid broadcast")]
    InvalidBroadcast(u16),
    #[error("dealer {0} sent a share that does not match its commitments")]
    InvalidShare(u16),
    #[error("ciphertext validity proof failed")]
    InvalidCiphertext,
    #[error("decryption share from participant {0} is invalid")]
    InvalidDecryptionShare(u16),
    #[error("need {needed} valid decryption shares, got {got}")]
    NotEnoughShares { needed: usize, got: usize },
    #[error("decryption failed")]
    Decrypt,
}
