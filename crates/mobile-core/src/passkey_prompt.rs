//! OS のパスキーの画面。Swift と Kotlin の実装に頼む（端末の一覧の変更を、利用者に承認してもらう）。

use std::sync::{Arc, OnceLock};

use device_sync::{Authenticator, DevicePrompt, PasskeyProof, PasskeyPrompt, SyncError, RP_ID};

#[derive(Debug, thiserror::Error, uniffi::Error)]
pub enum PasskeyPromptError {
    /// 利用者が画面を閉じた。
    #[error("the user closed the passkey dialog")]
    Cancelled,
    #[error("passkeys are not available")]
    Unavailable,
}

impl From<uniffi::UnexpectedUniFFICallbackError> for PasskeyPromptError {
    fn from(_: uniffi::UnexpectedUniFFICallbackError) -> Self {
        Self::Unavailable
    }
}

impl From<PasskeyPromptError> for SyncError {
    fn from(e: PasskeyPromptError) -> Self {
        match e {
            PasskeyPromptError::Cancelled => Self::PasskeyCanceled,
            PasskeyPromptError::Unavailable => Self::PasskeyUnavailable,
        }
    }
}

/// パスキーの署名（WebAuthn の応答そのまま）。
#[derive(uniffi::Record)]
pub struct PasskeySignature {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub client_data: Vec<u8>,
    pub signature: Vec<u8>,
}

/// OS のパスキーの画面。画面のスレッドの外から呼ばれる。利用者の操作が終わるまで返さないこと。
#[uniffi::export(with_foreign)]
pub trait PlatformPasskeys: Send + Sync {
    /// パスキーを作り、attestationObject を返す。`existing` を持つ認証器には、重ねて作らない。
    fn create(&self, rp_id: String, name: String, user_id: Vec<u8>, challenge: Vec<u8>, existing: Vec<Vec<u8>>) -> Result<Vec<u8>, PasskeyPromptError>;
    /// `allowed` のどれかで署名してもらう。
    fn sign(&self, rp_id: String, challenge: Vec<u8>, allowed: Vec<Vec<u8>>) -> Result<PasskeySignature, PasskeyPromptError>;
}

static PASSKEYS: OnceLock<Arc<dyn PlatformPasskeys>> = OnceLock::new();

/// アプリの起動時に一度だけ呼ぶ。2 度目以降は無視する。
#[uniffi::export]
pub fn install_platform_passkeys(passkeys: Arc<dyn PlatformPasskeys>) {
    let _ = PASSKEYS.set(passkeys);
}

struct Installed;

fn owned(ids: &[&[u8]]) -> Vec<Vec<u8>> {
    ids.iter().map(|id| id.to_vec()).collect()
}

impl Authenticator for Installed {
    fn make(&self, user_id: &[u8], challenge: &[u8], existing: &[&[u8]]) -> Result<Vec<u8>, SyncError> {
        let os = PASSKEYS.get().ok_or(SyncError::PasskeyUnavailable)?;
        Ok(os.create(RP_ID.into(), "NoHack".into(), user_id.to_vec(), challenge.to_vec(), owned(existing))?)
    }

    fn ask(&self, challenge: &[u8], allowed: &[&[u8]]) -> Result<PasskeyProof, SyncError> {
        let os = PASSKEYS.get().ok_or(SyncError::PasskeyUnavailable)?;
        let s = os.sign(RP_ID.into(), challenge.to_vec(), owned(allowed))?;
        Ok(PasskeyProof { credential_id: s.credential_id, authenticator_data: s.authenticator_data, client_data: s.client_data, signature: s.signature })
    }
}

/// テストでは、同じ利用者のパスキーを、どの端末でも使う。
#[cfg(test)]
fn software() -> &'static protocol::passkey::software::SoftwarePasskey {
    static OWNER: OnceLock<protocol::passkey::software::SoftwarePasskey> = OnceLock::new();
    OWNER.get_or_init(|| protocol::passkey::software::SoftwarePasskey::new(&mut rand_core::OsRng))
}

pub(crate) fn prompt() -> &'static dyn PasskeyPrompt {
    #[cfg(test)]
    if PASSKEYS.get().is_none() {
        return software();
    }
    &DevicePrompt(Installed)
}

/// この版でパスキーを使えるか。
pub(crate) fn ready() -> bool {
    cfg!(test) || device_sync::passkeys_ready()
}
