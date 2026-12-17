//! Windows の鍵の守り: TPM 2.0 と Windows Hello。
//!
//! 鍵そのものの形は [`crate::wrapped`]。ここは、鍵を包むための値を 2 つ用意する。
//!
//! - 端末の値: TPM の中にある RSA 鍵（取り出せない）で、決まった入力に署名した結果。
//!   署名は RSASSA-PKCS1-v1_5 なので、同じ入力には同じ値が返る。TPM のない端末では
//!   [`HardwareError::Unavailable`] を返す。ソフトウェアの鍵には切り替えない。
//! - 本人確認の値: Windows Hello の鍵で署名した結果。Windows が PIN・指紋・顔で本人を
//!   確かめたあとにしか返らない。Hello を設定していない端末では、本人確認つきの鍵を作れない。
//!
//! Windows Hello の確認画面には、アプリから説明文を渡せない。`reason` は使わない。
//!
//! Hello の PIN を「リセット」すると Hello の鍵が作り直され、本人確認つきの鍵は開けなくなる
//! （復旧断片から復旧する）。PIN の変更や、指紋・顔の追加では変わらない。
//!
//! 未監査。実機での検証もまだ。

use std::sync::{Mutex, OnceLock};
use std::time::Duration;

use sha2::{Digest, Sha256};
use windows::core::{w, Array, HSTRING, PCWSTR};
use windows::Security::Credentials::{
    KeyCredential, KeyCredentialCreationOption, KeyCredentialManager, KeyCredentialStatus,
};
use windows::Security::Cryptography::CryptographicBuffer;
use windows::Win32::Foundation::NTE_EXISTS;
use windows::Win32::Security::Cryptography::{
    NCryptCreatePersistedKey, NCryptFinalizeKey, NCryptFreeObject, NCryptOpenKey, NCryptOpenStorageProvider,
    NCryptSetProperty, NCryptSignHash, BCRYPT_PKCS1_PADDING_INFO, BCRYPT_RSA_ALGORITHM, BCRYPT_SHA256_ALGORITHM,
    CERT_KEY_SPEC, MS_PLATFORM_CRYPTO_PROVIDER, NCRYPT_ALLOW_SIGNING_FLAG, NCRYPT_FLAGS, NCRYPT_HANDLE,
    NCRYPT_KEY_HANDLE, NCRYPT_KEY_USAGE_PROPERTY, NCRYPT_LENGTH_PROPERTY, NCRYPT_PAD_PKCS1_FLAG, NCRYPT_PROV_HANDLE,
    NCRYPT_SILENT_FLAG,
};
use windows::Win32::System::WinRT::{RoInitialize, RO_INIT_MULTITHREADED};
use windows::Win32::UI::WindowsAndMessaging::{FindWindowW, SetForegroundWindow};
use zeroize::Zeroizing;

use crate::wrapped::{DeviceBinding, WrappedKeys, CHALLENGE_LEN};
use crate::HardwareError;

/// TPM の中に置く、このアプリ用の鍵の名前（Windows の利用者ごとに別の鍵になる）。
const DEVICE_KEY_NAME: PCWSTR = w!("NoHack device binding v1");
/// Windows Hello の鍵の名前。
const HELLO_KEY_NAME: &str = "NoHack";
const RSA_BITS: u32 = 2048;
const SIGNATURE_LEN: usize = (RSA_BITS / 8) as usize;

const DEVICE_LABEL: &[u8] = b"nohack/windows/device-secret/v1";
const USER_LABEL: &[u8] = b"nohack/windows/user-secret/v1";

/// Windows の鍵ストア。
pub type WindowsKeys = WrappedKeys<TpmHello>;

impl WindowsKeys {
    /// TPM が使えなければ `Unavailable`。初めて呼んだときは TPM の中に鍵を作るので、数秒から
    /// 数十秒かかることがある。
    pub fn new() -> Result<Self, HardwareError> {
        device_key()?;
        Ok(WrappedKeys::with_binding(TpmHello(())))
    }

    /// Windows Hello が設定されていて、本人確認つきの鍵を作れるか。
    pub fn user_verification_available() -> bool {
        on_worker(|| Ok(hello_supported())).unwrap_or(false)
    }
}

/// TPM と Windows Hello。
pub struct TpmHello(());

/// TPM の鍵のハンドル。プロセスが終わるまで開いたままにする。TPM の操作は 1 つずつ行う。
struct DeviceKey(Mutex<NCRYPT_KEY_HANDLE>);

fn device_key() -> Result<&'static DeviceKey, HardwareError> {
    static KEY: OnceLock<Result<DeviceKey, HardwareError>> = OnceLock::new();
    KEY.get_or_init(|| open_or_create_device_key().map(|key| DeviceKey(Mutex::new(key))))
        .as_ref()
        .map_err(Clone::clone)
}

/// TPM の鍵を開く。なければ作る。TPM がない・使えないときは `Unavailable`。
fn open_or_create_device_key() -> Result<NCRYPT_KEY_HANDLE, HardwareError> {
    let mut provider = NCRYPT_PROV_HANDLE::default();
    // SAFETY: provider は有効な書き込み先。名前は静的な文字列。
    unsafe { NCryptOpenStorageProvider(&mut provider, MS_PLATFORM_CRYPTO_PROVIDER, 0) }
        .map_err(|_| HardwareError::Unavailable)?;
    let result = open_or_create_in(provider);
    // SAFETY: provider は上で開いたハンドル。鍵のハンドルは provider を閉じても使える。
    let _ = unsafe { NCryptFreeObject(NCRYPT_HANDLE(provider.0)) };
    result
}

fn open_or_create_in(provider: NCRYPT_PROV_HANDLE) -> Result<NCRYPT_KEY_HANDLE, HardwareError> {
    let mut key = NCRYPT_KEY_HANDLE::default();
    // SAFETY: key は有効な書き込み先。provider は開いたハンドル。
    if unsafe { NCryptOpenKey(provider, &mut key, DEVICE_KEY_NAME, CERT_KEY_SPEC(0), NCRYPT_SILENT_FLAG) }.is_ok() {
        return Ok(key);
    }
    // SAFETY: 同上。
    match unsafe { NCryptCreatePersistedKey(provider, &mut key, BCRYPT_RSA_ALGORITHM, DEVICE_KEY_NAME, CERT_KEY_SPEC(0), NCRYPT_FLAGS(0)) } {
        Ok(()) => {}
        // 別のプロセスが先に作った。開き直す。
        Err(e) if e.code() == NTE_EXISTS => {
            // SAFETY: 同上。
            return unsafe { NCryptOpenKey(provider, &mut key, DEVICE_KEY_NAME, CERT_KEY_SPEC(0), NCRYPT_SILENT_FLAG) }
                .map(|()| key)
                .map_err(|_| HardwareError::Unavailable);
        }
        Err(_) => return Err(HardwareError::Unavailable),
    }
    let finalize = || -> windows::core::Result<()> {
        // SAFETY: key は作りかけの鍵のハンドル。値はどちらも 4 バイトの整数。
        unsafe {
            NCryptSetProperty(NCRYPT_HANDLE(key.0), NCRYPT_LENGTH_PROPERTY, &RSA_BITS.to_le_bytes(), NCRYPT_FLAGS(0))?;
            NCryptSetProperty(NCRYPT_HANDLE(key.0), NCRYPT_KEY_USAGE_PROPERTY, &NCRYPT_ALLOW_SIGNING_FLAG.to_le_bytes(), NCRYPT_FLAGS(0))?;
            NCryptFinalizeKey(key, NCRYPT_SILENT_FLAG)
        }
    };
    if finalize().is_err() {
        // SAFETY: key は上で得たハンドル。作りかけの鍵は保存されない。
        let _ = unsafe { NCryptFreeObject(NCRYPT_HANDLE(key.0)) };
        return Err(HardwareError::Unavailable);
    }
    Ok(key)
}

fn labelled(label: &[u8], challenge: &[u8; CHALLENGE_LEN]) -> Vec<u8> {
    [label, &[0u8][..], challenge].concat()
}

impl DeviceBinding for TpmHello {
    fn device_secret(&self, challenge: &[u8; CHALLENGE_LEN]) -> Result<Zeroizing<Vec<u8>>, HardwareError> {
        let key = device_key()?.0.lock().unwrap_or_else(|e| e.into_inner());
        let digest = Sha256::digest(labelled(DEVICE_LABEL, challenge));
        let padding = BCRYPT_PKCS1_PADDING_INFO { pszAlgId: BCRYPT_SHA256_ALGORITHM };
        let mut signature = Zeroizing::new(vec![0u8; SIGNATURE_LEN]);
        let mut written = 0u32;
        // SAFETY: padding は呼び出しのあいだ生きている。各バッファは渡した長さだけ有効。
        unsafe {
            NCryptSignHash(
                *key,
                Some(&padding as *const _ as *const core::ffi::c_void),
                &digest,
                Some(signature.as_mut_slice()),
                &mut written,
                NCRYPT_PAD_PKCS1_FLAG | NCRYPT_SILENT_FLAG,
            )
        }
        .map_err(|_| HardwareError::Operation)?;
        if written as usize != SIGNATURE_LEN {
            return Err(HardwareError::Operation);
        }
        Ok(signature)
    }

    fn user_secret(&self, challenge: &[u8; CHALLENGE_LEN], _reason: &str) -> Result<Zeroizing<Vec<u8>>, HardwareError> {
        let message = labelled(USER_LABEL, challenge);
        on_worker(move || hello_sign(&message))
    }
}

/// WinRT の呼び出しを、専用のスレッドで行う。呼び出し元のスレッドの種類（画面のスレッドか
/// どうか）に左右されないようにするため。
fn on_worker<T: Send + 'static>(f: impl FnOnce() -> Result<T, HardwareError> + Send + 'static) -> Result<T, HardwareError> {
    std::thread::spawn(move || {
        // SAFETY: このスレッドでは初めての初期化。失敗（初期化済み）は無視してよい。
        let _ = unsafe { RoInitialize(RO_INIT_MULTITHREADED) };
        f()
    })
    .join()
    .map_err(|_| HardwareError::Operation)?
}

fn hello_supported() -> bool {
    KeyCredentialManager::IsSupportedAsync().and_then(|op| op.join()).unwrap_or(false)
}

fn status_error(status: KeyCredentialStatus) -> HardwareError {
    match status {
        KeyCredentialStatus::UserCanceled
        | KeyCredentialStatus::UserPrefersPassword
        | KeyCredentialStatus::SecurityDeviceLocked => HardwareError::UserVerification,
        _ => HardwareError::Operation,
    }
}

/// このアプリの Hello の鍵を開く。なければ作る（作るときにも Windows が本人を確かめる）。
fn hello_credential() -> Result<KeyCredential, HardwareError> {
    let failed = |_| HardwareError::Operation;
    let name = HSTRING::from(HELLO_KEY_NAME);
    let open = || -> Result<(KeyCredentialStatus, Option<KeyCredential>), HardwareError> {
        let opened = KeyCredentialManager::OpenAsync(&name).and_then(|op| op.join()).map_err(failed)?;
        let status = opened.Status().map_err(failed)?;
        let credential = if status == KeyCredentialStatus::Success { Some(opened.Credential().map_err(failed)?) } else { None };
        Ok((status, credential))
    };
    match open()? {
        (_, Some(credential)) => return Ok(credential),
        (KeyCredentialStatus::NotFound, None) => {}
        (status, None) => return Err(status_error(status)),
    }
    focus_hello_prompt();
    let created = KeyCredentialManager::RequestCreateAsync(&name, KeyCredentialCreationOption::FailIfExists)
        .and_then(|op| op.join())
        .map_err(failed)?;
    match created.Status().map_err(failed)? {
        KeyCredentialStatus::Success => created.Credential().map_err(failed),
        KeyCredentialStatus::CredentialAlreadyExists => match open()? {
            (_, Some(credential)) => Ok(credential),
            (status, None) => Err(status_error(status)),
        },
        status => Err(status_error(status)),
    }
}

fn hello_sign(message: &[u8]) -> Result<Zeroizing<Vec<u8>>, HardwareError> {
    let failed = |_| HardwareError::Operation;
    if !hello_supported() {
        return Err(HardwareError::Unavailable);
    }
    let credential = hello_credential()?;
    let data = CryptographicBuffer::CreateFromByteArray(message).map_err(failed)?;
    focus_hello_prompt();
    let signed = credential.RequestSignAsync(&data).and_then(|op| op.join()).map_err(failed)?;
    let status = signed.Status().map_err(failed)?;
    if status != KeyCredentialStatus::Success {
        return Err(status_error(status));
    }
    let buffer = signed.Result().map_err(failed)?;
    let mut bytes = Array::<u8>::new();
    CryptographicBuffer::CopyToByteArray(&buffer, &mut bytes).map_err(failed)?;
    if bytes.is_empty() {
        return Err(HardwareError::Operation);
    }
    Ok(Zeroizing::new(bytes.to_vec()))
}

/// Windows Hello の確認画面は、デスクトップアプリから呼ぶと他のウィンドウの後ろに出ることがある。
/// しばらくのあいだ探して、見つけたら前に出す。できなくても確認そのものには影響しない。
fn focus_hello_prompt() {
    std::thread::spawn(|| {
        for _ in 0..20 {
            std::thread::sleep(Duration::from_millis(150));
            // SAFETY: クラス名は静的な文字列。見つからなければエラーが返るだけ。
            if let Ok(window) = unsafe { FindWindowW(w!("Credential Dialog Xaml Host"), PCWSTR::null()) } {
                // SAFETY: window は上で得たウィンドウ。失敗しても害はない。
                let _ = unsafe { SetForegroundWindow(window) };
                return;
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use rand_core::OsRng;

    use super::*;
    use crate::sealing::{open_on_device, seal_to_device};
    use crate::{HardwareKeyProvider, KeyProtection, KeyPurpose};

    /// TPM のない機器（CI の仮想マシンなど）ではテストを飛ばす。本人確認つきの鍵は、
    /// 画面の前に人が要るので、ここでは試さない。
    fn provider() -> Option<WindowsKeys> {
        match WindowsKeys::new() {
            Ok(keys) => Some(keys),
            Err(e) => {
                eprintln!("TPM is not available here ({e}); skipping");
                None
            }
        }
    }

    #[test]
    fn the_device_secret_is_stable() {
        let Some(_) = provider() else { return };
        let binding = TpmHello(());
        let a = binding.device_secret(&[7; CHALLENGE_LEN]).unwrap();
        let b = binding.device_secret(&[7; CHALLENGE_LEN]).unwrap();
        let c = binding.device_secret(&[8; CHALLENGE_LEN]).unwrap();
        assert_eq!(a.len(), SIGNATURE_LEN);
        assert_eq!(*a, *b);
        assert_ne!(*a, *c);
    }

    #[test]
    fn device_only_keys_sign_and_seal() {
        let Some(keys) = provider() else { return };
        let signing = keys.generate(KeyPurpose::Signing, KeyProtection::DeviceOnly).unwrap();
        let der = keys.sign(&signing, b"hello", "test").unwrap();
        let verifying = VerifyingKey::from_sec1_bytes(&keys.public_key(&signing).unwrap()).unwrap();
        verifying.verify(b"hello", &Signature::from_der(&der).unwrap()).unwrap();

        let agreement = keys.generate(KeyPurpose::KeyAgreement, KeyProtection::DeviceOnly).unwrap();
        let sealed = seal_to_device(&keys, &agreement, b"", b"aad", b"secret", &mut OsRng).unwrap();
        assert_eq!(open_on_device(&keys, &agreement, b"", b"aad", &sealed, "test").unwrap().as_slice(), b"secret");
    }
}
