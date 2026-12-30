//! Windows の webauthn.dll を呼ぶ。Windows では、アプリと住所（ドメイン）の関連付けを OS が確かめない。

use base64::Engine as _;
use windows::core::{HSTRING, PCWSTR};
use windows::Win32::Networking::WindowsWebServices::*;
use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;

use crate::{Error, NewPasskey, Signed};

/// COSE の ES256。
const ES256: i32 = -7;
/// 利用者が画面を閉じた（NTE_USER_CANCELLED と ERROR_CANCELLED）。
const CANCELLED: [u32; 2] = [0x8009_0036, 0x8007_04C7];
/// 画面を出したままにする時間。
const TIMEOUT_MS: u32 = 180_000;

fn failure(e: windows::core::Error) -> Error {
    if CANCELLED.contains(&(e.code().0 as u32)) {
        Error::Cancelled
    } else {
        Error::Unavailable
    }
}

/// ブラウザーが作るのと同じ形の clientDataJSON。
fn client_json(kind: &str, rp_id: &str, challenge: &[u8]) -> Vec<u8> {
    let challenge = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(challenge);
    format!(r#"{{"type":"{kind}","challenge":"{challenge}","origin":"https://{rp_id}","crossOrigin":false}}"#).into_bytes()
}

fn client_data(json: &[u8]) -> WEBAUTHN_CLIENT_DATA {
    WEBAUTHN_CLIENT_DATA {
        dwVersion: WEBAUTHN_CLIENT_DATA_CURRENT_VERSION,
        cbClientDataJSON: json.len() as u32,
        pbClientDataJSON: json.as_ptr().cast_mut(),
        pwszHashAlgId: WEBAUTHN_HASH_ALGORITHM_SHA_256,
    }
}

/// 資格情報の一覧。OS に渡す間、ポインターの先を持っておく。
struct List {
    _items: Vec<WEBAUTHN_CREDENTIAL_EX>,
    _pointers: Vec<*mut WEBAUTHN_CREDENTIAL_EX>,
    list: WEBAUTHN_CREDENTIAL_LIST,
}

fn list(ids: &[&[u8]]) -> List {
    let mut items: Vec<_> = ids
        .iter()
        .map(|id| WEBAUTHN_CREDENTIAL_EX {
            dwVersion: WEBAUTHN_CREDENTIAL_EX_CURRENT_VERSION,
            cbId: id.len() as u32,
            pbId: id.as_ptr().cast_mut(),
            pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
            dwTransports: 0,
        })
        .collect();
    let mut pointers: Vec<*mut _> = items.iter_mut().map(|item| item as *mut _).collect();
    let list = WEBAUTHN_CREDENTIAL_LIST { cCredentials: pointers.len() as u32, ppCredentials: pointers.as_mut_ptr() };
    List { _items: items, _pointers: pointers, list }
}

/// # Safety
/// `data` は `len` バイト読めること（`len` が 0 なら何でもよい）。
unsafe fn copy(data: *const u8, len: u32) -> Vec<u8> {
    if data.is_null() || len == 0 {
        return Vec::new();
    }
    std::slice::from_raw_parts(data, len as usize).to_vec()
}

pub fn create(new: &NewPasskey) -> Result<Vec<u8>, Error> {
    let (rp_id, name) = (HSTRING::from(new.rp_id), HSTRING::from(new.name));
    let json = client_json("webauthn.create", new.rp_id, new.challenge);
    let rp = WEBAUTHN_RP_ENTITY_INFORMATION {
        dwVersion: WEBAUTHN_RP_ENTITY_INFORMATION_CURRENT_VERSION,
        pwszId: PCWSTR(rp_id.as_ptr()),
        pwszName: PCWSTR(name.as_ptr()),
        pwszIcon: PCWSTR::null(),
    };
    let user = WEBAUTHN_USER_ENTITY_INFORMATION {
        dwVersion: WEBAUTHN_USER_ENTITY_INFORMATION_CURRENT_VERSION,
        cbId: new.user_id.len() as u32,
        pbId: new.user_id.as_ptr().cast_mut(),
        pwszName: PCWSTR(name.as_ptr()),
        pwszIcon: PCWSTR::null(),
        pwszDisplayName: PCWSTR(name.as_ptr()),
    };
    let mut parameter = WEBAUTHN_COSE_CREDENTIAL_PARAMETER {
        dwVersion: WEBAUTHN_COSE_CREDENTIAL_PARAMETER_CURRENT_VERSION,
        pwszCredentialType: WEBAUTHN_CREDENTIAL_TYPE_PUBLIC_KEY,
        lAlg: ES256,
    };
    let parameters = WEBAUTHN_COSE_CREDENTIAL_PARAMETERS { cCredentialParameters: 1, pCredentialParameters: &mut parameter };
    let mut existing = list(&new.existing);
    // SAFETY: 引数はどれも、この関数が終わるまで生きている。返った構造体は写してから解放する。
    unsafe {
        // 復旧でも同じパスキーを使えるように、使える Windows では PRF も頼む（構造体の第 6 版から）。
        let prf = WebAuthNGetApiVersionNumber() >= 7;
        let options = WEBAUTHN_AUTHENTICATOR_MAKE_CREDENTIAL_OPTIONS {
            dwVersion: if prf { 6 } else { 3 },
            dwTimeoutMilliseconds: TIMEOUT_MS,
            dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY,
            bRequireResidentKey: true.into(),
            dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
            dwAttestationConveyancePreference: WEBAUTHN_ATTESTATION_CONVEYANCE_PREFERENCE_NONE,
            pExcludeCredentialList: &mut existing.list,
            bEnablePrf: prf.into(),
            ..Default::default()
        };
        let made = WebAuthNAuthenticatorMakeCredential(GetForegroundWindow(), &rp, &user, &parameters, &client_data(&json), Some(&options)).map_err(failure)?;
        let attestation = copy((*made).pbAttestationObject, (*made).cbAttestationObject);
        WebAuthNFreeCredentialAttestation(Some(made));
        Ok(attestation)
    }
}

pub fn sign(rp_id: &str, challenge: &[u8], allowed: &[&[u8]]) -> Result<Signed, Error> {
    let json = client_json("webauthn.get", rp_id, challenge);
    let mut allowed = list(allowed);
    let options = WEBAUTHN_AUTHENTICATOR_GET_ASSERTION_OPTIONS {
        // 使える資格情報の一覧は、構造体の第 4 版から。
        dwVersion: 4,
        dwTimeoutMilliseconds: TIMEOUT_MS,
        dwAuthenticatorAttachment: WEBAUTHN_AUTHENTICATOR_ATTACHMENT_ANY,
        dwUserVerificationRequirement: WEBAUTHN_USER_VERIFICATION_REQUIREMENT_REQUIRED,
        pAllowCredentialList: &mut allowed.list,
        ..Default::default()
    };
    // SAFETY: `create` と同じ。
    unsafe {
        let made = WebAuthNAuthenticatorGetAssertion(GetForegroundWindow(), &HSTRING::from(rp_id), &client_data(&json), Some(&options)).map_err(failure)?;
        let signed = Signed {
            credential_id: copy((*made).Credential.pbId, (*made).Credential.cbId),
            authenticator_data: copy((*made).pbAuthenticatorData, (*made).cbAuthenticatorData),
            signature: copy((*made).pbSignature, (*made).cbSignature),
            client_data: json,
        };
        WebAuthNFreeAssertion(made);
        Ok(signed)
    }
}
