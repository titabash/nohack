//! 機能解除型のライセンストークン（設計書 §15）。
//!
//! 発行者は購入証明を確認したうえで、期限付きのトークンに署名する（COSE_Sign1 / EdDSA）。
//! 端末は発行者の公開鍵だけでオフライン検証する。顧客を特定する情報は含めない。
//! トークンは利用者が作ったライセンス鍵に結び付け、端末は秘密鍵の所持を示して使う。
//!
//! ライセンスの検証結果は有料機能の表示・解除にだけ使う。Vault の復号、端末の登録、
//! 更新の検証とは鍵も経路も共有しない。失効しても既存データへのアクセスは妨げない。
//!
//! 未監査の PoC。購入証明の検証、二重発行の防止、即時失効、時計の巻き戻し対策は含まない。

#![forbid(unsafe_code)]

use coset::{iana, CborSerializable, CoseSign1, CoseSign1Builder, HeaderBuilder};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};

const POSSESSION_DOMAIN: &[u8] = b"nohack/license/possession/v1";
/// COSE の external_aad。別用途の COSE 署名をライセンスとして通さないための分離。
const TOKEN_AAD: &[u8] = b"nohack/license/token/v1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum LicenseError {
    #[error("token is malformed")]
    Malformed,
    #[error("signature is invalid")]
    BadSignature,
    #[error("token was issued by or for someone else")]
    WrongIssuerOrAudience,
    #[error("token is not yet valid")]
    NotYetValid,
    #[error("token has expired")]
    Expired,
    #[error("proof of possession of the license key failed")]
    Possession,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LicenseClaims {
    pub version: u8,
    pub issuer: String,
    pub audience: String,
    /// 乱数の識別子。顧客情報から導出しない。
    pub license_id: String,
    pub plan: String,
    pub features: Vec<String>,
    pub issued_at: u64,
    pub expires_at: u64,
    /// 利用者が生成したライセンス鍵（Ed25519 公開鍵）。
    pub license_public_key: [u8; 32],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LicenseStatus {
    Active,
    /// 期限は過ぎたが猶予期間内。更新を促す。
    Grace,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedLicense {
    pub claims: LicenseClaims,
    pub status: LicenseStatus,
}

impl VerifiedLicense {
    pub fn has_feature(&self, feature: &str) -> bool {
        self.claims.features.iter().any(|f| f == feature)
    }
}

/// 発行者としてトークンに署名する。
pub fn issue(issuer_key: &SigningKey, key_id: &[u8], claims: &LicenseClaims) -> Result<Vec<u8>, LicenseError> {
    let mut payload = Vec::new();
    ciborium::into_writer(claims, &mut payload).map_err(|_| LicenseError::Malformed)?;
    let protected = HeaderBuilder::new()
        .algorithm(iana::Algorithm::EdDSA)
        .key_id(key_id.to_vec())
        .build();
    CoseSign1Builder::new()
        .protected(protected)
        .payload(payload)
        .create_signature(TOKEN_AAD, |tbs| issuer_key.sign(tbs).to_bytes().to_vec())
        .build()
        .to_vec()
        .map_err(|_| LicenseError::Malformed)
}

/// 検証時に期待する値。
#[derive(Clone, Copy, Debug)]
pub struct Expectation<'a> {
    pub issuer_key: &'a VerifyingKey,
    pub issuer: &'a str,
    pub audience: &'a str,
    /// 現在時刻（UNIX 秒）。
    pub now: u64,
    /// 期限切れ後の猶予（秒）。
    pub grace_secs: u64,
}

/// トークンをオフライン検証する。
pub fn verify(token: &[u8], expect: Expectation<'_>) -> Result<VerifiedLicense, LicenseError> {
    let cose = CoseSign1::from_slice(token).map_err(|_| LicenseError::Malformed)?;
    if cose.protected.header.alg != Some(coset::Algorithm::Assigned(iana::Algorithm::EdDSA)) {
        return Err(LicenseError::Malformed);
    }
    cose.verify_signature(TOKEN_AAD, |sig, tbs| {
        let sig = Signature::from_slice(sig).map_err(|_| LicenseError::BadSignature)?;
        expect.issuer_key.verify_strict(tbs, &sig).map_err(|_| LicenseError::BadSignature)
    })?;
    let payload = cose.payload.as_deref().ok_or(LicenseError::Malformed)?;
    let claims: LicenseClaims = ciborium::from_reader(payload).map_err(|_| LicenseError::Malformed)?;
    if claims.version != 1 {
        return Err(LicenseError::Malformed);
    }
    if claims.issuer != expect.issuer || claims.audience != expect.audience {
        return Err(LicenseError::WrongIssuerOrAudience);
    }
    if expect.now < claims.issued_at {
        return Err(LicenseError::NotYetValid);
    }
    let status = if expect.now < claims.expires_at {
        LicenseStatus::Active
    } else if expect.now < claims.expires_at.saturating_add(expect.grace_secs) {
        LicenseStatus::Grace
    } else {
        return Err(LicenseError::Expired);
    };
    Ok(VerifiedLicense { claims, status })
}

fn possession_message(license_id: &str, challenge: &[u8]) -> Vec<u8> {
    let mut m = POSSESSION_DOMAIN.to_vec();
    m.extend_from_slice(&(license_id.len() as u64).to_le_bytes());
    m.extend_from_slice(license_id.as_bytes());
    m.extend_from_slice(challenge);
    m
}

/// ライセンス鍵の秘密鍵を持っていることを、相手が出した乱数に署名して示す。
pub fn prove_possession(license_key: &SigningKey, license_id: &str, challenge: &[u8]) -> [u8; 64] {
    license_key.sign(&possession_message(license_id, challenge)).to_bytes()
}

pub fn verify_possession(license: &VerifiedLicense, challenge: &[u8], proof: &[u8; 64]) -> Result<(), LicenseError> {
    let key = VerifyingKey::from_bytes(&license.claims.license_public_key).map_err(|_| LicenseError::Possession)?;
    key.verify_strict(
        &possession_message(&license.claims.license_id, challenge),
        &Signature::from_bytes(proof),
    )
    .map_err(|_| LicenseError::Possession)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    const DAY: u64 = 86_400;

    fn claims(license_key: &SigningKey) -> LicenseClaims {
        LicenseClaims {
            version: 1,
            issuer: "license.example".into(),
            audience: "nohack-client".into(),
            license_id: "f3a9c0de".into(),
            plan: "pro".into(),
            features: vec!["ai_authentication".into(), "multiple_vaults".into()],
            issued_at: 1_000_000,
            expires_at: 1_000_000 + 31 * DAY,
            license_public_key: license_key.verifying_key().to_bytes(),
        }
    }

    fn expect(issuer_key: &VerifyingKey, now: u64) -> Expectation<'_> {
        Expectation { issuer_key, issuer: "license.example", audience: "nohack-client", now, grace_secs: 30 * DAY }
    }

    #[test]
    fn issue_verify_and_feature_check() {
        let issuer = SigningKey::generate(&mut OsRng);
        let license_key = SigningKey::generate(&mut OsRng);
        let token = issue(&issuer, b"k1", &claims(&license_key)).unwrap();
        let vk = issuer.verifying_key();
        let lic = verify(&token, expect(&vk, 1_000_000 + DAY)).unwrap();
        assert_eq!(lic.status, LicenseStatus::Active);
        assert!(lic.has_feature("ai_authentication"));
        assert!(!lic.has_feature("team_sharing"));
    }

    #[test]
    fn expiry_grace_and_not_yet_valid() {
        let issuer = SigningKey::generate(&mut OsRng);
        let license_key = SigningKey::generate(&mut OsRng);
        let token = issue(&issuer, b"k1", &claims(&license_key)).unwrap();
        let vk = issuer.verifying_key();
        let end = 1_000_000 + 31 * DAY;
        assert_eq!(verify(&token, expect(&vk, end)).unwrap().status, LicenseStatus::Grace);
        assert_eq!(verify(&token, expect(&vk, end + 30 * DAY)), Err(LicenseError::Expired));
        assert_eq!(verify(&token, expect(&vk, 999_999)), Err(LicenseError::NotYetValid));
    }

    #[test]
    fn tampering_and_wrong_issuer_are_rejected() {
        let issuer = SigningKey::generate(&mut OsRng);
        let license_key = SigningKey::generate(&mut OsRng);
        let token = issue(&issuer, b"k1", &claims(&license_key)).unwrap();
        let vk = issuer.verifying_key();

        // plan を書き換えて署名し直さない
        let mut cose = CoseSign1::from_slice(&token).unwrap();
        let mut upgraded = claims(&license_key);
        upgraded.plan = "business".into();
        let mut payload = Vec::new();
        ciborium::into_writer(&upgraded, &mut payload).unwrap();
        cose.payload = Some(payload);
        let forged = cose.to_vec().unwrap();
        assert_eq!(verify(&forged, expect(&vk, 1_000_001)), Err(LicenseError::BadSignature));

        let other = SigningKey::generate(&mut OsRng).verifying_key();
        assert_eq!(verify(&token, expect(&other, 1_000_001)), Err(LicenseError::BadSignature));

        let mut wrong_aud = expect(&vk, 1_000_001);
        wrong_aud.audience = "another-product";
        assert_eq!(verify(&token, wrong_aud), Err(LicenseError::WrongIssuerOrAudience));
        assert_eq!(verify(b"not cose", expect(&vk, 1_000_001)), Err(LicenseError::Malformed));
    }

    #[test]
    fn copied_token_is_useless_without_the_license_key() {
        let issuer = SigningKey::generate(&mut OsRng);
        let license_key = SigningKey::generate(&mut OsRng);
        let token = issue(&issuer, b"k1", &claims(&license_key)).unwrap();
        let vk = issuer.verifying_key();
        let lic = verify(&token, expect(&vk, 1_000_001)).unwrap();

        let proof = prove_possession(&license_key, &lic.claims.license_id, b"nonce-1");
        assert!(verify_possession(&lic, b"nonce-1", &proof).is_ok());
        // 別の乱数への使い回し
        assert_eq!(verify_possession(&lic, b"nonce-2", &proof), Err(LicenseError::Possession));
        // トークンだけを写し取った者
        let thief = SigningKey::generate(&mut OsRng);
        let stolen = prove_possession(&thief, &lic.claims.license_id, b"nonce-1");
        assert_eq!(verify_possession(&lic, b"nonce-1", &stolen), Err(LicenseError::Possession));
    }
}
