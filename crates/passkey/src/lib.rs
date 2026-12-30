//! パスキー（WebAuthn の認証器の側）。
//!
//! 秘密鍵は Vault の項目に暗号化して入れる。Secure Enclave には入れない（端末から出せないので、
//! 同期も復旧もできなくなるため）。署名は ES256（P-256）、証明書は付けない（attestation `none`）。
//! 本人確認（Face ID など）は呼び出し側が済ませてから使う。ここでは UV を立てた認証データを作る。

use ciborium::Value;
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use rand_core::{CryptoRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// 認証データの旗。UP（在席）、UV（本人確認済み）、BE/BS（バックアップ可能・済み。Vault ごと同期・復旧できる）。
const UP: u8 = 0x01;
const UV: u8 = 0x04;
const BE: u8 = 0x08;
const BS: u8 = 0x10;
const AT: u8 = 0x40;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum PasskeyError {
    #[error("サイトの識別子が空です")]
    EmptyRelyingParty,
    #[error("認証データのハッシュは 32 バイトです")]
    BadClientDataHash,
    #[error("保存されている鍵が壊れています")]
    BadKey,
    /// NoHack の端末の一覧を守るパスキー。Vault と一緒に失くすと意味がないので、NoHack の中には作らない。
    #[error("NoHack 自身のパスキーは、NoHack には保存できません")]
    OwnAddress,
}

/// 1 つのパスキー。秘密鍵を含むので、Drop 時に消す。
#[derive(Clone, Serialize, Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct Passkey {
    pub credential_id: Vec<u8>,
    pub rp_id: String,
    pub user_handle: Vec<u8>,
    pub user_name: String,
    pub display_name: String,
    pub created_at: u64,
    private_key: Vec<u8>,
}

/// 作成の結果。OS に返す。
pub struct Registration {
    pub credential_id: Vec<u8>,
    pub attestation_object: Vec<u8>,
}

/// ログインの結果。OS に返す。
pub struct Assertion {
    pub credential_id: Vec<u8>,
    pub user_handle: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    /// DER 形式の ECDSA 署名
    pub signature: Vec<u8>,
}

fn rp_id_hash(rp_id: &str) -> [u8; 32] {
    Sha256::digest(rp_id.as_bytes()).into()
}

fn check_hash(client_data_hash: &[u8]) -> Result<(), PasskeyError> {
    if client_data_hash.len() == 32 { Ok(()) } else { Err(PasskeyError::BadClientDataHash) }
}

fn int(n: i64) -> Value {
    Value::Integer(n.into())
}

fn cbor(value: &Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::into_writer(value, &mut out).expect("writing CBOR to a Vec cannot fail");
    out
}

impl Passkey {
    /// 新しいパスキーを作り、OS に返す登録情報も作る。
    pub fn create(
        rp_id: &str,
        user_name: &str,
        display_name: &str,
        user_handle: &[u8],
        client_data_hash: &[u8],
        now: u64,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<(Passkey, Registration), PasskeyError> {
        let rp_id = rp_id.trim().to_lowercase();
        if rp_id.is_empty() {
            return Err(PasskeyError::EmptyRelyingParty);
        }
        if rp_id == protocol::passkey::RP_ID {
            return Err(PasskeyError::OwnAddress);
        }
        check_hash(client_data_hash)?;
        let key = SigningKey::random(&mut *rng);
        let mut credential_id = vec![0u8; 32];
        rng.fill_bytes(&mut credential_id);
        let passkey = Passkey {
            credential_id: credential_id.clone(),
            rp_id,
            user_handle: user_handle.to_vec(),
            user_name: user_name.to_owned(),
            display_name: display_name.to_owned(),
            created_at: now,
            private_key: key.to_bytes().to_vec(),
        };

        // 認証データ: rpIdHash | 旗 | 署名回数 | 認証器 ID(AAGUID) | 資格情報 ID の長さ | 資格情報 ID | 公開鍵(COSE)
        let mut auth = Vec::new();
        auth.extend_from_slice(&rp_id_hash(&passkey.rp_id));
        auth.push(UP | UV | BE | BS | AT);
        auth.extend_from_slice(&0u32.to_be_bytes());
        auth.extend_from_slice(&[0u8; 16]);
        auth.extend_from_slice(&(credential_id.len() as u16).to_be_bytes());
        auth.extend_from_slice(&credential_id);
        auth.extend_from_slice(&passkey.public_key_cose()?);

        let attestation_object = cbor(&Value::Map(vec![
            (Value::Text("fmt".into()), Value::Text("none".into())),
            (Value::Text("attStmt".into()), Value::Map(vec![])),
            (Value::Text("authData".into()), Value::Bytes(auth)),
        ]));
        Ok((passkey, Registration { credential_id, attestation_object }))
    }

    /// 他のパスワードマネージャーから受け取ったパスキー（FIDO の Credential Exchange）を作る。
    /// 秘密鍵は PKCS#8（DER）の P-256 だけを受け付ける。
    pub fn import(
        credential_id: &[u8],
        rp_id: &str,
        user_handle: &[u8],
        user_name: &str,
        display_name: &str,
        pkcs8_der: &[u8],
        created_at: u64,
    ) -> Result<Passkey, PasskeyError> {
        use p256::pkcs8::DecodePrivateKey;
        let rp_id = rp_id.trim().to_lowercase();
        if rp_id.is_empty() {
            return Err(PasskeyError::EmptyRelyingParty);
        }
        if credential_id.is_empty() {
            return Err(PasskeyError::BadKey);
        }
        let key = SigningKey::from_pkcs8_der(pkcs8_der).map_err(|_| PasskeyError::BadKey)?;
        Ok(Passkey {
            credential_id: credential_id.to_vec(),
            rp_id,
            user_handle: user_handle.to_vec(),
            user_name: user_name.to_owned(),
            display_name: display_name.to_owned(),
            created_at,
            private_key: key.to_bytes().to_vec(),
        })
    }

    fn signing_key(&self) -> Result<SigningKey, PasskeyError> {
        SigningKey::from_slice(&self.private_key).map_err(|_| PasskeyError::BadKey)
    }

    /// 公開鍵（COSE_Key、ES256 / P-256）。
    pub fn public_key_cose(&self) -> Result<Vec<u8>, PasskeyError> {
        let point = self.signing_key()?.verifying_key().to_encoded_point(false);
        let (x, y) = (point.x().ok_or(PasskeyError::BadKey)?, point.y().ok_or(PasskeyError::BadKey)?);
        Ok(cbor(&Value::Map(vec![
            (int(1), int(2)),    // kty: EC2
            (int(3), int(-7)),   // alg: ES256
            (int(-1), int(1)),   // crv: P-256
            (int(-2), Value::Bytes(x.to_vec())),
            (int(-3), Value::Bytes(y.to_vec())),
        ])))
    }

    /// ログインの署名。`client_data_hash` は OS が渡す（ブラウザが作った clientDataJSON のハッシュ）。
    pub fn assert(&self, client_data_hash: &[u8]) -> Result<Assertion, PasskeyError> {
        check_hash(client_data_hash)?;
        let mut auth = Vec::with_capacity(37);
        auth.extend_from_slice(&rp_id_hash(&self.rp_id));
        auth.push(UP | UV | BE | BS);
        auth.extend_from_slice(&0u32.to_be_bytes());
        let mut message = auth.clone();
        message.extend_from_slice(client_data_hash);
        let signature: Signature = self.signing_key()?.sign(&message);
        Ok(Assertion {
            credential_id: self.credential_id.clone(),
            user_handle: self.user_handle.clone(),
            authenticator_data: auth,
            signature: signature.to_der().as_bytes().to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::{signature::Verifier, VerifyingKey};
    use rand_core::OsRng;

    fn hash() -> Vec<u8> {
        Sha256::digest(b"{\"type\":\"webauthn.get\",\"challenge\":\"abc\"}").to_vec()
    }

    fn map_get<'a>(map: &'a [(Value, Value)], key: &str) -> &'a Value {
        &map.iter().find(|(k, _)| k.as_text() == Some(key)).unwrap().1
    }

    #[test]
    fn registration_is_well_formed() {
        let (pk, reg) = Passkey::create("Example.COM", "alice", "Alice", b"uid-1", &hash(), 100, &mut OsRng).unwrap();
        assert_eq!(pk.rp_id, "example.com");
        assert_eq!(reg.credential_id, pk.credential_id);

        let value: Value = ciborium::from_reader(&reg.attestation_object[..]).unwrap();
        let map = value.as_map().unwrap();
        assert_eq!(map_get(map, "fmt").as_text(), Some("none"));
        assert!(map_get(map, "attStmt").as_map().unwrap().is_empty());
        let auth = map_get(map, "authData").as_bytes().unwrap();

        assert_eq!(auth[..32], rp_id_hash("example.com"));
        assert_eq!(auth[32], UP | UV | BE | BS | AT);
        assert_eq!(auth[33..37], [0, 0, 0, 0]);
        assert_eq!(auth[37..53], [0u8; 16]);
        let len = u16::from_be_bytes([auth[53], auth[54]]) as usize;
        assert_eq!(&auth[55..55 + len], &pk.credential_id[..]);
        // 残りが公開鍵（COSE）
        assert_eq!(&auth[55 + len..], &pk.public_key_cose().unwrap()[..]);
    }

    #[test]
    fn assertion_verifies_against_the_public_key() {
        let (pk, _) = Passkey::create("example.com", "alice", "Alice", b"uid-1", &hash(), 100, &mut OsRng).unwrap();
        let a = pk.assert(&hash()).unwrap();
        assert_eq!(a.authenticator_data.len(), 37);
        assert_eq!(a.authenticator_data[32], UP | UV | BE | BS);
        assert_eq!(a.user_handle, b"uid-1");

        // 公開鍵は COSE から取り出して検証する（サイト側と同じ手順）
        let cose: Value = ciborium::from_reader(&pk.public_key_cose().unwrap()[..]).unwrap();
        let get = |label: i64| cose.as_map().unwrap().iter().find(|(k, _)| k.as_integer() == Some(label.into())).unwrap().1.clone();
        let mut sec1 = vec![4u8];
        sec1.extend_from_slice(get(-2).as_bytes().unwrap());
        sec1.extend_from_slice(get(-3).as_bytes().unwrap());
        let verifier = VerifyingKey::from_sec1_bytes(&sec1).unwrap();

        let mut message = a.authenticator_data.clone();
        message.extend_from_slice(&hash());
        let sig = Signature::from_der(&a.signature).unwrap();
        assert!(verifier.verify(&message, &sig).is_ok());

        // 別のチャレンジの署名は通らない
        let mut other = a.authenticator_data.clone();
        other.extend_from_slice(&Sha256::digest(b"another"));
        assert!(verifier.verify(&other, &sig).is_err());
    }

    #[test]
    fn survives_storage_round_trip() {
        let (pk, _) = Passkey::create("example.com", "alice", "Alice", b"uid-1", &hash(), 100, &mut OsRng).unwrap();
        let json = serde_json_like(&pk);
        assert_eq!(json.credential_id, pk.credential_id);
        assert!(json.assert(&hash()).is_ok());
    }

    // serde を通して複製できること（Vault には JSON で入る）を確かめる
    fn serde_json_like(pk: &Passkey) -> Passkey {
        let mut bytes = Vec::new();
        ciborium::into_writer(pk, &mut bytes).unwrap();
        ciborium::from_reader(&bytes[..]).unwrap()
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!(Passkey::create(" ", "a", "a", b"u", &hash(), 0, &mut OsRng).err(), Some(PasskeyError::EmptyRelyingParty));
        assert_eq!(Passkey::create("example.com", "a", "a", b"u", b"short", 0, &mut OsRng).err(), Some(PasskeyError::BadClientDataHash));
        // 端末の一覧を守るパスキーは、NoHack の中には作らせない。
        assert_eq!(Passkey::create(&protocol::passkey::RP_ID.to_uppercase(), "a", "a", b"u", &hash(), 0, &mut OsRng).err(), Some(PasskeyError::OwnAddress));
        let (pk, _) = Passkey::create("example.com", "a", "a", b"u", &hash(), 0, &mut OsRng).unwrap();
        assert!(pk.assert(b"short").is_err());
    }
}
