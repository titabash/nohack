//! 端末の一覧の変更を認めるパスキー。
//!
//! 盗んだ端末だけでは一覧を変えられないように、変更には、今の一覧に載っているパスキーの署名も求める。
//! 署名は**各端末が自分で**確かめる。サーバーや、変更を運んできた端末の言うことは信じない。
//!
//! パスキーが署名するのは、次の一覧のハッシュから作ったチャレンジ。別の変更には使い回せない。

use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

/// パスキーの住所（RP ID）。**公開の前に、専用のドメインに決めること。** 決めたあとで変えると、登録済みの
/// パスキーは全て使えなくなる。このドメインには、アプリとの関連付けのファイル以外は何も置かない。
///
/// `.invalid` は実在しない住所（RFC 2606）。決めるまでは、どの OS でもパスキーを作れない。
pub const RP_ID: &str = "nohack.invalid";

/// 1 つの一覧に載せられるパスキーの数。
pub const MAX_PASSKEYS: usize = 8;
const MAX_CREDENTIAL_ID: usize = 1023;
const MAX_CLIENT_DATA: usize = 4096;
const MAX_AUTHENTICATOR_DATA: usize = 4096;
const CHALLENGE_DOMAIN: &[u8] = b"nohack/membership/passkey/v1";
const USER_PRESENT: u8 = 0x01;
const USER_VERIFIED: u8 = 0x04;

/// 一覧に載せるパスキー（公開情報）。
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Passkey {
    pub credential_id: Vec<u8>,
    /// P-256 の公開鍵（SEC1 の非圧縮形式、65 バイト）。
    pub public_key: Vec<u8>,
}

impl Passkey {
    pub(crate) fn is_valid(&self) -> bool {
        !self.credential_id.is_empty()
            && self.credential_id.len() <= MAX_CREDENTIAL_ID
            && self.public_key.len() == 65
            && VerifyingKey::from_sec1_bytes(&self.public_key).is_ok()
    }
}

/// パスキーの署名（WebAuthn の応答そのまま）。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PasskeyProof {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub client_data: Vec<u8>,
    /// DER 形式。
    pub signature: Vec<u8>,
}

impl PasskeyProof {
    /// 別の端末へ同期されているパスキーか（認証器の申告。表示にだけ使う）。
    pub fn is_backed_up(&self) -> bool {
        self.authenticator_data.get(32).is_some_and(|flags| flags & 0x10 != 0)
    }
}

#[derive(Deserialize)]
struct ClientData {
    #[serde(rename = "type")]
    kind: String,
    challenge: String,
    origin: String,
    #[serde(rename = "crossOrigin", default)]
    cross_origin: bool,
}

/// 一覧のハッシュに対する、パスキーへのチャレンジ。
pub fn challenge(config_hash: &[u8; 32]) -> [u8; 32] {
    Sha256::digest([CHALLENGE_DOMAIN, config_hash].concat()).into()
}

/// base64url（詰め物なし）。
pub fn base64url(bytes: &[u8]) -> String {
    const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, b| n << 8 | u32::from(*b)) << (8 * (3 - chunk.len()));
        for i in 0..=chunk.len() {
            out.push(char::from(ALPHABET[(n >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

/// NoHack のアプリが求めた署名か。
///
/// Apple の OS は `https://<住所>`、Android は `android:apk-key-hash:<署名の指紋>` を入れる。どのアプリが
/// 住所を使えるかは、住所に置いた関連付けのファイルを OS が確かめて決める。
fn origin_is_ours(origin: &str) -> bool {
    origin.strip_prefix("https://") == Some(RP_ID) || origin.starts_with("android:apk-key-hash:")
}

/// `passkeys` のどれかが、この一覧に署名しているか。
pub(crate) fn proves(proof: &PasskeyProof, passkeys: &[Passkey], config_hash: &[u8; 32]) -> bool {
    check(proof, passkeys, config_hash).is_some()
}

fn check(proof: &PasskeyProof, passkeys: &[Passkey], config_hash: &[u8; 32]) -> Option<()> {
    let passkey = passkeys.iter().find(|p| p.credential_id == proof.credential_id)?;
    if proof.client_data.len() > MAX_CLIENT_DATA || proof.authenticator_data.len() > MAX_AUTHENTICATOR_DATA {
        return None;
    }
    // 認証データ: 住所のハッシュ（32）| 旗（1）| 署名回数（4）| …
    let (rp, rest) = proof.authenticator_data.split_first_chunk::<32>()?;
    let flags = *rest.first().filter(|_| rest.len() >= 5)?;
    let wanted = USER_PRESENT | USER_VERIFIED;
    if rp[..] != Sha256::digest(RP_ID)[..] || flags & wanted != wanted {
        return None;
    }
    let client: ClientData = serde_json::from_slice(&proof.client_data).ok()?;
    if client.kind != "webauthn.get" || client.cross_origin || client.challenge != base64url(&challenge(config_hash)) || !origin_is_ours(&client.origin) {
        return None;
    }
    let message = [&proof.authenticator_data[..], &Sha256::digest(&proof.client_data)].concat();
    let key = VerifyingKey::from_sec1_bytes(&passkey.public_key).ok()?;
    key.verify(&message, &Signature::from_der(&proof.signature).ok()?).ok()
}

/// ソフトウェアのパスキー。テストと実証だけに使う。
#[cfg(any(test, feature = "insecure-software-passkeys"))]
pub mod software {
    use super::*;
    use p256::ecdsa::{signature::Signer, SigningKey};
    use rand_core::{CryptoRng, RngCore};

    #[derive(Clone)]
    pub struct SoftwarePasskey {
        key: SigningKey,
        id: Vec<u8>,
    }

    impl SoftwarePasskey {
        pub fn new(rng: &mut (impl RngCore + CryptoRng)) -> Self {
            let mut id = vec![0; 32];
            rng.fill_bytes(&mut id);
            Self { key: SigningKey::random(rng), id }
        }

        pub fn public(&self) -> Passkey {
            Passkey { credential_id: self.id.clone(), public_key: self.key.verifying_key().to_encoded_point(false).as_bytes().to_vec() }
        }

        pub fn sign(&self, challenge: &[u8; 32]) -> PasskeyProof {
            self.sign_as(challenge, RP_ID, USER_PRESENT | USER_VERIFIED, "webauthn.get", &format!("https://{RP_ID}"), false)
        }

        pub fn sign_as(&self, challenge: &[u8; 32], rp: &str, flags: u8, kind: &str, origin: &str, cross: bool) -> PasskeyProof {
            let client_data = format!(r#"{{"type":"{kind}","challenge":"{}","origin":"{origin}","crossOrigin":{cross}}}"#, base64url(challenge)).into_bytes();
            let authenticator_data = [&Sha256::digest(rp)[..], &[flags], &[0; 4]].concat();
            let signature: Signature = self.key.sign(&[&authenticator_data[..], &Sha256::digest(&client_data)].concat());
            PasskeyProof { credential_id: self.id.clone(), authenticator_data, client_data, signature: signature.to_der().as_bytes().to_vec() }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::software::SoftwarePasskey;
    use super::*;
    use rand_core::OsRng;

    #[test]
    fn base64url_matches_the_known_answers() {
        for (plain, coded) in [("", ""), ("f", "Zg"), ("fo", "Zm8"), ("foo", "Zm9v"), ("foob", "Zm9vYg"), ("fooba", "Zm9vYmE")] {
            assert_eq!(base64url(plain.as_bytes()), coded);
        }
        assert_eq!(base64url(&[0xfb, 0xff, 0xfe]), "-__-");
    }

    #[test]
    fn only_a_verified_signature_over_this_list_counts() {
        let (key, other) = (SoftwarePasskey::new(&mut OsRng), SoftwarePasskey::new(&mut OsRng));
        let (list, hash) = ([key.public()], [7; 32]);
        let c = challenge(&hash);
        let ours = format!("https://{RP_ID}");
        let good = key.sign(&c);
        assert!(proves(&good, &list, &hash));
        assert!(proves(&key.sign_as(&c, RP_ID, 5, "webauthn.get", "android:apk-key-hash:abc", false), &list, &hash));

        let bad = [
            ("another list", key.sign(&challenge(&[8; 32]))),
            ("another passkey", other.sign(&c)),
            ("another address", key.sign_as(&c, "evil.example", 5, "webauthn.get", &ours, false)),
            ("no identity check", key.sign_as(&c, RP_ID, 1, "webauthn.get", &ours, false)),
            ("a registration", key.sign_as(&c, RP_ID, 5, "webauthn.create", &ours, false)),
            ("a web page elsewhere", key.sign_as(&c, RP_ID, 5, "webauthn.get", "https://evil.example", false)),
            ("a subdomain", key.sign_as(&c, RP_ID, 5, "webauthn.get", &format!("https://x.{RP_ID}"), false)),
            ("an embedded page", key.sign_as(&c, RP_ID, 5, "webauthn.get", &ours, true)),
            ("a borrowed name", PasskeyProof { credential_id: key.public().credential_id, ..other.sign(&c) }),
        ];
        for (why, proof) in bad {
            assert!(!proves(&proof, &list, &hash), "{why}");
        }
        // どこか 1 バイトでも変わると通らない。短く切っても落ちない。
        for (at, part) in [&good.authenticator_data, &good.client_data, &good.signature].into_iter().enumerate() {
            for i in 0..part.len() {
                for cut in [false, true] {
                    let mut p = good.clone();
                    let field = [&mut p.authenticator_data, &mut p.client_data, &mut p.signature].into_iter().nth(at).unwrap();
                    if cut { field.truncate(i) } else { field[i] ^= 1 }
                    assert!(!proves(&p, &list, &hash), "field {at}, byte {i}, cut {cut}");
                }
            }
        }
    }
}
