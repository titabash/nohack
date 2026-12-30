//! OS のパスキーの画面と、同期の仕組みとの橋渡し（どの OS でも同じ部分）。

use rand_core::{OsRng, RngCore};
use sync_engine::group::PasskeyPrompt;
use sync_engine::SyncError;

use crate::{Passkey, PasskeyProof, RP_ID};

/// OS のパスキーの画面。どちらも利用者の操作を待つ。
pub trait Authenticator {
    /// パスキーを作り、attestationObject を返す。
    fn make(&self, user_id: &[u8], challenge: &[u8], existing: &[&[u8]]) -> Result<Vec<u8>, SyncError>;
    fn ask(&self, challenge: &[u8], allowed: &[&[u8]]) -> Result<PasskeyProof, SyncError>;
}

/// パスキーの住所（ドメイン）が決まっているか。決まるまでは、どの OS でもパスキーを使えない。
pub fn passkeys_ready() -> bool {
    !RP_ID.ends_with(".invalid")
}

pub struct DevicePrompt<A>(pub A);

fn ids(passkeys: &[Passkey]) -> Vec<&[u8]> {
    passkeys.iter().map(|p| p.credential_id.as_slice()).collect()
}

impl<A: Authenticator> PasskeyPrompt for DevicePrompt<A> {
    fn create(&self, existing: &[Passkey]) -> Result<Passkey, SyncError> {
        if !passkeys_ready() {
            return Err(SyncError::PasskeyUnavailable);
        }
        // 利用者の識別子は毎回変える。同じにすると、前に作ったパスキーが上書きされる。
        let (mut user_id, mut challenge) = ([0; 32], [0; 32]);
        OsRng.fill_bytes(&mut user_id);
        OsRng.fill_bytes(&mut challenge);
        let made = self.0.make(&user_id, &challenge, &ids(existing))?;
        made_passkey(&made).ok_or(SyncError::PasskeyUnavailable)
    }

    fn sign(&self, challenge: &[u8; 32], allowed: &[Passkey]) -> Result<PasskeyProof, SyncError> {
        if !passkeys_ready() {
            return Err(SyncError::PasskeyUnavailable);
        }
        self.0.ask(challenge, &ids(allowed))
    }
}

/// 作られたパスキーの公開鍵を、attestationObject から取り出す。
///
/// 認証器の銘柄の証明は確かめない（求めてもいない）。このパスキーで本当に署名できるかは、一覧に載せるときの
/// 署名で分かる。
fn made_passkey(attestation: &[u8]) -> Option<Passkey> {
    const HAS_CREDENTIAL: u8 = 0x40;
    let object: ciborium::Value = ciborium::from_reader(attestation).ok()?;
    let data = object.as_map()?.iter().find(|(k, _)| k.as_text() == Some("authData"))?.1.as_bytes()?;
    // 住所のハッシュ（32）| 旗（1）| 署名回数（4）| 認証器の型番（16）| 識別子の長さ（2）| 識別子 | 公開鍵
    if data.get(32)? & HAS_CREDENTIAL == 0 {
        return None;
    }
    let (length, rest) = data.get(53..)?.split_first_chunk::<2>()?;
    let (id, mut rest) = rest.split_at_checked(usize::from(u16::from_be_bytes(*length)))?;
    let key: ciborium::Value = ciborium::from_reader(&mut rest).ok()?;
    let field = |name: i128| key.as_map()?.iter().find(|(k, _)| k.as_integer().map(i128::from) == Some(name)).map(|(_, v)| v);
    let number = |name| field(name)?.as_integer().map(i128::from);
    // 種類 EC2、方式 ES256、曲線 P-256 だけ。
    if (number(1)?, number(3)?, number(-1)?) != (2, -7, 1) {
        return None;
    }
    let (x, y) = (field(-2)?.as_bytes()?, field(-3)?.as_bytes()?);
    (x.len() == 32 && y.len() == 32).then(|| Passkey { credential_id: id.to_vec(), public_key: [&[4], &x[..], &y[..]].concat() })
}

#[cfg(test)]
mod tests {
    use super::*;
    use ciborium::Value;
    use protocol::passkey::software::SoftwarePasskey;

    fn attestation(passkey: &Passkey, flags: u8, algorithm: i64) -> Vec<u8> {
        let key = Value::Map(vec![
            (1.into(), 2.into()),
            (3.into(), algorithm.into()),
            ((-1).into(), 1.into()),
            ((-2).into(), passkey.public_key[1..33].to_vec().into()),
            ((-3).into(), passkey.public_key[33..].to_vec().into()),
        ]);
        let mut data = [&[0; 32][..], &[flags], &[0; 20], &(passkey.credential_id.len() as u16).to_be_bytes(), &passkey.credential_id].concat();
        ciborium::into_writer(&key, &mut data).unwrap();
        // 公開鍵のあとに、拡張の出力が続くことがある。
        data.extend([0xa1, 0x61, 0x61, 0x01]);
        let object = Value::Map(vec![("fmt".into(), "none".into()), ("attStmt".into(), Value::Map(Vec::new())), ("authData".into(), data.into())]);
        let mut out = Vec::new();
        ciborium::into_writer(&object, &mut out).unwrap();
        out
    }

    #[test]
    fn a_made_passkey_is_read_and_broken_ones_are_refused() {
        let passkey = SoftwarePasskey::new(&mut OsRng).public();
        let good = attestation(&passkey, 0xc5, -7);
        assert_eq!(made_passkey(&good), Some(passkey.clone()));
        assert_eq!(made_passkey(&attestation(&passkey, 0x05, -7)), None);
        assert_eq!(made_passkey(&attestation(&passkey, 0xc5, -8)), None);
        for end in 0..good.len() {
            assert_eq!(made_passkey(&good[..end]), None);
        }
    }

    /// 住所を決めるまで、OS の画面を出さずに断る。
    #[test]
    fn nothing_is_asked_until_the_address_is_chosen() {
        struct Never;
        impl Authenticator for Never {
            fn make(&self, _: &[u8], _: &[u8], _: &[&[u8]]) -> Result<Vec<u8>, SyncError> {
                unreachable!()
            }
            fn ask(&self, _: &[u8], _: &[&[u8]]) -> Result<PasskeyProof, SyncError> {
                unreachable!()
            }
        }
        if !passkeys_ready() {
            assert!(matches!(DevicePrompt(Never).create(&[]), Err(SyncError::PasskeyUnavailable)));
            assert!(matches!(DevicePrompt(Never).sign(&[0; 32], &[]), Err(SyncError::PasskeyUnavailable)));
        }
    }
}
