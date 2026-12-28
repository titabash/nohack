//! 緊急復旧の鍵経路（設計書 §9）。
//!
//! 通常利用の閾値鍵とは別に、復旧用の鍵ペアを持つ。各 DEK は復旧公開鍵にも包んでおく。
//! 復旧秘密鍵は日常端末に残さず、2-of-3 の断片に分けて紙や別拠点に置く。
//!
//! 通常経路との違い: 断片が閾値数そろうと復旧秘密鍵そのものが 1 か所に復元される。
//! 復旧は隔離した環境で行い、終わったら復旧鍵を作り直すこと。
//!
//! 未監査の PoC。断片の文字列形式は仮のもので、SLIP-0039 との比較は未実施。

#![forbid(unsafe_code)]

pub mod assisted;
pub mod kit;
pub mod placement;

use curve25519_dalek::ristretto::RistrettoPoint;
use curve25519_dalek::scalar::Scalar;
use rand_core::{CryptoRng, RngCore};
use sha2::{Digest, Sha256};
use threshold::shamir::{interpolate_at_zero, Polynomial};
use threshold::tpke::{self, Ciphertext};
use threshold::{ParticipantId, ThresholdError};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

const SHARE_PREFIX: &str = "nhr1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum RecoveryError {
    #[error("invalid parameters: {0}")]
    InvalidParameters(&'static str),
    #[error("recovery share is malformed or mistyped")]
    MalformedShare,
    #[error("need {needed} distinct recovery shares, got {got}")]
    NotEnoughShares { needed: usize, got: usize },
    #[error("shares do not reconstruct the expected recovery key")]
    WrongKey,
    #[error(transparent)]
    Threshold(#[from] ThresholdError),
}

/// 復旧秘密鍵。生成直後に分割し、復旧時に一時的に復元するときだけ存在する。
#[derive(Zeroize, ZeroizeOnDrop)]
pub struct RecoverySecret(Scalar);

/// 復旧公開鍵。Vault とバックアップに含めてよい。
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RecoveryPublicKey(pub RistrettoPoint);

impl RecoverySecret {
    pub fn generate(rng: &mut (impl RngCore + CryptoRng)) -> (Self, RecoveryPublicKey) {
        let secret = Scalar::random(rng);
        let public = RecoveryPublicKey(RistrettoPoint::mul_base(&secret));
        (Self(secret), public)
    }

    /// `threshold`-of-`count` の断片に分ける。
    pub fn split(
        &self,
        threshold: usize,
        count: u8,
        rng: &mut (impl RngCore + CryptoRng),
    ) -> Result<Vec<RecoveryShare>, RecoveryError> {
        if threshold < 2 || threshold > usize::from(count) {
            return Err(RecoveryError::InvalidParameters("threshold must satisfy 2 <= t <= n"));
        }
        let poly = Polynomial::random(self.0, threshold, rng);
        Ok((1..=count)
            .map(|index| {
                let id = ParticipantId::new(u16::from(index)).expect("index starts at 1");
                RecoveryShare { index, value: poly.eval_at(id) }
            })
            .collect())
    }

    /// バックアップの認証に使う鍵。復旧鍵から導くので、復旧断片を持つ本人だけが
    /// バックアップが本物かどうかを確かめられる。
    pub fn backup_auth_key(&self) -> Zeroizing<[u8; 32]> {
        crypto_core::derive_key(self.0.as_bytes(), "nohack/backup-auth/v1", b"")
    }

    /// 復旧公開鍵宛てに包まれた DEK を取り出す。
    pub fn unwrap_dek(&self, envelope: &Ciphertext, label: &[u8]) -> Result<Zeroizing<Vec<u8>>, RecoveryError> {
        Ok(tpke::decrypt_with_secret(&self.0, envelope, label)?)
    }
}

/// DEK を復旧公開鍵宛てに包む。公開鍵だけでできるので日常端末で実行できる。
pub fn wrap_dek(
    public: &RecoveryPublicKey,
    label: &[u8],
    dek: &[u8],
    rng: &mut (impl RngCore + CryptoRng),
) -> Result<Ciphertext, RecoveryError> {
    Ok(tpke::encrypt(&public.0, label, dek, rng)?)
}

/// 復旧断片 1 個。単体では復旧鍵について何も分からない。
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct RecoveryShare {
    #[zeroize(skip)]
    index: u8,
    value: Scalar,
}

fn checksum(index: u8, value: &[u8; 32]) -> [u8; 4] {
    let mut h = Sha256::new();
    h.update(b"nohack/recovery-share/checksum/v1");
    h.update([index]);
    h.update(value);
    h.finalize()[..4].try_into().expect("4 bytes")
}

impl RecoveryShare {
    pub fn index(&self) -> u8 {
        self.index
    }

    /// 紙などに書き写すための文字列。書き間違いを検出するチェックサムを含む。
    pub fn encode(&self) -> Zeroizing<String> {
        let bytes = self.value.to_bytes();
        Zeroizing::new(format!(
            "{SHARE_PREFIX}-{}-{}-{}",
            self.index,
            hex::encode(bytes),
            hex::encode(checksum(self.index, &bytes))
        ))
    }

    pub fn decode(text: &str) -> Result<Self, RecoveryError> {
        let mut parts = text.trim().split('-');
        let (Some(prefix), Some(index), Some(value), Some(sum), None) =
            (parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(RecoveryError::MalformedShare);
        };
        let index: u8 = index.parse().map_err(|_| RecoveryError::MalformedShare)?;
        let mut bytes = [0u8; 32];
        hex::decode_to_slice(value, &mut bytes).map_err(|_| RecoveryError::MalformedShare)?;
        let sum = hex::decode(sum).map_err(|_| RecoveryError::MalformedShare)?;
        if prefix != SHARE_PREFIX || index == 0 || sum != checksum(index, &bytes) {
            return Err(RecoveryError::MalformedShare);
        }
        let value = Option::<Scalar>::from(Scalar::from_canonical_bytes(bytes)).ok_or(RecoveryError::MalformedShare)?;
        bytes.zeroize();
        Ok(Self { index, value })
    }
}

/// 復元の途中で扱う断片の値。手放すときに消す。
struct Points(Vec<(ParticipantId, Scalar)>);

impl Drop for Points {
    fn drop(&mut self) {
        for (_, value) in &mut self.0 {
            value.zeroize();
        }
    }
}

/// 断片から復旧秘密鍵を復元する。
///
/// 復元した鍵が `expected` と一致しなければ失敗する。断片が足りない、別の Vault の断片が
/// 混じった、書き写しを誤ったといった場合に、誤った鍵で先へ進まないための確認。
///
/// 余分な断片が混じっていてもよい。`threshold` 個の組み合わせを順に試し、`expected` に一致する
/// 組があればそれを使う。復旧鍵を作り直したときに届かなかった置き場所には、同じ番号の古い断片が
/// 残っていることがあるので、番号が同じで中身が違う断片は別々のものとして試す。
/// 渡される断片は数個なので、組み合わせの数は小さい。
///
/// 失敗の区別: 番号の異なる断片が `threshold` 個に満たなければ `NotEnoughShares`、
/// 足りているのにどの組み合わせも一致しなければ `WrongKey`。
pub fn reconstruct(
    shares: &[RecoveryShare],
    threshold: usize,
    expected: &RecoveryPublicKey,
) -> Result<RecoverySecret, RecoveryError> {
    // 全く同じ断片を 2 回渡されても 1 個と数える。
    let mut points = Points(Vec::new());
    for share in shares {
        let id = ParticipantId::new(u16::from(share.index)).ok_or(RecoveryError::MalformedShare)?;
        if !points.0.iter().any(|(seen, value)| *seen == id && *value == share.value) {
            points.0.push((id, share.value));
        }
    }
    let all = &points.0;
    let distinct = (0..all.len()).filter(|&i| !all[..i].iter().any(|(seen, _)| *seen == all[i].0)).count();
    if distinct < threshold {
        return Err(RecoveryError::NotEnoughShares { needed: threshold, got: distinct });
    }
    let mut chosen = Points(Vec::with_capacity(threshold));
    matching_subset(all, threshold, &mut chosen, expected).ok_or(RecoveryError::WrongKey)
}

/// `chosen` に `points` から足して `threshold` 個にした組のうち、`expected` に一致するものを探す。
fn matching_subset(
    points: &[(ParticipantId, Scalar)],
    threshold: usize,
    chosen: &mut Points,
    expected: &RecoveryPublicKey,
) -> Option<RecoverySecret> {
    if chosen.0.len() == threshold {
        let secret = Zeroizing::new(interpolate_at_zero(&chosen.0).ok()?);
        return (RistrettoPoint::mul_base(&secret) == expected.0).then(|| RecoverySecret(*secret));
    }
    for (i, point) in points.iter().enumerate() {
        // 同じ番号の断片どうしは組にできない。
        if chosen.0.iter().any(|(id, _)| *id == point.0) {
            continue;
        }
        chosen.0.push(*point);
        let found = matching_subset(&points[i + 1..], threshold, chosen, expected);
        if let Some((_, mut value)) = chosen.0.pop() {
            value.zeroize();
        }
        if found.is_some() {
            return found;
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use rand_core::OsRng;

    const LABEL: &[u8] = b"vault-1/rec-1";

    #[test]
    fn two_of_three_recovers_and_unwraps() {
        let (secret, public) = RecoverySecret::generate(&mut OsRng);
        let shares = secret.split(2, 3, &mut OsRng).unwrap();
        let envelope = wrap_dek(&public, LABEL, b"dek", &mut OsRng).unwrap();
        drop(secret);
        for pair in [[0, 1], [0, 2], [1, 2]] {
            let subset = [shares[pair[0]].clone(), shares[pair[1]].clone()];
            let recovered = reconstruct(&subset, 2, &public).unwrap();
            assert_eq!(&**recovered.unwrap_dek(&envelope, LABEL).unwrap(), b"dek");
        }
    }

    #[test]
    fn one_share_cannot_recover() {
        let (secret, public) = RecoverySecret::generate(&mut OsRng);
        let shares = secret.split(2, 3, &mut OsRng).unwrap();
        let one = [shares[0].clone(), shares[0].clone()];
        assert_eq!(
            reconstruct(&one, 2, &public).err(),
            Some(RecoveryError::NotEnoughShares { needed: 2, got: 1 })
        );
    }

    #[test]
    fn shares_from_another_vault_are_detected() {
        let (a, a_pub) = RecoverySecret::generate(&mut OsRng);
        let (b, _) = RecoverySecret::generate(&mut OsRng);
        let a_shares = a.split(2, 3, &mut OsRng).unwrap();
        let b_shares = b.split(2, 3, &mut OsRng).unwrap();
        let mixed = [a_shares[0].clone(), b_shares[1].clone()];
        assert_eq!(reconstruct(&mixed, 2, &a_pub).err(), Some(RecoveryError::WrongKey));
    }

    #[test]
    fn extra_and_stale_shares_do_not_get_in_the_way() {
        let (old, old_pub) = RecoverySecret::generate(&mut OsRng);
        let (new, new_pub) = RecoverySecret::generate(&mut OsRng);
        let old_shares = old.split(2, 3, &mut OsRng).unwrap();
        let new_shares = new.split(2, 3, &mut OsRng).unwrap();
        let envelope = wrap_dek(&new_pub, LABEL, b"dek", &mut OsRng).unwrap();
        let opens = |shares: &[RecoveryShare]| {
            reconstruct(shares, 2, &new_pub).map(|secret| secret.unwrap_dek(&envelope, LABEL).unwrap().to_vec())
        };
        let pick = |from: &[RecoveryShare], i: usize| from[i].clone();

        // 作り直したときに届かなかった置き場所に、同じ番号の古い断片が残っている。
        // 先に見つかるのが古い方でも、正しい 2 個があれば復元できる。
        assert_eq!(opens(&[pick(&old_shares, 0), pick(&new_shares, 0), pick(&new_shares, 1)]).unwrap(), b"dek");
        assert_eq!(opens(&[pick(&old_shares, 1), pick(&old_shares, 2), pick(&new_shares, 1), pick(&new_shares, 2)]).unwrap(), b"dek");
        // 番号の違う古い断片が先頭に並んでいても同じ
        assert_eq!(opens(&[pick(&old_shares, 0), pick(&old_shares, 1), pick(&new_shares, 2), pick(&new_shares, 0)]).unwrap(), b"dek");
        // 古い断片の側も、古い公開鍵に対しては今までどおり復元できる
        assert!(reconstruct(&[pick(&new_shares, 0), pick(&old_shares, 0), pick(&old_shares, 2)], 2, &old_pub).is_ok());

        // 正しい断片が 1 個しかなければ復元できない。番号の違う断片が 2 個あれば「合わない」、
        // 同じ番号しかなければ「足りない」。
        assert_eq!(opens(&[pick(&new_shares, 0), pick(&old_shares, 1)]).err(), Some(RecoveryError::WrongKey));
        assert_eq!(
            opens(&[pick(&new_shares, 0), pick(&old_shares, 0), pick(&new_shares, 0)]).err(),
            Some(RecoveryError::NotEnoughShares { needed: 2, got: 1 })
        );
        assert_eq!(opens(&[]).err(), Some(RecoveryError::NotEnoughShares { needed: 2, got: 0 }));
    }

    #[test]
    fn text_form_round_trips_and_catches_typos() {
        let (secret, public) = RecoverySecret::generate(&mut OsRng);
        let shares = secret.split(2, 3, &mut OsRng).unwrap();
        let texts: Vec<_> = shares.iter().map(|s| s.encode()).collect();
        let decoded = [
            RecoveryShare::decode(&texts[0]).unwrap(),
            RecoveryShare::decode(&format!("  {}\n", &*texts[2])).unwrap(),
        ];
        assert!(reconstruct(&decoded, 2, &public).is_ok());

        let mut typo = texts[0].to_string();
        let pos = typo.len() - 20;
        let replacement = if &typo[pos..=pos] == "0" { "1" } else { "0" };
        typo.replace_range(pos..=pos, replacement);
        assert_eq!(RecoveryShare::decode(&typo).err(), Some(RecoveryError::MalformedShare));
        let wrong_index = texts[0].replacen("nhr1-1-", "nhr1-2-", 1);
        assert_eq!(RecoveryShare::decode(&wrong_index).err(), Some(RecoveryError::MalformedShare));
        assert!(RecoveryShare::decode("nhr1-1-zz").is_err());
    }
}
