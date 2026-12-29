//! クラウドに断片を預けるときの、復旧の包みと、そこからの復元。
//!
//! 包みの中身は、Vault 鍵とバックアップの認証用の鍵。復旧鍵は組み立てずに開ける
//! （`recovery_engine::assisted`）。

use std::path::Path;

use curve25519_dalek::ristretto::CompressedRistretto;
use curve25519_dalek::{RistrettoPoint, Scalar};
use hardware_security::{HardwareKeyProvider, KeyProtection};
use rand_core::{CryptoRng, RngCore};
use recovery_engine::assisted::{group, split_outer, Capsule, OuterKey};
use recovery_engine::{RecoveryPublicKey, RecoveryShare};
use storage::{RecordRow, Store};
use zeroize::Zeroizing;

use crate::{backup, new_keys, reseal_row, Keys, Opener, Reopened, Vault, VaultError, VaultSecret, FORMAT, RECOVERY_THRESHOLD};

impl<P: HardwareKeyProvider> Vault<P> {
    /// 今の鍵を入れた復旧の包みを作り、（断片ごとの検証鍵, 包み）を返す。どちらもクラウドに渡してよい。
    ///
    /// `shares` は、今の復旧鍵の断片の全て。
    pub fn seal_capsule(&self, shares: &[Zeroizing<String>], epoch: u64, outer: &OuterKey, rng: &mut (impl RngCore + CryptoRng)) -> Result<(Vec<u8>, Vec<u8>), VaultError> {
        let secret = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let decoded = shares.iter().map(|s| RecoveryShare::decode(split_outer(s).0)).collect::<Result<Vec<_>, _>>()?;
        let group = group(&self.header.recovery_public, &decoded, RECOVERY_THRESHOLD)?;
        let payload = Zeroizing::new([secret.0.as_bytes().as_slice(), &secret.1].concat());
        let capsule = Capsule::seal(&group, &self.header.vault_id, epoch, outer, &payload, rng)?;
        Ok((group.to_bytes(), capsule.envelope_bytes()))
    }

    /// 復旧の包みの中身とバックアップから、新しい端末に Vault を作る。鍵は全て作り直す。
    ///
    /// バックアップが、包みの鍵の持ち主が作ったものであることを確かめてから使う。
    pub fn restore_from_capsule(path: &Path, provider: P, backup_bytes: &[u8], payload: &[u8], protection: KeyProtection, rng: &mut (impl RngCore + CryptoRng)) -> Result<Reopened<P>, VaultError> {
        const BAD: VaultError = VaultError::Corrupt("the recovered key is malformed");
        let (key, auth) = payload.split_first_chunk::<32>().ok_or(BAD)?;
        let auth: Zeroizing<[u8; 32]> = Zeroizing::new(auth.try_into().map_err(|_| BAD)?);
        let old_secret = VaultSecret(Option::<Scalar>::from(Scalar::from_canonical_bytes(*key)).ok_or(BAD)?, *auth);
        let body = backup::verify(backup_bytes, &old_secret.1).ok_or(VaultError::Corrupt("backup failed authentication"))?;
        if body.format != FORMAT {
            return Err(VaultError::Corrupt("backup format is not supported"));
        }
        let old_public = RistrettoPoint::mul_base(&old_secret.0);
        if old_public.compress().to_bytes() != body.vault_public {
            return Err(VaultError::Corrupt("the backup belongs to other keys"));
        }
        let old_recovery = RecoveryPublicKey(CompressedRistretto(body.recovery_public).decompress().ok_or(BAD)?);

        let store = Store::open(path)?;
        if store.header("format")?.is_some() {
            return Err(VaultError::AlreadyExists);
        }
        let (mut header, secret, new_shares) = new_keys(&provider, body.vault_id.clone(), protection, rng)?;
        header.key_epoch = body.records.iter().map(|r| r.key_epoch).max().unwrap_or(0).saturating_add(1);
        let old = Keys { vault_id: &body.vault_id, vault_public: &old_public, secret_public: &old_public, recovery_public: &old_recovery };
        let new = Keys { vault_id: &header.vault_id, vault_public: &header.vault_public, secret_public: &header.vault_public, recovery_public: &header.recovery_public };
        let mut skipped = Vec::new();
        store.transaction(|s| -> Result<(), VaultError> {
            for row in body.records {
                let row: RecordRow = row.into();
                if row.deleted {
                    s.put_record(&row)?;
                    continue;
                }
                match reseal_row(&old, &new, &row, &Opener::Vault(&old_secret.0), row.key_epoch.saturating_add(1), rng)? {
                    Ok(rewritten) => s.put_record(&rewritten)?,
                    // 読めない項目は、元のまま残して先へ進む。
                    Err(damaged) => {
                        s.put_record(&row)?;
                        skipped.push(damaged);
                    }
                }
            }
            header.save(s)
        })?;
        Ok((Self { store, provider, header, unlocked: Some(secret) }, new_shares, skipped))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ItemInput;
    use hardware_security::InsecureSoftwareKeys;
    use rand_core::OsRng;
    use recovery_engine::assisted::Capsule;
    use threshold::dkg::GroupPublic;

    #[test]
    fn a_vault_is_restored_from_the_capsule_without_the_recovery_key() {
        let dir = std::env::temp_dir().join(format!("nohack-capsule-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let auto = KeyProtection::DeviceOnly;
        let (mut vault, shares) = Vault::create(&dir.join("a.db"), InsecureSoftwareKeys, auto, &mut OsRng).unwrap();
        let mut item = ItemInput::default();
        (item.title, item.password) = ("GitHub".into(), "pw".into());
        let id = vault.add(&item, &mut OsRng).unwrap();
        let outer = OuterKey::generate(&mut OsRng);
        let (public, envelope) = vault.seal_capsule(&shares, 7, &outer, &mut OsRng).unwrap();
        let backup = vault.export_backup().unwrap();
        // 断片が足りない・別の鍵のものなら、包みを作らない。
        assert!(vault.seal_capsule(&shares[..1], 7, &outer, &mut OsRng).is_err());

        let capsule = Capsule::from_parts(vault.vault_id(), 7, &envelope).unwrap();
        let assists: Vec<_> = shares[1..].iter().map(|s| capsule.assist(&RecoveryShare::decode(s).unwrap(), &mut OsRng).unwrap()).collect();
        let payload = capsule.open(&GroupPublic::from_bytes(&public).unwrap(), &outer, &assists).unwrap();
        let path = dir.join("b.db");
        let mut forged = backup.clone();
        *forged.last_mut().unwrap() ^= 1;
        assert!(Vault::restore_from_capsule(&path, InsecureSoftwareKeys, &forged, &payload, auto, &mut OsRng).is_err());
        let (back, new_shares, skipped) = Vault::restore_from_capsule(&path, InsecureSoftwareKeys, &backup, &payload, auto, &mut OsRng).unwrap();
        assert_eq!((new_shares.len(), skipped.len()), (3, 0));
        assert_eq!(back.list().unwrap()[0].id, id);
        assert!(new_shares.iter().zip(&shares).all(|(a, b)| a != b));
        let _ = std::fs::remove_dir_all(&dir); // Windows では、開いているファイルは消せない。
    }
}
