//! 端末どうしで同じ Vault 鍵を持つための処理（どの端末も単独で開ける同期）。
//!
//! 通信と端末の名簿は `sync-engine` が受け持つ。ここは鍵と行だけを扱う:
//!
//! - [`Vault::grant`] / [`Vault::join`] — Vault 鍵を、別の端末のハードウェア鍵宛てに渡す
//! - [`Vault::rekey`] / [`Vault::adopt`] — 鍵を全て作り直す（端末を外すとき）と、それを受け取る
//! - [`Vault::import`] — 別の端末の行を、この Vault の鍵で開けることを確かめて取り込む
//!
//! 渡す中身は、Vault 秘密鍵とバックアップの認証鍵。`context`（名簿のハッシュ）に結び付けるので、
//! 別の構成のために作ったものは使い回せない。

use hardware_security::hybrid::{seal_to, HybridKeys, HybridPublic, HybridSealed};

use super::*;

const KEYS_HEADER: &str = "sync_keys";
const PUBLIC_LEN: usize = 8 + 32 + 32;
/// 項目の識別子の長さの上限（自分で作る識別子は 32 文字）。
const MAX_ID_BYTES: usize = 64;
/// 1 回の同期で受け入れる、版の飛び。
const MAX_VERSION_JUMP: u64 = 1 << 32;

/// 別の端末に渡す Vault 鍵。中身は宛先の端末だけが開ける。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Grant {
    pub key_epoch: u64,
    pub vault_public: [u8; 32],
    recovery_public: [u8; 32],
    sealed: HybridSealed,
}

impl Grant {
    pub fn to_bytes(&self) -> Vec<u8> {
        [&self.key_epoch.to_le_bytes()[..], &self.vault_public, &self.recovery_public, &self.sealed.to_bytes()].concat()
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Self, VaultError> {
        const BAD: VaultError = VaultError::Corrupt("invalid key grant");
        if bytes.len() < PUBLIC_LEN {
            return Err(BAD);
        }
        let (public, sealed) = bytes.split_at(PUBLIC_LEN);
        Ok(Self {
            key_epoch: u64::from_le_bytes(public[..8].try_into().expect("8 bytes")),
            vault_public: public[8..40].try_into().expect("32 bytes"),
            recovery_public: public[40..].try_into().expect("32 bytes"),
            sealed: HybridSealed::from_bytes(sealed).map_err(|_| BAD)?,
        })
    }

    fn aad(vault_id: &str, key_epoch: u64, vault_public: &[u8; 32], recovery_public: &[u8; 32], context: &[u8]) -> Vec<u8> {
        encoding::concat(&[b"nohack/vault-grant/v1", vault_id.as_bytes(), &key_epoch.to_le_bytes(), vault_public, recovery_public, context])
    }

    /// 封印を開き、公開鍵と合うことを確かめる。
    fn open<P: HardwareKeyProvider>(&self, provider: &P, keys: &HybridKeys, vault_id: &str, context: &[u8], reason: &str) -> Result<VaultSecret, VaultError> {
        let aad = Self::aad(vault_id, self.key_epoch, &self.vault_public, &self.recovery_public, context);
        let bytes = keys.open(provider, &aad, &self.sealed, reason).map_err(|e| match e {
            HardwareError::UserVerification => VaultError::UserVerification,
            _ => VaultError::Unlock,
        })?;
        let (key, auth) = bytes.split_first_chunk::<32>().ok_or(VaultError::Unlock)?;
        let auth: [u8; 32] = auth.try_into().map_err(|_| VaultError::Unlock)?;
        let secret = VaultSecret(Option::<Scalar>::from(Scalar::from_canonical_bytes(*key)).ok_or(VaultError::Unlock)?, auth);
        if RistrettoPoint::mul_base(&secret.0).compress().to_bytes() != self.vault_public {
            return Err(VaultError::Corrupt("granted key does not match its public key"));
        }
        Ok(secret)
    }

    fn points(&self) -> Result<(RistrettoPoint, RecoveryPublicKey), VaultError> {
        let point = |bytes: &[u8; 32]| CompressedRistretto(*bytes).decompress().ok_or(VaultError::Corrupt("invalid public key"));
        Ok((point(&self.vault_public)?, RecoveryPublicKey(point(&self.recovery_public)?)))
    }
}

#[allow(clippy::too_many_arguments)]
fn seal_grant(vault_id: &str, key_epoch: u64, vault_public: &RistrettoPoint, recovery_public: &RecoveryPublicKey, secret: &VaultSecret, to: &HybridPublic, context: &[u8], rng: &mut (impl RngCore + CryptoRng)) -> Result<Grant, VaultError> {
    let (vault_public, recovery_public) = (vault_public.compress().to_bytes(), recovery_public.0.compress().to_bytes());
    let aad = Grant::aad(vault_id, key_epoch, &vault_public, &recovery_public, context);
    let plain = Zeroizing::new([secret.0.as_bytes().as_slice(), &secret.1].concat());
    Ok(Grant { key_epoch, vault_public, recovery_public, sealed: seal_to(to, &aad, &plain, rng)? })
}

/// 作り直した鍵。[`Vault::rekey`] が保存を確定する前に、残す端末へ渡す分を作るために使う。
pub struct Rekeyed<'a> {
    header: &'a Header,
    secret: &'a VaultSecret,
}

impl Rekeyed<'_> {
    pub fn key_epoch(&self) -> u64 {
        self.header.key_epoch
    }

    pub fn vault_public(&self) -> [u8; 32] {
        self.header.vault_public.compress().to_bytes()
    }

    pub fn grant(&self, to: &HybridPublic, context: &[u8], rng: &mut (impl RngCore + CryptoRng)) -> Result<Grant, VaultError> {
        let h = self.header;
        seal_grant(&h.vault_id, h.key_epoch, &h.vault_public, &h.recovery_public, self.secret, to, context, rng)
    }
}

/// まだ使い始めていない、次の世代の鍵。
pub struct NextKeys {
    header: Header,
    secret: VaultSecret,
    shares: Vec<Zeroizing<String>>,
}

impl NextKeys {
    pub fn key_epoch(&self) -> u64 {
        self.header.key_epoch
    }

    pub fn vault_public(&self) -> [u8; 32] {
        self.header.vault_public.compress().to_bytes()
    }

    /// 残す端末に渡す分を、使い始める前に作る。
    pub fn grant(&self, to: &HybridPublic, context: &[u8], rng: &mut (impl RngCore + CryptoRng)) -> Result<Grant, VaultError> {
        Rekeyed { header: &self.header, secret: &self.secret }.grant(to, context, rng)
    }
}

/// [`Vault::rekey`] の結果。
pub struct RekeyOutcome<T> {
    /// `commit` が返した値。
    pub committed: T,
    /// 新しい復旧断片。古い断片は使えなくなるので、預け直すこと。
    pub shares: Vec<Zeroizing<String>>,
    /// 読めずに、古い鍵のまま残した項目。
    pub skipped: Vec<DamagedItem>,
}

/// 新しい端末が、参加を頼む前に作る受け取り用の鍵。
pub fn new_device_keys<P: HardwareKeyProvider>(provider: &P, protection: KeyProtection, rng: &mut (impl RngCore + CryptoRng)) -> Result<HybridKeys, VaultError> {
    let main = provider.generate(KeyPurpose::KeyAgreement, protection)?;
    Ok(HybridKeys::attach(provider, main, rng)?)
}

impl<P: HardwareKeyProvider> Vault<P> {
    pub fn key_epoch(&self) -> u64 {
        self.header.key_epoch
    }

    pub fn vault_public(&self) -> [u8; 32] {
        self.header.vault_public.compress().to_bytes()
    }

    /// 暗号化済みの行の保存先。同期の相手に見出しと行を返すために使う。
    pub fn store(&self) -> &Store {
        &self.store
    }

    /// 同期の通信の中身を包む鍵。Vault 鍵から導くので、鍵を作り直すと変わる。
    pub fn transport_key(&self) -> Result<Zeroizing<[u8; 32]>, VaultError> {
        let context = encoding::concat(&[self.header.vault_id.as_bytes(), &self.header.key_epoch.to_le_bytes()]);
        Ok(crypto_core::derive_key(self.secret()?.as_bytes(), "nohack/sync-transport/v1", &context))
    }

    /// この端末の受け取り用の鍵。なければ作って保存する。
    pub fn device_keys(&self, rng: &mut (impl RngCore + CryptoRng)) -> Result<HybridKeys, VaultError> {
        if let Some(bytes) = self.store.header(KEYS_HEADER)? {
            let keys = HybridKeys::from_bytes(&bytes).map_err(|_| VaultError::Corrupt("invalid sync keys"))?;
            // 復旧などで端末の鍵が変わっていたら、古い受け取り用の鍵は使わない。
            if keys.main == self.header.device_key {
                return Ok(keys);
            }
        }
        let keys = HybridKeys::attach(&self.provider, self.header.device_key.clone(), rng)?;
        self.store.set_header(KEYS_HEADER, &keys.to_bytes())?;
        Ok(keys)
    }

    /// 別の端末に Vault 鍵を渡す。呼ぶ前に、相手の確認（6 桁の照合）と本人確認を済ませること。
    pub fn grant(&self, to: &HybridPublic, context: &[u8], rng: &mut (impl RngCore + CryptoRng)) -> Result<Grant, VaultError> {
        let secret = self.unlocked.as_ref().ok_or(VaultError::Locked)?;
        let h = &self.header;
        seal_grant(&h.vault_id, h.key_epoch, &h.vault_public, &h.recovery_public, secret, to, context, rng)
    }

    /// 受け取った鍵で、この端末に Vault を作る。項目はまだ空で、[`Vault::import`] で取り込む。
    #[allow(clippy::too_many_arguments)]
    pub fn join(path: &Path, provider: P, keys: &HybridKeys, vault_id: &str, grant: &Grant, context: &[u8], reason: &str, rng: &mut (impl RngCore + CryptoRng)) -> Result<Self, VaultError> {
        let store = Store::open(path)?;
        if store.header("format")?.is_some() {
            return Err(VaultError::AlreadyExists);
        }
        let secret = grant.open(&provider, keys, vault_id, context, reason)?;
        let header = granted_header(&provider, vault_id, keys, grant, &secret, rng)?;
        store.transaction(|s| -> Result<(), VaultError> {
            header.save(s)?;
            Ok(s.set_header(KEYS_HEADER, &keys.to_bytes())?)
        })?;
        Ok(Self { store, provider, header, unlocked: Some(secret) })
    }

    /// Vault 鍵と復旧鍵を作り直し、全項目を暗号化し直して、世代を 1 つ進める。
    ///
    /// 前の鍵を持つ端末は、これより後の変更を読めない。前の鍵から新しい鍵は導けない。
    /// 項目の版は変えない（別の端末が並行して加えた変更が、版の比較で負けないように）。
    ///
    /// `commit` は、残す端末へ渡す分と新しい名簿を、同じ取引の中で保存するためのもの。失敗したら
    /// 全て元のまま残る。
    pub fn rekey<T, R: RngCore + CryptoRng>(&mut self, rng: &mut R, commit: impl FnOnce(&Store, &Rekeyed<'_>, &mut R) -> Result<T, VaultError>) -> Result<RekeyOutcome<T>, VaultError> {
        let next = self.prepare_rekey(rng)?;
        self.rekey_with(next, rng, commit)
    }

    /// 次の世代の鍵だけを作る。Vault はまだ変えない。使わずに捨ててもよい。
    ///
    /// 利用者の確認（パスキー）を待つ間、Vault を握ったままにしないためのもの。確認が済んだら
    /// [`Vault::rekey_with`] に渡す。
    pub fn prepare_rekey(&self, rng: &mut (impl RngCore + CryptoRng)) -> Result<NextKeys, VaultError> {
        self.secret()?;
        // 世代はヘッダーだけから決める。行の世代は別の端末から届くので、そこから決めると、悪意のある
        // 端末が大きな値を送って、自分を外せないようにできる。
        let key_epoch = self.header.key_epoch.checked_add(1).filter(|e| *e < i64::MAX as u64).ok_or(VaultError::Corrupt("key epoch is out of range"))?;

        let (recovery_secret, recovery_public) = RecoverySecret::generate(rng);
        let secret = VaultSecret(Scalar::random(rng), *recovery_secret.backup_auth_key());
        let shares = recovery_secret.split(RECOVERY_THRESHOLD, RECOVERY_SHARES, rng)?.iter().map(RecoveryShare::encode).collect();
        drop(recovery_secret);
        let header = sealed_header(&self.provider, &self.header.vault_id, key_epoch, RistrettoPoint::mul_base(&secret.0), recovery_public, self.header.device_key.clone(), &secret, rng)?;
        Ok(NextKeys { header, secret, shares })
    }

    /// [`Vault::prepare_rekey`] で作った鍵へ移る。間に鍵が変わっていたら失敗する。
    pub fn rekey_with<T, R: RngCore + CryptoRng>(&mut self, next: NextKeys, rng: &mut R, commit: impl FnOnce(&Store, &Rekeyed<'_>, &mut R) -> Result<T, VaultError>) -> Result<RekeyOutcome<T>, VaultError> {
        let old_key = Zeroizing::new(*self.secret()?);
        let NextKeys { header, secret, shares } = next;
        if header.vault_id != self.header.vault_id || Some(header.key_epoch) != self.header.key_epoch.checked_add(1) || header.device_key != self.header.device_key {
            return Err(VaultError::KeysChanged);
        }

        let (committed, skipped) = self.store.transaction(|s| -> Result<_, VaultError> {
            let skipped = migrate(s, &self.header, &header, &old_key, rng)?;
            header.save(s)?;
            Ok((commit(s, &Rekeyed { header: &header, secret: &secret }, rng)?, skipped))
        })?;
        self.header = header;
        self.unlocked = Some(secret);
        Ok(RekeyOutcome { committed, shares, skipped })
    }

    /// 別の端末が作り直した鍵を受け取り、手元の項目を新しい鍵で暗号化し直す。
    ///
    /// 受け取る前に手元で加えた変更（まだ同期していないもの）も、新しい世代へ移る。
    /// `commit` は [`Vault::rekey`] と同じ。
    pub fn adopt<T>(&mut self, grant: &Grant, context: &[u8], reason: &str, rng: &mut (impl RngCore + CryptoRng), commit: impl FnOnce(&Store) -> Result<T, VaultError>) -> Result<(T, Vec<DamagedItem>), VaultError> {
        let old_key = Zeroizing::new(*self.secret()?);
        if grant.key_epoch <= self.header.key_epoch {
            return Err(VaultError::Corrupt("key epoch must increase"));
        }
        let keys = self.device_keys(rng)?;
        let secret = grant.open(&self.provider, &keys, &self.header.vault_id, context, reason)?;
        let header = granted_header(&self.provider, &self.header.vault_id, &keys, grant, &secret, rng)?;
        let done = self.store.transaction(|s| -> Result<_, VaultError> {
            let skipped = migrate(s, &self.header, &header, &old_key, rng)?;
            header.save(s)?;
            Ok((commit(s)?, skipped))
        })?;
        self.header = header;
        self.unlocked = Some(secret);
        Ok(done)
    }

    /// 別の端末の行を取り込み、手元が変わった件数を返す。
    ///
    /// 中身のある行は、この Vault の鍵で全体を開けて、復旧用の鍵包も壊れていないものだけを取り込む。
    /// 削除の印は中身を持たず、鍵では確かめられない。**名簿にいる端末から、認証された通信路で
    /// 届いた行だけ**を渡すこと。
    ///
    /// 手元と相手の両方に変更があれば、捨てずに 1 つにまとめる（[`merge`](crate::merge)）。`newer(a, b)` は、
    /// 相手が行を取り寄せるかを決める順位で a が上か。まとめた行は、必ず両方より上の版にする。
    pub fn import(&mut self, rows: Vec<RecordRow>, newer: impl Fn(&RecordRow, &RecordRow) -> bool, rng: &mut (impl RngCore + CryptoRng)) -> Result<usize, VaultError> {
        let opener = Opener::Vault(self.secret()?);
        let keys = self.keys();
        let epoch = self.header.key_epoch;
        let latest = now().saturating_add(merge::MAX_AHEAD_SECS);
        let open = |row: &RecordRow| keys.open_row(row, &opener).ok().map(|parts| Item::new(row, parts));
        self.store.transaction(|s| {
            let mut imported = 0;
            for row in rows {
                let local = s.record(&row.id)?;
                // 版・世代・時刻が飛びすぎた行は受け取らない（その項目を、以後誰も変えられなくなる）。
                let known = local.as_ref().map_or(0, |l| l.version);
                let sound = !row.id.is_empty()
                    && row.id.len() <= MAX_ID_BYTES
                    && row.version >= 1
                    && row.version <= known.saturating_add(MAX_VERSION_JUMP)
                    && row.key_epoch <= epoch
                    && row.updated_at <= latest;
                if !sound {
                    continue;
                }
                let item = if row.deleted {
                    if !row.meta.is_empty() || !row.secret.is_empty() {
                        continue;
                    }
                    None
                } else {
                    match open(&row).filter(|i| i.plausible() && keys.recovery_wraps_are_intact(&row)) {
                        Some(item) => Some(item),
                        None => continue,
                    }
                };
                let Some(local) = local else {
                    s.put_record(&row)?;
                    imported += 1;
                    continue;
                };
                if local == row {
                    continue;
                }
                let above = next_version(local.version.max(row.version))?;
                let mut seal = |item: &Item, updated_at| -> Result<RecordRow, VaultError> {
                    let mut sealed = keys.seal_row(&row.id, above, epoch, &item.meta, &item.secret, rng)?;
                    sealed.updated_at = updated_at;
                    Ok(sealed)
                };
                let up = newer(&row, &local);
                let next = match item {
                    // 両方に中身がある。
                    Some(theirs) if !local.deleted => match open(&local) {
                        None => up.then(|| row.clone()),
                        Some(mine) => {
                            let (ours, their) = (mine.content(), theirs.content());
                            let merged = mine.merge(theirs);
                            let content = merged.content();
                            if content == their && up {
                                Some(row.clone())
                            } else if content == ours && !up {
                                None
                            } else {
                                Some(seal(&merged, local.updated_at.max(row.updated_at))?)
                            }
                        }
                    },
                    // 片方が削除している。あとから操作したほうを残す（同じなら中身のあるほう）。
                    Some(theirs) => match (row.updated_at, row.version) >= (local.updated_at, local.version) {
                        true if up => Some(row.clone()),
                        true => Some(seal(&theirs, row.updated_at)?),
                        false if up => Some(RecordRow { version: above, ..local.clone() }),
                        false => None,
                    },
                    None if !local.deleted => match (local.updated_at, local.version) >= (row.updated_at, row.version) {
                        true if !up => None,
                        true => match open(&local) {
                            Some(mine) => Some(seal(&mine, local.updated_at)?),
                            None => None,
                        },
                        false if up => Some(row.clone()),
                        false => Some(RecordRow { version: above, ..row.clone() }),
                    },
                    None => up.then(|| row.clone()),
                };
                if let Some(next) = next {
                    s.put_record(&next)?;
                    imported += 1;
                }
            }
            Ok(imported)
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn sealed_header<P: HardwareKeyProvider>(provider: &P, vault_id: &str, key_epoch: u64, vault_public: RistrettoPoint, recovery_public: RecoveryPublicKey, device_key: KeyHandle, secret: &VaultSecret, rng: &mut (impl RngCore + CryptoRng)) -> Result<Header, VaultError> {
    let sealed_vault_key = seal_to_device(
        provider,
        &device_key,
        &[],
        &Header::seal_aad(vault_id, &vault_public, &recovery_public),
        &Zeroizing::new([secret.0.as_bytes().as_slice(), &secret.1].concat()),
        rng,
    )?;
    Ok(Header { vault_id: vault_id.to_owned(), vault_public, recovery_public, device_key, sealed_vault_key, key_epoch })
}

fn granted_header<P: HardwareKeyProvider>(provider: &P, vault_id: &str, keys: &HybridKeys, grant: &Grant, secret: &VaultSecret, rng: &mut (impl RngCore + CryptoRng)) -> Result<Header, VaultError> {
    let (vault_public, recovery_public) = grant.points()?;
    sealed_header(provider, vault_id, grant.key_epoch, vault_public, recovery_public, keys.main.clone(), secret, rng)
}

/// 全ての行を新しい鍵へ移す。版と更新時刻は変えない。開けない行は元のまま残して返す。
fn migrate(store: &Store, old: &Header, new: &Header, old_key: &Scalar, rng: &mut (impl RngCore + CryptoRng)) -> Result<Vec<DamagedItem>, VaultError> {
    fn keys(h: &Header) -> Keys<'_> {
        Keys { vault_id: &h.vault_id, vault_public: &h.vault_public, secret_public: &h.vault_public, recovery_public: &h.recovery_public }
    }
    let (from, to) = (keys(old), keys(new));
    let opener = Opener::Vault(old_key);
    let mut skipped = Vec::new();
    for row in store.records(true)? {
        if row.deleted {
            store.put_record(&RecordRow { key_epoch: new.key_epoch, ..row })?;
            continue;
        }
        match from.open_row(&row, &opener) {
            Ok((meta, secret)) => {
                let mut moved = to.seal_row(&row.id, row.version, new.key_epoch, &meta, &secret, rng)?;
                moved.updated_at = row.updated_at;
                store.put_record(&moved)?;
            }
            Err(damaged) => skipped.push(damaged),
        }
    }
    Ok(skipped)
}

#[cfg(test)]
mod tests {
    use super::*;
    use hardware_security::InsecureSoftwareKeys;
    use rand_core::OsRng;

    const AUTO: KeyProtection = KeyProtection::DeviceOnly;
    type V = Vault<InsecureSoftwareKeys>;

    struct Dir(std::path::PathBuf);
    impl Dir {
        fn new(name: &str) -> Self {
            let dir = std::env::temp_dir().join(format!("nohack-vault-sync-{}-{name}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }
        fn db(&self, name: &str) -> std::path::PathBuf {
            self.0.join(name)
        }
    }
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn item(title: &str, password: &str) -> ItemInput {
        ItemInput { title: title.into(), username: "u".into(), url: format!("https://{title}.example"), password: password.into(), notes: String::new(), totp: String::new() }
    }

    fn newer(a: &RecordRow, b: &RecordRow) -> bool {
        (a.version, a.updated_at) > (b.version, b.updated_at)
    }

    fn pull(to: &mut V, from: &V) -> usize {
        to.import(from.store().records(true).unwrap(), newer, &mut OsRng).unwrap()
    }

    fn first(dir: &Dir) -> V {
        Vault::create(&dir.db("a"), InsecureSoftwareKeys, AUTO, &mut OsRng).unwrap().0
    }

    fn joined(dir: &Dir, name: &str, from: &V) -> V {
        let keys = new_device_keys(&InsecureSoftwareKeys, AUTO, &mut OsRng).unwrap();
        let grant = Grant::from_bytes(&from.grant(keys.public(), b"ctx", &mut OsRng).unwrap().to_bytes()).unwrap();
        Vault::join(&dir.db(name), InsecureSoftwareKeys, &keys, from.vault_id(), &grant, b"ctx", "t", &mut OsRng).unwrap()
    }

    fn password(v: &V, id: &str) -> String {
        v.reveal(id).unwrap().password.clone()
    }

    #[test]
    fn a_joined_device_opens_everything_alone() {
        let dir = Dir::new("join");
        let mut a = first(&dir);
        let id = a.add(&item("mail", "p1"), &mut OsRng).unwrap();
        let mut b = joined(&dir, "b", &a);
        assert_eq!(pull(&mut b, &a), 1);
        drop(a);
        drop(b);
        // 開き直しても、相手がいなくても開ける。
        let mut b = Vault::open(&dir.db("b"), InsecureSoftwareKeys).unwrap();
        b.unlock("t").unwrap();
        assert_eq!(password(&b, &id), "p1");
    }

    #[test]
    fn a_grant_is_for_one_device_and_one_context() {
        let dir = Dir::new("grant");
        let a = first(&dir);
        let (b, c) = (new_device_keys(&InsecureSoftwareKeys, AUTO, &mut OsRng).unwrap(), new_device_keys(&InsecureSoftwareKeys, AUTO, &mut OsRng).unwrap());
        let grant = a.grant(b.public(), b"ctx", &mut OsRng).unwrap();
        let join = |keys: &HybridKeys, id: &str, grant: &Grant, ctx: &[u8]| Vault::join(&dir.db("x"), InsecureSoftwareKeys, keys, id, grant, ctx, "t", &mut OsRng).map(|_| ());
        assert!(join(&c, a.vault_id(), &grant, b"ctx").is_err());
        assert!(join(&b, a.vault_id(), &grant, b"other").is_err());
        assert!(join(&b, "another", &grant, b"ctx").is_err());
        let forged = Grant { key_epoch: 9, ..grant.clone() };
        assert!(join(&b, a.vault_id(), &forged, b"ctx").is_err());
        join(&b, a.vault_id(), &grant, b"ctx").unwrap();
        assert!(matches!(join(&b, a.vault_id(), &grant, b"ctx"), Err(VaultError::AlreadyExists)));
    }

    #[test]
    fn a_removed_device_reads_nothing_new() {
        let dir = Dir::new("remove");
        let mut a = first(&dir);
        let id = a.add(&item("mail", "p1"), &mut OsRng).unwrap();
        let (mut b, mut lost) = (joined(&dir, "b", &a), joined(&dir, "lost", &a));
        pull(&mut b, &a);
        pull(&mut lost, &a);
        // 外す前に、b が手元だけで変更していた。
        b.update(&id, &item("mail", "from-b"), &mut OsRng).unwrap();
        let b_only = b.add(&item("b-only", "p2"), &mut OsRng).unwrap();

        let b_public = b.device_keys(&mut OsRng).unwrap().public().clone();
        let out = a.rekey(&mut OsRng, |_, new, rng| new.grant(&b_public, b"ctx2", rng)).unwrap();
        assert!(out.skipped.is_empty());
        assert_eq!(a.key_epoch(), 2);
        let secret_id = a.add(&item("new", "after"), &mut OsRng).unwrap();

        // 外した端末は、鍵も行も受け取れない。
        assert!(lost.adopt(&out.committed, b"ctx2", "t", &mut OsRng, |_| Ok(())).is_err());
        assert_eq!(pull(&mut lost, &a), 0);
        assert!(lost.reveal(&secret_id).is_err());
        assert_ne!(*lost.transport_key().unwrap(), *a.transport_key().unwrap());
        // 外した端末が書いた行も、残った端末は受け付けない。
        lost.update(&id, &item("mail", "evil"), &mut OsRng).unwrap();
        lost.update(&id, &item("mail", "evil"), &mut OsRng).unwrap();
        assert_eq!(pull(&mut a, &lost), 0);

        // 残った端末は、手元の変更を失わずに新しい世代へ移る。
        b.adopt(&out.committed, b"ctx2", "t", &mut OsRng, |_| Ok(())).unwrap();
        pull(&mut b, &a);
        pull(&mut a, &b);
        for v in [&a, &b] {
            assert_eq!(password(v, &id), "from-b");
            assert_eq!(password(v, &b_only), "p2");
            assert_eq!(password(v, &secret_id), "after");
            assert!(v.damaged().unwrap().is_empty());
        }
        assert!(b.adopt(&out.committed, b"ctx2", "t", &mut OsRng, |_| Ok(())).is_err(), "an old grant is not replayable");
        // 新しい復旧断片で復旧できる。
        let shares: Vec<&str> = out.shares[..2].iter().map(|s| s.as_str()).collect();
        drop(a);
        let (a, _) = Vault::recover(&dir.db("a"), InsecureSoftwareKeys, &shares, AUTO, &mut OsRng).unwrap();
        assert_eq!(password(&a, &secret_id), "after");
        assert_eq!(a.key_epoch(), 3, "recovery makes new keys, so the epoch moves on");
    }

    #[test]
    fn a_failed_commit_changes_nothing() {
        let dir = Dir::new("rollback");
        let mut a = first(&dir);
        let id = a.add(&item("mail", "p1"), &mut OsRng).unwrap();
        let failed = a.rekey(&mut OsRng, |_, _, _| Err::<(), _>(VaultError::NotFound));
        assert!(matches!(failed, Err(VaultError::NotFound)));
        assert_eq!((a.key_epoch(), password(&a, &id).as_str()), (1, "p1"));
        drop(a);
        let mut a = Vault::open(&dir.db("a"), InsecureSoftwareKeys).unwrap();
        a.unlock("t").unwrap();
        assert_eq!(password(&a, &id), "p1");
    }

    #[test]
    fn broken_or_foreign_rows_are_not_imported() {
        let dir = Dir::new("import");
        let mut a = first(&dir);
        let id = a.add(&item("mail", "p1"), &mut OsRng).unwrap();
        let mut b = joined(&dir, "b", &a);
        let good = a.store().record(&id).unwrap().unwrap();
        let mut bad_secret = good.clone();
        *bad_secret.secret.last_mut().unwrap() ^= 1;
        let bad = [
            bad_secret,
            RecordRow { version: 2, ..good.clone() },
            RecordRow { id: "other".into(), ..good.clone() },
            RecordRow { deleted: true, ..good.clone() },
            RecordRow { version: u64::MAX, ..good.clone() },
        ];
        assert_eq!(b.import(bad.to_vec(), newer, &mut OsRng).unwrap(), 0);
        assert_eq!(b.import(vec![good], newer, &mut OsRng).unwrap(), 1);
        b.lock();
        assert!(matches!(b.import(vec![], newer, &mut OsRng), Err(VaultError::Locked)));
    }
}
