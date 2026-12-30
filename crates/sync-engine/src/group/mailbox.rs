//! 中央の郵便受けを通した同期（`docs/central-server.md`）。
//!
//! 郵便受けは、暗号化した塊が 1 列に並んだもの。塊の中身は、項目の変更か、端末の一覧の変更。
//! **サーバーは信用しない。** 端末が自分で確かめるので、サーバーにできるのは、止める・遅らせる・消すことだけ。
//!
//! - 番号・署名・暗号化の鍵は、Vault 鍵から導く。同じ Vault の端末は同じ鍵を使うので、サーバーに台数は分からない。
//!   鍵を作り直すと、新しい郵便受けに移る。
//! - 塊には、書いた端末の署名と、それまでの列のハッシュを入れる。抜く・並べ替える・すり替えると分かる。
//! - 一覧の変更は、**先に郵便受けに入ったものを正とする**。入ってから、手元で確定する（[`change_devices`]）。
//!   一覧そのものの決まり（端末の署名とパスキー）は、ここでも各端末が確かめる。
//!
//! 確かめられない塊を見つけても、同期は止めずに知らせだけを残す。止めると、盗まれた端末が、でたらめな塊を
//! 1 つ書くだけで、自分を外す操作まで止められるため。

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{SystemTime, UNIX_EPOCH};

use crypto_core::derive_key;
use mailbox_protocol::{bucket_for, empty_hash, next_hash, MailboxId, Op, Reply, Request, BUCKETS, MAX_MAILBOX_BYTES};
use storage::RecordRow;

use super::*;
use crate::{Rank, MAX_ROW_BYTES};

const LOG_HEADER: &str = "sync_mailbox";
const SEEN_HEADER: &str = "sync_mailbox_seen";
const ENTRY_DOMAIN: &[u8] = b"nohack/mailbox/entry/v1";
/// 塊の中身の前に付くもの: 署名・書いた端末・列のハッシュ・長さ。
const FRAME: usize = 64 + 32 + 32 + 4;
/// 1 つの塊に入れる項目の量の目安。
const BATCH_BYTES: usize = BUCKETS[4] / 2;
/// これより長く郵便受けを確かめていなければ、端末どうしの同期も止める。
const STALE_SECS: u64 = 7 * 24 * 60 * 60;
/// 確かめた時刻を書き直す間隔。
const SEEN_EVERY: u64 = 60 * 60;
/// 項目はここまでしか入れない。残りは、端末を外す・鍵を作り直すといった一覧の変更のために空けておく
/// （鍵を作り直せば、空の郵便受けに移れる）。
const ROWS_UNTIL: u64 = MAX_MAILBOX_BYTES - (8 << 20);
/// 覚えておく、列の途中のハッシュの数。
const MAX_MARKS: usize = 256;
/// 先を越されたときにやり直す回数。
const MAX_TRIES: usize = 8;

/// 郵便受けのサーバーへ要求を届ける手段。届かなければ [`SyncError::MailboxUnreachable`]。
pub trait Courier: Send + Sync {
    fn send(&self, request: Vec<u8>) -> Result<Vec<u8>, SyncError>;
}

fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// 郵便受けのどこまでを見たか。
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Log {
    id: MailboxId,
    seq: u64,
    hash: [u8; 32],
    /// ここまでの塊の量。
    bytes: u64,
    /// 項目ごとに、郵便受けに入っているいちばん上の行の順位。これより上のものだけを送る。
    known: BTreeMap<String, Rank>,
    /// 郵便受けから知った一覧の、いちばん新しい版。
    generation: u64,
    /// 最近の位置とハッシュ。ほかの端末と見比べる。
    marks: BTreeMap<u64, [u8; 32]>,
    /// ほかの端末が見たと言う、まだこの端末には見えていない位置。
    ahead: Option<(u64, [u8; 32])>,
}

impl Log {
    fn new(id: MailboxId) -> Self {
        Self { id, seq: 0, hash: empty_hash(&id), bytes: 0, known: BTreeMap::new(), generation: 0, marks: BTreeMap::new(), ahead: None }
    }

    fn advance(&mut self, hash: [u8; 32], blob: &[u8]) {
        self.seq += 1;
        self.hash = hash;
        self.bytes += blob.len() as u64;
        self.marks.insert(self.seq, hash);
        while self.marks.len() > MAX_MARKS {
            self.marks.pop_first();
        }
    }
}

/// 鍵の世代が変わっても引き継ぐもの。
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
struct Seen {
    /// 最後に郵便受けを確かめた時刻。
    checked_at: u64,
    /// 確かめられない塊や、食い違いがあった。
    doubt: bool,
    full: bool,
}

/// ほかの端末と見比べる位置。
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Position {
    id: MailboxId,
    seq: u64,
    hash: [u8; 32],
}

#[derive(Serialize, Deserialize)]
enum Body {
    Rows(Vec<WireRow>),
    Roster(Box<RosterNote>),
}

/// 一覧の変更 1 つ。鍵は、宛先の端末だけが開ける。
#[derive(Serialize, Deserialize)]
struct RosterNote {
    config: WireConfig,
    cards: Vec<Card>,
    grants: Option<Grants>,
}

/// 送る用意のできた塊。
struct Parcel {
    request: Vec<u8>,
    blob: Vec<u8>,
    id: MailboxId,
    seq: u64,
    hash: [u8; 32],
    ranks: Vec<(String, Rank)>,
}

struct Keys {
    id: MailboxId,
    sign: SigningKey,
    seal: Zeroizing<[u8; 32]>,
}

impl Keys {
    fn aad(&self, seq: u64) -> Vec<u8> {
        encoding::concat(&[ENTRY_DOMAIN, &self.id, &seq.to_le_bytes()])
    }

    /// 端末の署名の対象。場所と、それまでの列に結び付ける。
    fn signed(&self, seq: u64, before: &[u8; 32], body: &[u8]) -> Vec<u8> {
        encoding::concat(&[ENTRY_DOMAIN, &self.id, &seq.to_le_bytes(), before, body])
    }

    /// 詰め物をして暗号化する。入りきらなければ None。
    fn seal(&self, me: &SigningKey, seq: u64, before: &[u8; 32], body: &[u8], rng: &mut (impl RngCore + CryptoRng)) -> Option<Vec<u8>> {
        let mut plain = Zeroizing::new(Vec::with_capacity(BUCKETS[4]));
        plain.extend_from_slice(&me.sign(&self.signed(seq, before, body)).to_bytes());
        plain.extend_from_slice(me.verifying_key().as_bytes());
        plain.extend_from_slice(before);
        plain.extend_from_slice(&u32::try_from(body.len()).ok()?.to_le_bytes());
        plain.extend_from_slice(body);
        let size = bucket_for(plain.len())?;
        plain.resize(size, 0);
        let sealed = seal(&self.seal, &self.aad(seq), &plain, rng).ok()?;
        Some([&sealed.nonce[..], &sealed.ciphertext].concat())
    }

    /// 開いて署名を確かめる。書いた端末、書いた端末が見ていた列のハッシュ、中身を返す。
    fn open(&self, seq: u64, blob: &[u8]) -> Option<(DeviceId, [u8; 32], Body)> {
        let (nonce, ciphertext) = blob.split_first_chunk::<NONCE_LEN>()?;
        let plain = open(&self.seal, &self.aad(seq), &Sealed { nonce: *nonce, ciphertext: ciphertext.to_vec() }).ok()?;
        let (head, rest) = plain.split_at_checked(FRAME)?;
        let len = u32::from_le_bytes(head[128..].try_into().ok()?) as usize;
        let body = rest.get(..len)?;
        let writer = DeviceId(head[64..96].try_into().ok()?);
        let before: [u8; 32] = head[96..128].try_into().ok()?;
        let signature = Signature::from_slice(&head[..64]).ok()?;
        VerifyingKey::from_bytes(&writer.0).ok()?.verify_strict(&self.signed(seq, &before, body), &signature).ok()?;
        Some((writer, before, decode(body)?))
    }
}

/// 郵便受けと同期した結果。
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Collected {
    pub imported: usize,
    pub rekeyed: bool,
    pub roster_changed: bool,
    pub skipped: Vec<DamagedItem>,
    /// 新しい塊を書いていた端末。
    pub writers: BTreeSet<DeviceId>,
    /// 大きすぎて送れない項目の数。
    pub too_big: usize,
}

impl Collected {
    fn merge(&mut self, more: Self) {
        self.imported += more.imported;
        self.rekeyed |= more.rekeyed;
        self.roster_changed |= more.roster_changed;
        self.skipped.extend(more.skipped);
        self.writers.extend(more.writers);
        self.too_big = more.too_big;
    }
}

/// 塊を読んだあと。
enum Step {
    /// 続きがある（または、新しい郵便受けに移った）。
    More,
    /// 最後まで読んだ。
    End,
    /// 郵便受けを使わなくなった。
    Off,
}

fn read_header<T: DeserializeOwned>(store: &Store, name: &str) -> Option<T> {
    store.header(name).ok().flatten().and_then(|b| decode(&b))
}

fn write_header<T: Serialize>(store: &Store, name: &str, value: &T) -> Result<(), SyncError> {
    store.set_header(name, &encode(value)).map_err(|e| SyncError::Vault(e.to_string()))
}

impl Group {
    /// 中央の郵便受けを使う集まりか。
    pub fn uses_mailbox(&self) -> bool {
        self.latest().mailbox
    }

    fn mailbox_keys(&self) -> Result<Keys, SyncError> {
        let (epoch, key) = self.transport.as_ref().ok_or(SyncError::Locked)?;
        if *epoch != self.latest().key_epoch {
            return Err(SyncError::NotReady);
        }
        let sign = SigningKey::from_bytes(&derive_key(&key[..], "nohack/mailbox/sign/v1", b""));
        Ok(Keys { id: sign.verifying_key().to_bytes(), sign, seal: derive_key(&key[..], "nohack/mailbox/seal/v1", b"") })
    }

    /// 今の郵便受けの読みかけ。鍵の世代が変わっていれば、最初から。
    fn log(&self, store: &Store, keys: &Keys) -> Log {
        // 壊れていても、最初から読み直せばよい（同じものを取り込み直しても変わらない）。
        read_header(store, LOG_HEADER).filter(|l: &Log| l.id == keys.id).unwrap_or_else(|| Log::new(keys.id))
    }

    fn mark_seen(&self, store: &Store, change: impl FnOnce(&mut Seen)) -> Result<(), SyncError> {
        let mut seen: Seen = read_header(store, SEEN_HEADER).unwrap_or_default();
        let before = (seen.checked_at, seen.doubt, seen.full);
        change(&mut seen);
        let fresh = seen.checked_at.abs_diff(before.0) < SEEN_EVERY;
        if fresh && (seen.doubt, seen.full) == (before.1, before.2) {
            return Ok(());
        }
        write_header(store, SEEN_HEADER, &seen)
    }

    /// 確かめられない塊や、端末ごとの食い違いを見つけた（利用者に知らせる）。
    pub fn mailbox_is_doubtful(&self, store: &Store) -> bool {
        self.uses_mailbox() && read_header::<Seen>(store, SEEN_HEADER).is_some_and(|s| s.doubt)
    }

    /// 郵便受けが一杯（鍵を作り直すと、新しい郵便受けに移る）。
    pub fn mailbox_is_full(&self, store: &Store) -> bool {
        self.uses_mailbox() && read_header::<Seen>(store, SEEN_HEADER).is_some_and(|s| s.full)
    }

    /// 長い間、郵便受けを確かめていないか。
    pub fn mailbox_is_stale(&self, store: &Store) -> bool {
        self.stale_at(store, now())
    }

    fn stale_at(&self, store: &Store, now: u64) -> bool {
        // まだ一度も確かめていなければ、ここから数え始める。
        let mut checked = now;
        let _ = self.uses_mailbox().then(|| {
            self.mark_seen(store, |s| {
                if s.checked_at == 0 {
                    s.checked_at = now;
                }
                checked = s.checked_at;
            })
        });
        self.uses_mailbox() && now.saturating_sub(checked) > STALE_SECS
    }

    pub(super) fn mailbox_position(&self, store: &Store) -> Option<Position> {
        let log = self.uses_mailbox().then(|| self.mailbox_keys().ok()).flatten().map(|keys| self.log(store, &keys))?;
        Some(Position { id: log.id, seq: log.seq, hash: log.hash })
    }

    /// ほかの端末が見た列と、この端末が見た列が同じか。
    pub(super) fn compare_position(&self, store: &Store, theirs: Option<Position>) -> Result<(), SyncError> {
        let Some(theirs) = theirs.filter(|t| t.seq > 0) else { return Ok(()) };
        let keys = self.mailbox_keys()?;
        let mut log = self.log(store, &keys);
        if theirs.id != log.id {
            return Ok(());
        }
        if theirs.seq > log.seq {
            log.ahead = Some((theirs.seq, theirs.hash));
            return write_header(store, LOG_HEADER, &log);
        }
        match log.marks.get(&theirs.seq) {
            Some(ours) if *ours != theirs.hash => self.mark_seen(store, |s| s.doubt = true),
            _ => Ok(()),
        }
    }

    fn read_request(&self, store: &Store) -> Result<(Vec<u8>, MailboxId, u64), SyncError> {
        self.may_change()?;
        let keys = self.mailbox_keys()?;
        let after = self.log(store, &keys).seq;
        Ok((Request::sign(Op::Read { after }, &keys.sign), keys.id, after))
    }

    /// 読んだ塊を、順に取り込む。
    #[allow(clippy::too_many_arguments)]
    fn take_in<P: HardwareKeyProvider>(&mut self, vault: &mut Vault<P>, asked: (MailboxId, u64), head: u64, blobs: &[Vec<u8>], reason: &str, done: &mut Collected, rng: &mut (impl RngCore + CryptoRng)) -> Result<Step, SyncError> {
        let keys = self.mailbox_keys()?;
        let mut log = self.log(vault.store(), &keys);
        // 待つ間に、別の経路で鍵が変わった。新しいほうを読み直す。
        if (log.id, log.seq) != asked {
            return Ok(Step::More);
        }
        // 前に見たところより短い: サーバーが古い状態を見せている。
        if head < log.seq {
            self.mark_seen(vault.store(), |s| s.doubt = true)?;
            return Err(SyncError::MailboxUnreachable);
        }
        let mut doubt = false;
        for blob in blobs {
            let (seq, hash) = (log.seq + 1, next_hash(&log.hash, blob));
            let opened = keys.open(seq, blob);
            // 書いた端末が見ていた列と、この端末が見た列が違う。項目のまとめ方は順番によらないので、中身は使う。
            doubt |= opened.as_ref().is_none_or(|(_, before, _)| *before != log.hash);
            let mut moved = None;
            match opened.filter(|(writer, ..)| self.members().contains(writer)) {
                None => doubt = true,
                Some((writer, _, Body::Rows(rows))) => {
                    let rows: Vec<RecordRow> = rows.into_iter().map(Into::into).collect();
                    let ranks: Vec<_> = rows.iter().map(|r| (r.id.clone(), row_rank(r))).collect();
                    done.imported += vault.import(rows, |a, b| row_rank(a) > row_rank(b), rng).map_err(vault_error)?;
                    for (id, rank) in ranks {
                        // 取り込めなかった行は数えない。数えると、壊れた行のせいで正しい項目を送らなくなる。
                        let local = vault.store().record(&id).map_err(|e| SyncError::Vault(e.to_string()))?;
                        if local.is_some_and(|l| row_rank(&l) >= rank) {
                            let known = log.known.entry(id).or_insert(rank);
                            *known = rank.max(*known);
                        }
                    }
                    if writer != self.me() {
                        done.writers.insert(writer);
                    }
                }
                Some((writer, _, Body::Roster(note))) => {
                    let (generation, epoch) = (note.config.generation, note.config.key_epoch);
                    let was = self.latest().key_epoch;
                    if self.take_roster(vault, writer, *note, &log, &mut doubt, reason, done, rng)? {
                        log.generation = log.generation.max(generation);
                        moved = (epoch > was).then_some(Step::More).or((!self.uses_mailbox()).then_some(Step::Off));
                    }
                }
            }
            log.advance(hash, blob);
            if let Some(step) = moved {
                // これより後ろに何が書いてあっても、読まない（外された端末も、まだ前の郵便受けに書ける）。
                write_header(vault.store(), LOG_HEADER, &log)?;
                return Ok(step);
            }
            if log.ahead.is_some_and(|(seq, hash)| seq == log.seq && hash != log.hash) {
                doubt = true;
            }
        }
        let end = log.seq >= head;
        if end && log.ahead.is_some_and(|(seq, _)| seq > log.seq) {
            // ほかの端末には見えている続きを、この端末に見せていない。
            doubt = true;
        }
        log.ahead = log.ahead.filter(|(seq, _)| *seq > log.seq && !end);
        if self.log(vault.store(), &keys) != log {
            write_header(vault.store(), LOG_HEADER, &log)?;
        }
        self.mark_seen(vault.store(), |s| {
            s.doubt |= doubt;
            if end {
                s.checked_at = now();
            }
        })?;
        if !end && blobs.is_empty() {
            return Err(SyncError::MailboxUnreachable);
        }
        Ok(if end { Step::End } else { Step::More })
    }

    /// 一覧の変更を、今の一覧の次の版として正しいときだけ受け入れる。受け入れたか、既に知っていれば真。
    #[allow(clippy::too_many_arguments)]
    fn take_roster<P: HardwareKeyProvider>(&mut self, vault: &mut Vault<P>, writer: DeviceId, note: RosterNote, log: &Log, doubt: &mut bool, reason: &str, done: &mut Collected, rng: &mut (impl RngCore + CryptoRng)) -> Result<bool, SyncError> {
        let config = note.config;
        if let Some(ours) = self.state.chain.iter().find(|c| c.generation == config.generation) {
            if ours.hash() == config.hash() {
                return Ok(true);
            }
            // 郵便受けで先に決まった版があれば、後から来た別の版は無効。まだなら、この端末が郵便受けを
            // 通さずに変えた一覧と食い違っている。
            let at = self.state.chain.iter().position(|c| c.generation == config.generation).unwrap_or(0);
            let valid = at > 0 && verified_chain(&self.state.chain[..at]).and_then(|mut t| extend(&mut t, &self.state.chain[at - 1], &config)).is_ok();
            *doubt = true;
            if valid && config.generation > log.generation && writer != self.me() {
                let _ = self.split_from::<()>(vault.store(), &writer);
            }
            return Ok(false);
        }
        if extend(&mut self.tracker.clone(), self.latest(), &config).is_err() {
            *doubt = true;
            return Ok(false);
        }
        let head = (config.generation, config.hash());
        let update = ChainUpdate { configs: vec![config], cards: note.cards, grants: note.grants, head };
        let applied = self.apply_chain(vault, &writer, update, reason, rng)?;
        done.roster_changed |= applied.roster_changed;
        done.rekeyed |= applied.rekeyed;
        done.skipped.extend(applied.skipped);
        Ok(true)
    }

    fn parcel(&self, store: &Store, body: &Body, ranks: Vec<(String, Rank)>, rng: &mut (impl RngCore + CryptoRng)) -> Result<Parcel, SyncError> {
        let keys = self.mailbox_keys()?;
        let log = self.log(store, &keys);
        let seq = log.seq + 1;
        let blob = keys.seal(&self.me, seq, &log.hash, &encode(body), rng).ok_or(SyncError::MailboxFull)?;
        let request = Request::sign(Op::Append { seq, blob: blob.clone() }, &keys.sign);
        Ok(Parcel { request, id: log.id, seq, hash: next_hash(&log.hash, &blob), blob, ranks })
    }

    /// 郵便受けにまだない項目を、入る分だけまとめる。
    fn next_rows(&self, store: &Store, done: &mut Collected, rng: &mut (impl RngCore + CryptoRng)) -> Result<Option<Parcel>, SyncError> {
        let keys = self.mailbox_keys()?;
        let log = self.log(store, &keys);
        let (mut rows, mut ranks, mut used) = (Vec::new(), Vec::new(), 0);
        done.too_big = 0;
        for row in store.records(true).map_err(|e| SyncError::Vault(e.to_string()))? {
            let rank = row_rank(&row);
            if log.known.get(&row.id).is_some_and(|known| *known >= rank) {
                continue;
            }
            let row = WireRow::from(row);
            let size = encode(&row).len();
            if size > MAX_ROW_BYTES {
                done.too_big += 1;
                continue;
            }
            if !rows.is_empty() && used + size > BATCH_BYTES {
                break;
            }
            used += size;
            ranks.push((row.id.clone(), rank));
            rows.push(row);
        }
        if rows.is_empty() {
            return Ok(None);
        }
        if log.bytes >= ROWS_UNTIL {
            self.mark_seen(store, |s| s.full = true)?;
            return Err(SyncError::MailboxFull);
        }
        self.parcel(store, &Body::Rows(rows), ranks, rng).map(Some)
    }

    /// 塊が郵便受けに入った。
    fn posted(&self, store: &Store, parcel: Parcel) -> Result<(), SyncError> {
        let keys = self.mailbox_keys()?;
        let mut log = self.log(store, &keys);
        // 鍵を作り直して新しい郵便受けに移ったあとなら、前の位置はもう要らない。
        if log.id == parcel.id && log.seq + 1 == parcel.seq {
            log.advance(parcel.hash, &parcel.blob);
            log.known.extend(parcel.ranks);
            log.generation = log.generation.max(self.generation());
            write_header(store, LOG_HEADER, &log)?;
        }
        self.mark_seen(store, |s| s.full = false)
    }

    /// 知らせを利用者が確かめた。
    pub fn clear_mailbox_doubt(&self, store: &Store) -> Result<(), SyncError> {
        self.mark_seen(store, |s| s.doubt = false)
    }
}

enum Sent {
    Accepted,
    /// 先に別の塊が入った。
    Behind,
}

fn ask(courier: &dyn Courier, request: Vec<u8>) -> Result<Reply, SyncError> {
    Reply::from_bytes(&courier.send(request)?).ok_or(SyncError::MailboxUnreachable)
}

const GONE: SyncError = SyncError::Locked;

/// 塊を送る。応答が失われたときは、入ったかどうかを読んで確かめる。
fn post<P: HardwareKeyProvider>(shared: &impl Shared<P>, courier: &dyn Courier, parcel: &Parcel) -> Result<Sent, SyncError> {
    for _ in 0..3 {
        match ask(courier, parcel.request.clone()) {
            Ok(Reply::Accepted) => return Ok(Sent::Accepted),
            Ok(Reply::Full) => {
                shared.with(|vault, group| group.mark_seen(vault.store(), |s| s.full = true)).ok_or(GONE)??;
                return Err(SyncError::MailboxFull);
            }
            Ok(Reply::Conflict { .. }) | Err(_) => {
                let read = shared
                    .with(|_, group| group.mailbox_keys().map(|keys| (keys.id, Request::sign(Op::Read { after: parcel.seq - 1 }, &keys.sign))))
                    .ok_or(GONE)??;
                if read.0 != parcel.id {
                    return Ok(Sent::Behind);
                }
                match ask(courier, read.1)? {
                    Reply::Page { blobs, .. } if blobs.first() == Some(&parcel.blob) => return Ok(Sent::Accepted),
                    Reply::Page { blobs, .. } if !blobs.is_empty() => return Ok(Sent::Behind),
                    Reply::Page { .. } => {}
                    _ => return Err(SyncError::MailboxUnreachable),
                }
            }
            Ok(_) => return Err(SyncError::MailboxUnreachable),
        }
    }
    Err(SyncError::MailboxUnreachable)
}

/// 郵便受けの続きを、最後まで取り込む。郵便受けを使う集まりのままなら真。
fn collect<P: HardwareKeyProvider>(shared: &impl Shared<P>, courier: &dyn Courier, reason: &str, done: &mut Collected, rng: &mut (impl RngCore + CryptoRng)) -> Result<bool, SyncError> {
    for _ in 0..MAX_PAGES {
        let (request, id, after) = shared
            .with(|vault, group| if vault.is_unlocked() { group.read_request(vault.store()) } else { Err(SyncError::Locked) })
            .ok_or(GONE)??;
        let Reply::Page { head, blobs } = ask(courier, request)? else { return Err(SyncError::MailboxUnreachable) };
        match shared.with(|vault, group| group.take_in(vault, (id, after), head, &blobs, reason, done, rng)).ok_or(GONE)?? {
            Step::More => {}
            Step::End => return Ok(true),
            Step::Off => return Ok(false),
        }
    }
    Ok(true)
}

/// 手元の変更を送る。先を越されたら偽。
fn deliver<P: HardwareKeyProvider>(shared: &impl Shared<P>, courier: &dyn Courier, done: &mut Collected, rng: &mut (impl RngCore + CryptoRng)) -> Result<bool, SyncError> {
    while let Some(parcel) = shared.with(|vault, group| group.next_rows(vault.store(), done, rng)).ok_or(GONE)?? {
        match post(shared, courier, &parcel)? {
            Sent::Accepted => shared.with(|vault, group| group.posted(vault.store(), parcel)).ok_or(GONE)??,
            Sent::Behind => return Ok(false),
        }
    }
    Ok(true)
}

/// 郵便受けと同期する（取り込んでから、手元の変更を送る）。`shared` は、通信を待つ間は握らない。
/// 途中で失敗しても、それまでに取り込んだ分は `done` に残る。
pub fn exchange<P: HardwareKeyProvider>(shared: &impl Shared<P>, courier: &dyn Courier, reason: &str, done: &mut Collected, rng: &mut (impl RngCore + CryptoRng)) -> Result<(), SyncError> {
    for _ in 0..MAX_TRIES {
        if !collect(shared, courier, reason, done, rng)? || deliver(shared, courier, done, rng)? {
            break;
        }
    }
    Ok(())
}

/// 使う郵便受け。複数のところから同じものを使う。
#[derive(Clone, Default)]
pub struct Mailbox {
    /// 住所の決まっていないアプリでは None。
    pub courier: Option<Arc<dyn Courier>>,
    /// 作り直された鍵を受け取るときの、本人確認の説明。
    pub reason: String,
    /// 一覧の変更のついでに取り込んだもの。次の同期の結果に足す。
    later: Arc<Mutex<Collected>>,
}

impl Mailbox {
    pub fn new(courier: Option<Arc<dyn Courier>>, reason: &str) -> Self {
        Self { courier, reason: reason.to_owned(), later: Arc::default() }
    }

    fn later(&self) -> MutexGuard<'_, Collected> {
        self.later.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// [`change_devices`]。
    pub fn change<P: HardwareKeyProvider>(&self, shared: &impl Shared<P>, change: Change<'_>, rng: &mut (impl RngCore + CryptoRng)) -> Result<Changed, SyncError> {
        let mut done = Collected::default();
        let changed = change_devices(shared, self.courier.as_deref(), change, &self.reason, &mut done, rng);
        self.later().merge(done);
        changed
    }

    /// [`exchange`]。郵便受けを使わない集まりでは、何もしない。
    pub fn sync<P: HardwareKeyProvider>(&self, shared: &impl Shared<P>, rng: &mut (impl RngCore + CryptoRng)) -> (Collected, Result<(), SyncError>) {
        let result = match (shared.with(|_, group| group.uses_mailbox()), &self.courier) {
            (None, _) => Err(GONE),
            (Some(false), _) => Ok(()),
            (_, None) => Err(SyncError::MailboxUnreachable),
            (_, Some(courier)) => {
                let mut done = Collected::default();
                let result = exchange(shared, &**courier, &self.reason, &mut done, rng);
                self.later().merge(done);
                result
            }
        };
        (std::mem::take(&mut *self.later()), result)
    }

    /// 手元の変更を今すぐ送る。先に受け取ったものは、次の [`Mailbox::sync`] の結果に足す。
    pub fn push<P: HardwareKeyProvider>(&self, shared: &impl Shared<P>, rng: &mut (impl RngCore + CryptoRng)) {
        if shared.with(|vault, group| vault.is_unlocked() && group.uses_mailbox()).unwrap_or(false) {
            let (done, _) = self.sync(shared, rng);
            self.later().merge(done);
        }
    }
}

/// 端末の一覧の変更。
pub enum Change<'a> {
    /// パスキーか、郵便受けを使うかの変更。
    Settings(Authorized),
    /// 相手の署名も済んだ、端末の追加。
    Add { card: &'a Card, approved: WireConfig },
    /// 端末を外す、または鍵の作り直し。
    Renew(Authorized),
}

pub enum Changed {
    Settings,
    Added(Box<Welcome>),
    Renewed(Renewed),
}

impl Group {
    /// 変更を、郵便受けに入れる形にする。
    fn note<P: HardwareKeyProvider>(&self, vault: &Vault<P>, change: &Change<'_>, rng: &mut (impl RngCore + CryptoRng)) -> Result<RosterNote, SyncError> {
        if !vault.is_unlocked() {
            return Err(SyncError::Locked);
        }
        let (config, grants) = match change {
            Change::Settings(change) => (&change.0.config, None),
            Change::Add { card, approved } => {
                if approved.config() != self.draft_add(card)?.config.config() {
                    return Err(SyncError::Outdated);
                }
                (approved, None)
            }
            Change::Renew(change) => (&change.0.config, Some(self.seal_grants(change, rng)?)),
        };
        self.still_next(config)?;
        // ほかの端末に断られるものを、郵便受けに入れない。
        extend(&mut self.tracker.clone(), self.latest(), config)?;
        let mut cards: Vec<Card> = config.members.iter().filter_map(|d| self.state.cards.get(d).cloned()).collect();
        if let Change::Add { card, .. } = change {
            cards.push((*card).clone());
        }
        Ok(RosterNote { config: config.clone(), cards, grants })
    }

    fn settle<P: HardwareKeyProvider>(&mut self, vault: &mut Vault<P>, change: Change<'_>, grants: Option<Grants>, rng: &mut (impl RngCore + CryptoRng)) -> Result<Changed, SyncError> {
        Ok(match change {
            Change::Settings(change) => {
                self.commit(vault.store(), change)?;
                Changed::Settings
            }
            Change::Add { card, approved } => Changed::Added(Box::new(self.finish_add(vault, card, approved, rng)?)),
            Change::Renew(change) => {
                let grants = match grants {
                    Some(grants) => grants,
                    None => self.seal_grants(&change, rng)?,
                };
                Changed::Renewed(self.renew_with(vault, change, grants, rng)?)
            }
        })
    }
}

/// 端末の一覧を変える。郵便受けを使う集まりでは、先に郵便受けに入れて順番を決め、それから手元で確定する。
///
/// 待つ間に別の端末が一覧を変えていたら [`SyncError::Outdated`]。郵便受けにつながらなければ何も変えない。
/// 例外は、郵便受けを使うのをやめるとき。サーバーがなくなっていても、やめられるようにする。
pub fn change_devices<P: HardwareKeyProvider>(shared: &impl Shared<P>, courier: Option<&dyn Courier>, change: Change<'_>, reason: &str, done: &mut Collected, rng: &mut (impl RngCore + CryptoRng)) -> Result<Changed, SyncError> {
    let uses = shared.with(|_, group| group.uses_mailbox()).ok_or(GONE)?;
    if !uses {
        return shared.with(|vault, group| group.settle(vault, change, None, rng)).ok_or(GONE)?;
    }
    let leaving = matches!(&change, Change::Settings(c) if !c.0.config.mailbox);
    let placed = match courier {
        Some(courier) => place(shared, courier, &change, reason, done, rng),
        None => Err(SyncError::MailboxUnreachable),
    };
    let (grants, parcel) = match placed {
        Ok((grants, parcel)) => (grants, Some(parcel)),
        Err(SyncError::MailboxUnreachable | SyncError::MailboxFull) if leaving => (None, None),
        Err(e) => return Err(e),
    };
    shared
        .with(|vault, group| {
            let changed = group.settle(vault, change, grants, rng)?;
            if let Some(parcel) = parcel {
                group.posted(vault.store(), parcel)?;
            }
            Ok::<_, SyncError>(changed)
        })
        .ok_or(GONE)?
}

fn place<P: HardwareKeyProvider>(shared: &impl Shared<P>, courier: &dyn Courier, change: &Change<'_>, reason: &str, done: &mut Collected, rng: &mut (impl RngCore + CryptoRng)) -> Result<(Option<Grants>, Parcel), SyncError> {
    for _ in 0..MAX_TRIES {
        if !collect(shared, courier, reason, done, rng)? {
            return Err(SyncError::Outdated);
        }
        let (grants, parcel) = shared
            .with(|vault, group| {
                let note = group.note(vault, change, rng)?;
                let grants = note.grants.clone();
                Ok::<_, SyncError>((grants, group.parcel(vault.store(), &Body::Roster(Box::new(note)), Vec::new(), rng)?))
            })
            .ok_or(GONE)??;
        if let Sent::Accepted = post(shared, courier, &parcel)? {
            return Ok((grants, parcel));
        }
    }
    Err(SyncError::Outdated)
}

#[cfg(test)]
mod tests;
