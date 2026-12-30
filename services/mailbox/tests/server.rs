use std::sync::Arc;

use ed25519_dalek::SigningKey;
use mailbox::Mailroom;
use mailbox_protocol::{Op, Refusal, Reply, Request, BUCKETS, SEAL_OVERHEAD};
use rand_core::OsRng;

const DAY: u64 = 24 * 60 * 60;
const NOW: u64 = 60 * 365 * DAY;

fn blob(fill: u8) -> Vec<u8> {
    vec![fill; BUCKETS[0] + SEAL_OVERHEAD]
}

fn append(room: &Mailroom, key: &SigningKey, seq: u64, fill: u8) -> Reply {
    room.handle(&Request::sign(Op::Append { seq, blob: blob(fill) }, key), NOW)
}

fn read(room: &Mailroom, key: &SigningKey, after: u64) -> Reply {
    room.handle(&Request::sign(Op::Read { after }, key), NOW)
}

#[test]
fn entries_have_one_order_and_mailboxes_are_separate() {
    let room = Mailroom::open(None).unwrap();
    let (a, b) = (SigningKey::generate(&mut OsRng), SigningKey::generate(&mut OsRng));
    assert_eq!(read(&room, &a, 0), Reply::Page { head: 0, blobs: vec![] });
    assert_eq!(append(&room, &a, 2, 1), Reply::Conflict { head: 0 });
    assert_eq!(append(&room, &a, 1, 1), Reply::Accepted);
    assert_eq!(append(&room, &a, 1, 2), Reply::Conflict { head: 1 }, "an entry cannot be replaced");
    assert_eq!(append(&room, &a, 2, 2), Reply::Accepted);
    assert_eq!(read(&room, &a, 0), Reply::Page { head: 2, blobs: vec![blob(1), blob(2)] });
    assert_eq!(read(&room, &a, 1), Reply::Page { head: 2, blobs: vec![blob(2)] });
    assert_eq!(read(&room, &a, u64::MAX), Reply::Page { head: 2, blobs: vec![] });
    assert_eq!(read(&room, &b, 0), Reply::Page { head: 0, blobs: vec![] });
}

#[test]
fn concurrent_writers_never_share_a_place() {
    let room = Arc::new(Mailroom::open(None).unwrap());
    let key = SigningKey::generate(&mut OsRng);
    for seq in 1..=5 {
        let accepted: usize = std::thread::scope(|s| {
            let tries: Vec<_> = (0..8).map(|i| s.spawn({ let (room, key) = (&room, &key); move || append(room, key, seq, i) == Reply::Accepted })).collect();
            tries.into_iter().map(|t| usize::from(t.join().unwrap())).sum()
        });
        assert_eq!(accepted, 1);
    }
}

#[test]
fn only_the_key_holder_can_use_a_mailbox_and_it_has_a_limit() {
    let room = Mailroom::with_limit(None, 2 * blob(0).len() as u64).unwrap();
    let key = SigningKey::generate(&mut OsRng);
    let mut forged = Request::sign(Op::Read { after: 0 }, &SigningKey::generate(&mut OsRng));
    forged[1..33].copy_from_slice(key.verifying_key().as_bytes());
    assert_eq!(room.handle(&forged, NOW), Reply::Refused(Refusal::Unauthorized));
    assert_eq!(append(&room, &key, 1, 1), Reply::Accepted);
    assert_eq!(append(&room, &key, 2, 1), Reply::Accepted);
    assert_eq!(append(&room, &key, 3, 1), Reply::Full);
    assert!(matches!(read(&room, &key, 0), Reply::Page { head: 2, .. }), "a full mailbox can still be read");
}

#[test]
fn unused_mailboxes_disappear_after_two_years() {
    let room = Mailroom::open(None).unwrap();
    let key = SigningKey::generate(&mut OsRng);
    append(&room, &key, 1, 1);
    assert_eq!(room.sweep(NOW + 700 * DAY).unwrap(), 0);
    room.handle(&Request::sign(Op::Read { after: 0 }, &key), NOW + 700 * DAY);
    assert_eq!(room.sweep(NOW + 1000 * DAY).unwrap(), 0, "reading counts as use");
    assert_eq!(room.sweep(NOW + 1500 * DAY).unwrap(), 1);
    assert_eq!(read(&room, &key, 0), Reply::Page { head: 0, blobs: vec![] });
}

/// 設計書の表にないものを保存していないこと。列を足したら、ここで止まる。
#[test]
fn nothing_beyond_the_documented_columns_is_stored() {
    let path = std::env::temp_dir().join(format!("nohack-mailbox-columns-{}.db", std::process::id()));
    let _ = std::fs::remove_file(&path);
    let room = Mailroom::open(Some(&path)).unwrap();
    let db = rusqlite::Connection::open(&path).unwrap();
    let columns: Vec<String> = db
        .prepare("SELECT m.name || '.' || c.name FROM sqlite_schema m, pragma_table_info(m.name) c WHERE m.type = 'table' ORDER BY 1")
        .unwrap()
        .query_map([], |r| r.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    assert_eq!(columns, ["blobs.blob", "blobs.mailbox", "blobs.seq", "mailboxes.bytes", "mailboxes.id", "mailboxes.month"]);
    drop((room, db));
    for end in ["", "-wal", "-shm"] {
        let _ = std::fs::remove_file(format!("{}{end}", path.display()));
    }
}
