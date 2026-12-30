//! 本物の郵便受けのサーバーの処理を使い、間に「乗っ取られたサーバー」を挟んで確かめる。

use ::mailbox::Mailroom;
use hardware_security::{InsecureSoftwareKeys, KeyProtection};
use mailbox_protocol::Refusal;
use protocol::passkey::software::SoftwarePasskey;
use rand_core::OsRng;
use vault_core::sync::new_device_keys;

use super::super::tests::{add, first, id, invite, item, owner, password, pull, Device, Dir};
use super::*;

type Mangle = fn(Vec<Vec<u8>>) -> Vec<Vec<u8>>;
type Trick = Box<dyn Fn(&Request, Reply) -> Reply + Send + Sync>;

struct Office {
    room: Mailroom,
    trick: Mutex<Option<Trick>>,
    /// サーバーに届いた全てのバイト。
    received: Mutex<Vec<u8>>,
}

impl Office {
    fn new() -> Self {
        Self { room: Mailroom::open(None).unwrap(), trick: Mutex::default(), received: Mutex::default() }
    }

    fn turn(&self, trick: impl Fn(&Request, Reply) -> Reply + Send + Sync + 'static) {
        *self.trick.lock().unwrap() = Some(Box::new(trick));
    }

    fn honest(&self) {
        *self.trick.lock().unwrap() = None;
    }
}

impl Courier for Office {
    fn send(&self, request: Vec<u8>) -> Result<Vec<u8>, SyncError> {
        self.received.lock().unwrap().extend(&request);
        let reply = self.room.handle(&request, 60 * 365 * 24 * 60 * 60);
        let request = Request::verify(&request).unwrap();
        let reply = match &*self.trick.lock().unwrap() {
            Some(trick) => trick(&request, reply),
            None => reply,
        };
        Ok(reply.to_bytes())
    }
}

struct Down;
impl Courier for Down {
    fn send(&self, _: Vec<u8>) -> Result<Vec<u8>, SyncError> {
        Err(SyncError::MailboxUnreachable)
    }
}

fn go(d: &Device, office: &Office) -> Result<Collected, SyncError> {
    let mut done = Collected::default();
    exchange(&**d, office, "t", &mut done, &mut OsRng).map(|()| done)
}

fn settings(d: &Device, courier: Option<&dyn Courier>, on: bool) -> Result<(), SyncError> {
    let change = d.lock().unwrap().1.draft_mailbox(on)?.authorize(owner())?;
    change_devices(&**d, courier, Change::Settings(change), "t", &mut Collected::default(), &mut OsRng).map(|_| ())
}

fn draft_removal(d: &Device, gone: &[DeviceId]) -> Authorized {
    let (vault, group) = &*d.lock().unwrap();
    group.draft_remove(vault, gone, &mut OsRng).unwrap().authorize(owner()).unwrap()
}

fn remove(d: &Device, office: &Office, gone: &[DeviceId]) -> Result<(), SyncError> {
    let change = draft_removal(d, gone);
    change_devices(&**d, Some(office), Change::Renew(change), "t", &mut Collected::default(), &mut OsRng).map(|_| ())
}

fn doubtful(d: &Device) -> bool {
    let (vault, group) = &*d.lock().unwrap();
    group.mailbox_is_doubtful(vault.store())
}

fn log_of(d: &Device) -> Log {
    let (vault, group) = &*d.lock().unwrap();
    group.log(vault.store(), &group.mailbox_keys().unwrap())
}

/// `count` 台で、郵便受けを使い始めたところ。
fn group_of(dir: &Dir, office: &Office, count: usize) -> Vec<Device> {
    let a = first(dir);
    let mut devices = vec![a];
    for name in ["b", "c"].iter().take(count - 1) {
        let next = invite(dir, name, &devices[0]);
        devices.push(next);
    }
    settings(&devices[0], Some(office), true).unwrap();
    for d in &devices[1..] {
        pull(d, &devices[0]).unwrap();
    }
    for d in &devices {
        go(d, office).unwrap();
    }
    devices
}

/// 相手が開いていなくても、預けておいた変更を後で受け取れる。
#[test]
fn changes_wait_in_the_mailbox() {
    let (dir, office) = (Dir::new("mb-wait"), Office::new());
    let ids: Vec<_>;
    let devices = {
        let devices = group_of(&dir, &office, 2);
        ids = (0..300).map(|i| add(&devices[0], &format!("s{i}"), &format!("p{i}"))).collect();
        devices
    };
    let (a, b) = (&devices[0], &devices[1]);
    go(a, &office).unwrap();
    let got = go(b, &office).unwrap();
    assert_eq!((got.imported, got.writers.contains(&id(a))), (300, true));
    // 同時に変えても、同じ中身に落ち着く。
    a.lock().unwrap().0.update(&ids[0], &item("s0", "from-a"), &mut OsRng).unwrap();
    b.lock().unwrap().0.update(&ids[0], &item("s0", "from-b"), &mut OsRng).unwrap();
    b.lock().unwrap().0.delete(&ids[1]).unwrap();
    for d in [a, b, a, b] {
        go(d, &office).unwrap();
    }
    assert_eq!(password(a, &ids[0]), password(b, &ids[0]));
    assert_eq!(password(a, &ids[1]), None);
    let before = office.received.lock().unwrap().len();
    go(a, &office).unwrap();
    go(b, &office).unwrap();
    assert!(office.received.lock().unwrap().len() - before < 1000, "nothing is posted when nothing changed");
    assert!(!doubtful(a) && !doubtful(b));
}

#[test]
fn removal_reaches_everyone_through_the_mailbox() {
    let (dir, office) = (Dir::new("mb-remove"), Office::new());
    let devices = group_of(&dir, &office, 3);
    let (a, b, lost) = (&devices[0], &devices[1], &devices[2]);
    let offline = add(b, "offline", "p2");
    let old = log_of(lost).id;
    remove(a, &office, &[id(lost)]).unwrap();
    let new = add(a, "new", "after");
    go(a, &office).unwrap();

    // 外された端末は、前の郵便受けにはまだ書ける。誰も読まない。
    let stolen = add(lost, "stolen", "x");
    {
        let (vault, group) = &*lost.lock().unwrap();
        let mut log = group.log(vault.store(), &group.mailbox_keys().unwrap());
        let Reply::Page { head, blobs } = ask(&office, Request::sign(Op::Read { after: log.seq }, &group.mailbox_keys().unwrap().sign)).unwrap() else { panic!() };
        for blob in &blobs {
            log.advance(next_hash(&log.hash, blob), blob);
        }
        assert_eq!(head, log.seq);
        let rows = vault.store().records(true).unwrap().into_iter().map(WireRow::from).collect();
        write_header(vault.store(), LOG_HEADER, &log).unwrap();
        let parcel = group.parcel(vault.store(), &Body::Rows(rows), vec![], &mut OsRng).unwrap();
        assert_eq!(ask(&office, parcel.request), Ok(Reply::Accepted));
        write_header(vault.store(), LOG_HEADER, &Log::new(old)).unwrap();
    }
    let got = go(b, &office).unwrap();
    assert!(got.rekeyed && got.roster_changed && got.skipped.is_empty());
    go(a, &office).unwrap();
    for d in [a, b] {
        assert_eq!(password(d, &new).as_deref(), Some("after"));
        assert_eq!(password(d, &offline).as_deref(), Some("p2"));
        assert_eq!(password(d, &stolen), None);
        assert!(!doubtful(d));
        assert_ne!(log_of(d).id, old, "the group moved to a new mailbox");
    }
    assert_eq!(go(lost, &office), Err(SyncError::NotAMember));
    assert_eq!(password(lost, &new), None);
}

/// 2 台が同時に一覧を変えても、先に入ったほうに決まり、分かれない。
#[test]
fn the_mailbox_decides_the_order_of_list_changes() {
    let (dir, office) = (Dir::new("mb-order"), Office::new());
    let devices = group_of(&dir, &office, 3);
    let (a, b, c) = (&devices[0], &devices[1], &devices[2]);
    let slow = draft_removal(b, &[id(a)]);
    remove(a, &office, &[id(c)]).unwrap();
    let result = change_devices(&**b, Some(&office), Change::Renew(slow), "t", &mut Collected::default(), &mut OsRng).map(|_| ());
    assert_eq!(result, Err(SyncError::Outdated));
    go(a, &office).unwrap();
    let view = |d: &Device| d.lock().unwrap().1.members().to_vec();
    assert_eq!(view(a), view(b));
    assert!(view(a).contains(&id(a)) && !view(a).contains(&id(c)));
    assert!(pull(a, b).is_ok(), "the two devices still agree");
}

#[test]
fn a_new_device_is_announced_through_the_mailbox() {
    let (dir, office) = (Dir::new("mb-add"), Office::new());
    let devices = group_of(&dir, &office, 2);
    let (a, b) = (&devices[0], &devices[1]);
    let mail = add(a, "mail", "p1");
    let me = SigningKey::generate(&mut OsRng);
    let keys = new_device_keys(&InsecureSoftwareKeys, KeyProtection::DeviceOnly, &mut OsRng).unwrap();
    let card = Card::new(&me, &keys, "c");
    let proposal = a.lock().unwrap().1.draft_add(&card).unwrap().authorize(owner()).unwrap().into_config();
    let approved = accept_add(&me, &id(a), proposal).unwrap();
    let changed = change_devices(&**a, Some(&office), Change::Add { card: &card, approved }, "t", &mut Collected::default(), &mut OsRng).unwrap();
    let Changed::Added(welcome) = changed else { panic!() };
    let c = Mutex::new(join(&dir.0.join("c"), InsecureSoftwareKeys, &keys, me, &id(a), *welcome, "t", &mut OsRng).unwrap());
    go(a, &office).unwrap();
    assert!(go(b, &office).unwrap().roster_changed);
    exchange(&c, &office, "t", &mut Collected::default(), &mut OsRng).unwrap();
    assert_eq!(c.lock().unwrap().0.reveal(&mail).unwrap().password.as_str(), "p1");
    let (vault, group) = &*c.lock().unwrap();
    assert!(!group.mailbox_is_doubtful(vault.store()), "a newcomer can read the whole history");
}

/// 応答が失われた、または、郵便受けに入った直後にアプリが落ちた。
#[test]
fn lost_replies_and_crashes_do_not_lock_anyone_out() {
    let (dir, office) = (Dir::new("mb-crash"), Office::new());
    let devices = group_of(&dir, &office, 3);
    let (a, b, c) = (&devices[0], &devices[1], &devices[2]);
    // 入ったのに、入らなかったと答える。
    office.turn(|request, reply| match request.op {
        Op::Append { .. } if reply == Reply::Accepted => Reply::Refused(Refusal::Internal),
        _ => reply,
    });
    let id1 = add(a, "one", "p1");
    let _ = go(a, &office);
    office.honest();
    go(a, &office).unwrap();
    go(b, &office).unwrap();
    assert_eq!(password(b, &id1).as_deref(), Some("p1"));

    // 鍵の作り直しを郵便受けに入れたところで落ちた。確定していないが、自分宛ての鍵を受け取って追いつく。
    let change = Change::Renew(draft_removal(a, &[id(c)]));
    place(&**a, &office, &change, "t", &mut Collected::default(), &mut OsRng).unwrap();
    drop(change);
    assert!(go(b, &office).unwrap().rekeyed);
    let two = add(b, "two", "p2");
    go(b, &office).unwrap();
    assert!(go(a, &office).unwrap().rekeyed);
    assert_eq!(password(a, &two).as_deref(), Some("p2"));
    assert!(!doubtful(a) && !doubtful(b));
}

/// サーバーが列をいじると、気づく。嘘の中身を取り込むことはない。
#[test]
fn a_hijacked_server_is_noticed() {
    let tricks: [(&str, Mangle); 4] = [
        ("drop", |mut b| { b.remove(0); b }),
        ("reorder", |mut b| { b.reverse(); b }),
        ("repeat", |mut b| { b[1] = b[0].clone(); b }),
        ("alter", |mut b| { let at = b[0].len() - 1; b[0][at] ^= 1; b }),
    ];
    for (name, trick) in tricks {
        let (dir, office) = (Dir::new(&format!("mb-hijack-{name}")), Office::new());
        let devices = group_of(&dir, &office, 2);
        let (a, b) = (&devices[0], &devices[1]);
        for title in ["one", "two"] {
            add(a, title, title);
            go(a, &office).unwrap();
        }
        office.turn(move |_, reply| match reply {
            Reply::Page { head, blobs } if blobs.len() >= 2 => Reply::Page { head, blobs: trick(blobs) },
            other => other,
        });
        let _ = go(b, &office);
        assert!(doubtful(b), "{name}");
    }
}

#[test]
fn rolling_back_or_showing_different_views_is_noticed() {
    let (dir, office) = (Dir::new("mb-rollback"), Office::new());
    let devices = group_of(&dir, &office, 2);
    let (a, b) = (&devices[0], &devices[1]);
    add(a, "seen", "p");
    go(a, &office).unwrap();
    go(b, &office).unwrap();
    // 前より短い列を見せる。
    office.turn(|_, reply| match reply {
        Reply::Page { .. } => Reply::Page { head: 0, blobs: vec![] },
        other => other,
    });
    assert_eq!(go(b, &office), Err(SyncError::MailboxUnreachable));
    assert!(doubtful(b));
    {
        let (vault, group) = &*b.lock().unwrap();
        group.clear_mailbox_doubt(vault.store()).unwrap();
    }
    office.honest();
    go(b, &office).unwrap();
    assert!(!doubtful(b));

    // 片方の端末にだけ続きを隠す。端末どうしが会うと、食い違いに気づく。
    add(a, "hidden", "p");
    go(a, &office).unwrap();
    let seen = log_of(b).seq;
    office.turn(move |_, reply| match reply {
        Reply::Page { .. } => Reply::Page { head: seen, blobs: vec![] },
        other => other,
    });
    go(b, &office).unwrap();
    assert!(!doubtful(b), "not noticeable on its own");
    pull(b, a).unwrap();
    // 会って中身は届いたので、送るものはない。続きがあるはずなのに、見せてもらえない。
    let _ = go(b, &office);
    assert!(doubtful(b));
}

/// 盗まれた端末は、パスキーなしでは一覧を変えられない。でたらめを書いても、外すことは妨げられない。
#[test]
fn a_stolen_device_cannot_take_over() {
    let (dir, office) = (Dir::new("mb-stolen"), Office::new());
    let devices = group_of(&dir, &office, 3);
    let (a, b, thief) = (&devices[0], &devices[1], &devices[2]);
    let own = SoftwarePasskey::new(&mut OsRng);
    let (ia, ib, it) = (id(a), id(b), id(thief));
    {
        let (vault, group) = &*thief.lock().unwrap();
        // 自分で作ったパスキーでは、承認できない。
        assert!(group.draft_remove(vault, &[ia, ib], &mut OsRng).unwrap().authorize(&own).is_err());
        // 一覧の決まりを無視して、郵便受けに直接書く。
        let mut forged = group.latest().clone();
        forged.generation += 1;
        forged.prev_hash = group.latest().hash();
        forged.members.retain(|m| *m == it);
        let note = RosterNote { config: forged, cards: vec![], grants: None };
        let post = |body: Body| {
            let parcel = group.parcel(vault.store(), &body, vec![], &mut OsRng).unwrap();
            assert_eq!(ask(&office, parcel.request.clone()), Ok(Reply::Accepted));
            group.posted(vault.store(), parcel).unwrap();
        };
        post(Body::Roster(Box::new(note)));
        // 暗号化もしていない塊。
        let (keys, log) = (group.mailbox_keys().unwrap(), group.log(vault.store(), &group.mailbox_keys().unwrap()));
        let junk = vec![7; BUCKETS[0] + mailbox_protocol::SEAL_OVERHEAD];
        assert_eq!(ask(&office, Request::sign(Op::Append { seq: log.seq + 1, blob: junk }, &keys.sign)), Ok(Reply::Accepted));
    }
    go(a, &office).unwrap();
    assert!(doubtful(a));
    assert_eq!(a.lock().unwrap().1.members().len(), 3, "the forged list is ignored");
    remove(a, &office, &[id(thief)]).unwrap();
    let after = add(a, "after", "p");
    go(a, &office).unwrap();
    go(b, &office).unwrap();
    assert_eq!(password(b, &after).as_deref(), Some("p"));
}

/// 郵便受けが項目で一杯になっても、鍵の作り直しは入り、空の郵便受けに移れる。
#[test]
fn a_full_mailbox_can_be_left_behind() {
    let (dir, office) = (Dir::new("mb-full"), Office::new());
    let devices = group_of(&dir, &office, 2);
    let (a, b) = (&devices[0], &devices[1]);
    {
        let (vault, group) = &*a.lock().unwrap();
        let log = Log { bytes: ROWS_UNTIL, ..group.log(vault.store(), &group.mailbox_keys().unwrap()) };
        write_header(vault.store(), LOG_HEADER, &log).unwrap();
    }
    let id = add(a, "more", "p");
    assert_eq!(go(a, &office), Err(SyncError::MailboxFull));
    let full = |d: &Device| { let (v, g) = &*d.lock().unwrap(); g.mailbox_is_full(v.store()) };
    assert!(full(a));
    let change = {
        let (vault, group) = &*a.lock().unwrap();
        group.draft_rekey(vault, &mut OsRng).unwrap().authorize(owner()).unwrap()
    };
    change_devices(&**a, Some(&office), Change::Renew(change), "t", &mut Collected::default(), &mut OsRng).unwrap();
    go(a, &office).unwrap();
    assert!(!full(a));
    go(b, &office).unwrap();
    assert_eq!(password(b, &id).as_deref(), Some("p"));
}

#[test]
fn a_device_that_stops_checking_the_mailbox_stops_syncing_directly() {
    let (dir, office) = (Dir::new("mb-stale"), Office::new());
    let devices = group_of(&dir, &office, 2);
    let (a, b) = (&devices[0], &devices[1]);
    assert!(pull(a, b).is_ok());
    {
        let (vault, group) = &*a.lock().unwrap();
        assert!(!group.stale_at(vault.store(), now() + STALE_SECS - 60));
        assert!(group.stale_at(vault.store(), now() + STALE_SECS + 60));
        write_header(vault.store(), SEEN_HEADER, &Seen { checked_at: now() - STALE_SECS - 60, ..Seen::default() }).unwrap();
    }
    assert_eq!(pull(a, b), Err(SyncError::MailboxStale));
    assert_eq!(pull(b, a), Err(SyncError::NotReady), "nor does it answer");
    go(a, &office).unwrap();
    assert!(pull(a, b).is_ok() && pull(b, a).is_ok());
}

/// サーバーがなくなっても、使うのをやめられる。一覧の変更は、郵便受けなしでは進めない。
#[test]
fn the_server_can_be_left_even_when_it_is_gone() {
    let (dir, office) = (Dir::new("mb-leave"), Office::new());
    let devices = group_of(&dir, &office, 2);
    let (a, b) = (&devices[0], &devices[1]);
    let change = draft_removal(a, &[id(b)]);
    let result = change_devices(&**a, Some(&Down), Change::Renew(change), "t", &mut Collected::default(), &mut OsRng).map(|_| ());
    assert_eq!(result, Err(SyncError::MailboxUnreachable));
    assert_eq!(a.lock().unwrap().1.members().len(), 2, "nothing changed");
    settings(a, Some(&Down), false).unwrap();
    pull(b, a).unwrap();
    assert!(!a.lock().unwrap().1.uses_mailbox() && !b.lock().unwrap().1.uses_mailbox());
    let id1 = add(a, "direct", "p");
    pull(b, a).unwrap();
    assert_eq!(password(b, &id1).as_deref(), Some("p"));
}

/// サーバーに届いたものを全て調べても、個人の情報も中身も、端末の見分けも出てこない。
#[test]
fn the_server_learns_nothing_about_the_user() {
    let (dir, office) = (Dir::new("mb-leak"), Office::new());
    let devices = group_of(&dir, &office, 3);
    let (a, b, c) = (&devices[0], &devices[1], &devices[2]);
    for d in &devices {
        let mut input = item("MARK-TITLE", "MARK-PASSWORD");
        (input.username, input.notes, input.url) = ("MARK-USER".into(), "MARK-NOTES".into(), "https://mark-url.example".into());
        d.lock().unwrap().0.add(&input, &mut OsRng).unwrap();
        go(d, &office).unwrap();
    }
    remove(a, &office, &[id(c)]).unwrap();
    go(a, &office).unwrap();
    go(b, &office).unwrap();
    let received = office.received.lock().unwrap();
    let mut marks: Vec<Vec<u8>> = ["MARK-", "mark-url", "device"].iter().map(|m| m.as_bytes().to_vec()).collect();
    marks.push(a.lock().unwrap().0.vault_id().as_bytes().to_vec());
    marks.push(owner().public().credential_id);
    for d in &devices {
        marks.push(id(d).0.to_vec());
        marks.push(id(d).to_hex().into_bytes());
    }
    for mark in marks {
        assert!(!received.windows(mark.len()).any(|w| w == mark), "leaked {mark:?}");
    }
}
