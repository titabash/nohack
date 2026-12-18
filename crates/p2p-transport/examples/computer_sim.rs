//! 確認用: 「前に人がいないパソコン」の代役。スマートフォンと 2 台で鍵を作り、項目を 1 つ置いて、
//! 合図のたびにその項目を開こうとする（スマートフォンの確認が要る）。
//!
//!   NOHACK_P2P=direct cargo run -p p2p-transport --example computer_sim -- <作業フォルダ> <スマートフォンのコードのファイル>
//!
//! 作業フォルダに `ask` というファイルを作ると、依頼を 1 回出す（中身は使う先のサイト。空なら github）。
//! 本物の認証情報には使わないこと。

#[cfg(target_os = "macos")]
fn main() {
    use std::path::PathBuf;
    use std::sync::Mutex;
    use std::time::Duration;

    use hardware_security::{KeyProtection, SecureEnclave};
    use p2p_transport::{addr_to_bytes, parse_pairing_code, Connectivity, P2pNode};
    use policy_engine::{Grant, ALL_RECORDS};
    use rand_core::OsRng;
    use storage::Store;
    use sync_engine::shared::SharedVault;
    use sync_engine::{distribute_vault_keys, run_dkg, Member, Network, Node, Purpose, RecordRef, Request, Response, Roster};
    use vault_core::ItemInput;

    let mut args = std::env::args().skip(1);
    let (Some(dir), Some(code_file)) = (args.next().map(PathBuf::from), args.next()) else {
        eprintln!("usage: computer_sim <work dir> <phone code file>");
        std::process::exit(2);
    };
    std::fs::create_dir_all(&dir).unwrap();
    let db = dir.join("computer.db");
    let _ = std::fs::remove_file(&db);
    let connectivity = match std::env::var("NOHACK_P2P").as_deref() {
        Ok("direct") => Connectivity::DirectOnly,
        _ => Connectivity::PublicRelays,
    };
    let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
    let mut node = Node::new(SecureEnclave::new().expect("Secure Enclave"), KeyProtection::DeviceOnly, &mut OsRng).unwrap();
    node.attach_store(Store::open(&db).unwrap());
    let seed = *node.identity_seed();
    let computer = rt.block_on(P2pNode::spawn(node, &seed, connectivity)).unwrap();
    let node = computer.node();

    println!("waiting for the phone's code at {code_file}");
    let info = loop {
        if let Some(info) = std::fs::read_to_string(&code_file).ok().and_then(|c| parse_pairing_code(&c)) {
            break info;
        }
        std::thread::sleep(Duration::from_millis(500));
    };
    assert!(info.guarded, "the phone must be a confirming device");
    let roster = Roster {
        vault_id: hex::encode(seed)[..32].to_owned(),
        key_epoch: 1,
        threshold: 2,
        members: vec![
            node.lock().unwrap().member(1),
            Member { device: info.device, participant: 2, transport_key: info.transport_key.clone(), guarded: true },
        ],
    };
    node.lock().unwrap().approve_roster(roster.clone()).unwrap();
    let mut network = computer.network_on(rt.handle().clone(), [info.addr.clone()]);
    let book = vec![(computer.device_id(), addr_to_bytes(&computer.addr()))];
    loop {
        match network.call(&info.device, Request::ProposeRoster { roster: roster.clone(), address_book: book.clone() }) {
            Ok(Response::Accepted) => break,
            other => {
                println!("proposal not delivered yet: {other:?}");
                std::thread::sleep(Duration::from_secs(2));
            }
        }
    }
    println!("fingerprint: {}  (confirm on the phone)", roster.fingerprint());
    let index_secret = loop {
        let mut me = node.lock().unwrap();
        if run_dkg(&mut me, &roster, &mut network, 0, &mut OsRng).is_ok() {
            break distribute_vault_keys(&mut me, &mut network, &mut OsRng).unwrap().1;
        }
        drop(me);
        std::thread::sleep(Duration::from_secs(2));
    };
    let wide = Grant { records: [ALL_RECORDS.to_string()].into(), max_per_window: 20, window_secs: 60, max_distinct_records: 50, expires_at: u64::MAX };
    node.lock().unwrap().set_grant(&info.device, wide);
    let mut vault = SharedVault::new(Store::open(&db).unwrap());
    vault.unlock_with(index_secret);
    let ctx = node.lock().unwrap().vault_context().unwrap();
    let item = ItemInput {
        title: "GitHub".into(),
        username: "octo-dev".into(),
        url: "https://github.com".into(),
        password: "stand-in-password".into(),
        notes: String::new(),
        totp: "JBSWY3DPEHPK3PXP".into(),
    };
    let id = vault.add(&ctx, &item, &mut OsRng).unwrap();
    let vault = Mutex::new(vault);
    println!("keys created; item added. create {}/ask to request it", dir.display());

    let ask = dir.join("ask");
    let mut n = 0;
    loop {
        std::thread::sleep(Duration::from_millis(500));
        let Ok(origin) = std::fs::read_to_string(&ask) else { continue };
        let _ = std::fs::remove_file(&ask);
        n += 1;
        let origin = if origin.trim().is_empty() { "https://github.com".to_owned() } else { origin.trim().to_owned() };
        let purpose = Purpose { kind: "agent_fill".into(), agent: "claude-code".into(), origin, note: String::new() };
        println!("request #{n}: asking the phone ({})", purpose.origin);
        let unwrap = |record: &RecordRef, envelope: &[u8], share: Vec<u8>| node.lock().unwrap().unwrap(record, envelope, &[share], &mut OsRng);
        let result = vault.lock().unwrap().reveal_from(&ctx, &mut network, &unwrap, &id, &ctx.guarded_peers, Some(&purpose));
        match result {
            Ok(secret) => println!("request #{n}: OPENED (password {} chars, one-time code set: {})", secret.password.len(), !secret.totp.is_empty()),
            Err(e) => println!("request #{n}: NOT OPENED ({e})"),
        }
    }
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("this helper needs macOS (Secure Enclave)");
}
