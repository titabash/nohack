//! 手元のサーバーと画面を確かめるための、アプリの代役。1 行 1 コマンドを標準入力から読む。
//! `create` | `link` | `status` | `deposit` | `recover`（別の端末として）| `recovery`

use custody_client::{new_account, Client, Recovery};
use rand_core::{OsRng, RngCore};
use recovery_engine::assisted::{self, Capsule, OuterKey};
use recovery_engine::RecoverySecret;

fn main() {
    let origin = std::env::args().nth(1).expect("the origin");
    let seed = || {
        let mut s = [0u8; 32];
        OsRng.fill_bytes(&mut s);
        s
    };
    let app = Client::new(&origin, &new_account(&mut OsRng), &seed()).expect("a client");
    let lost = Client::recovering(&origin, &seed()).expect("a client");
    for line in std::io::stdin().lines().map_while(Result::ok) {
        match line.trim() {
            "create" => println!("{:?}", app.create()),
            "link" => println!("{}", app.passkey_page().unwrap_or_else(|e| e.to_string())),
            "status" => println!("{:?}", app.status().map(|s| (s.passkeys, s.synced_passkey, s.pending.len()))),
            "deposit" => {
                let (secret, public) = RecoverySecret::generate(&mut OsRng);
                let shares = secret.split(2, 3, &mut OsRng).expect("shares");
                let group = assisted::group(&public, &shares, 2).expect("a group");
                let capsule = Capsule::seal(&group, "demo", 1, &OuterKey::generate(&mut OsRng), b"demo", &mut OsRng).expect("a capsule");
                println!("{:?}", app.deposit(1, "demo", &shares[0].encode(), &(group.to_bytes(), capsule.envelope_bytes()), vec![0; 64]));
            }
            "recover" => println!("{} {}", lost.recovery_page(), lost.check_code()),
            "recovery" => println!(
                "{}",
                match lost.recovery() {
                    Ok(Recovery::NotRequested) => "not requested".into(),
                    Ok(Recovery::Waiting { until }) => format!("waiting {until}"),
                    Ok(Recovery::Closed) => "closed".into(),
                    Ok(Recovery::Released(_)) => "released".into(),
                    Err(e) => e.to_string(),
                }
            ),
            _ => println!("?"),
        }
    }
}
