//! 検証用: Mac 側（Host）だけを動かす。ペアリングの QR の中身を書き出し、端末が参加したら自動で確認し、
//! 以後、数秒おきに承認を求めて結果を表示する。iOS のシミュレーターのアプリを相手に動かすための道具。
//!
//!   cargo run -p approval-link --example mac_sim -- <コードの書き出し先>

use std::time::Duration;

use approval_link::{Connectivity, Host};
use signed_approval::Operation;

#[tokio::main(flavor = "multi_thread")]
async fn main() {
    let out = std::env::args().nth(1).expect("path for the pairing code");
    // NOHACK_P2P=direct なら直接接続だけ（既定は公開リレーも使う。実機の iPhone と試すとき）。
    let connectivity = if std::env::var("NOHACK_P2P").as_deref() == Ok("direct") { Connectivity::DirectOnly } else { Connectivity::PublicRelays };
    let host = std::sync::Arc::new(Host::spawn(&[9u8; 32], connectivity, vec![], |d| eprintln!("devices: {}", d.len())).await.unwrap());
    let code = host.start_pairing();
    std::fs::write(&out, &code).unwrap();
    // iPhone のカメラで読むための QR（SVG）。
    let svg = qrcode::QrCode::new(code.as_bytes()).unwrap().render::<qrcode::render::svg::Color>().min_dimensions(640, 640).quiet_zone(true).build();
    std::fs::write(format!("{out}.svg"), svg).unwrap();
    eprintln!("pairing code written to {out}");
    loop {
        if let Some(v) = host.pairing_view() {
            if let (Some(name), Some(sas)) = (v.phone_name, v.sas) {
                eprintln!("phone {name:?} joined, code {sas}; confirming in 3 s");
                tokio::time::sleep(Duration::from_secs(3)).await;
                let rec = host.confirm_pairing().unwrap();
                eprintln!("enrolled {}", rec.name);
                break;
            }
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    // 既定は 1 回だけ依頼する。NOHACK_REQUESTS=n で回数、0 で無限に繰り返す。
    let max: u32 = std::env::var("NOHACK_REQUESTS").ok().and_then(|v| v.parse().ok()).unwrap_or(1);
    let mut n = 0;
    while max == 0 || n < max {
        n += 1;
        let h = std::sync::Arc::clone(&host);
        let op = Operation {
            kind: "use".into(),
            op: "fill".into(),
            agent_id: None,
            item_id: Some(format!("it{n}")),
            origin: Some("https://github.com".into()),
            method: None,
            path: None,
            body_hash: None,
            params: None,
            summary: format!("https://github.com に GitHub（tester）を入力 #{n}"),
        };
        eprintln!("request #{n}: waiting for the phone");
        let allowed = tokio::task::spawn_blocking(move || h.gate().request(op)).await.unwrap();
        eprintln!("request #{n}: {}", if allowed.is_some() { "APPROVED by device" } else { "not approved" });
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
}
