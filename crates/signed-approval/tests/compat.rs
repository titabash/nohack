//! JavaScript 実装（aegis-vault）が作ったベクトルと、バイト単位で一致することを確かめる。
//! 端末（iPhone）・Mac・以前の実装のどれが作った H でも、同じ署名が通るための試験。

use serde_json::Value;
use signed_approval::{canonical, request_hash, signed_message, verify_signature, Operation};

fn vectors() -> Value {
    serde_json::from_str(include_str!("vectors.json")).unwrap()
}

#[test]
fn canonical_matches_javascript() {
    for c in vectors()["canonical"].as_array().unwrap() {
        let got = canonical(&c["value"]).unwrap();
        assert_eq!(got, c["expected"].as_str().unwrap(), "case {}", c["name"]);
    }
}

#[test]
fn hash_and_signatures_match_javascript() {
    let v = vectors();
    let pk = hex::decode(v["publicKey"].as_str().unwrap()).unwrap();
    for r in v["requests"].as_array().unwrap() {
        let op: Operation = serde_json::from_value(r["operation"].clone()).unwrap();
        let h = request_hash(r["requestId"].as_str().unwrap(), r["nonce"].as_str().unwrap(), r["expiresAt"].as_u64().unwrap(), &op).unwrap();
        assert_eq!(h, r["hash"].as_str().unwrap(), "hash for {}", r["name"]);
        // JavaScript が作った署名（s が小さい形と大きい形）を、どちらも受ける。
        for key in ["signatureLow", "signatureHigh"] {
            let sig = hex::decode(r[key].as_str().unwrap()).unwrap();
            assert!(verify_signature(&pk, &h, &sig), "{key} for {}", r["name"]);
            // 1 ビットでも変えたら通らない。
            let mut bad = sig.clone();
            bad[10] ^= 1;
            assert!(!verify_signature(&pk, &h, &bad));
        }
        // 別の H には通らない。
        let sig = hex::decode(r["signatureLow"].as_str().unwrap()).unwrap();
        assert!(!verify_signature(&pk, &format!("{h}0"), &sig));
    }
    assert_eq!(signed_message("abc"), b"nohack-approval-v1|approve|abc");
}

#[test]
fn non_integer_numbers_are_rejected() {
    assert!(canonical(&serde_json::json!({"x": 1.5})).is_err());
}
