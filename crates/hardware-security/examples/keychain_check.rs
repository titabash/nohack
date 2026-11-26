//! 署名したアプリの中で、データ保護キーチェーンが使えるかを確かめるための小さなプログラム。
//!
//! 使い方: keychain_check local   … この端末だけの保存先で、書き込み・読み出し・削除を試す
//!         keychain_check icloud  … iCloud キーチェーンで同期される保存先で同じことを試す
//!
//! テスト用の値を書いて、読めることを確かめたら必ず消す。

use hardware_security::keychain::{self, KeychainError};

const SERVICE: &str = "com.moontechnica.nohack.check";
const ACCOUNT: &str = "keychain-check";

fn main() -> std::process::ExitCode {
    let synchronizable = match std::env::args().nth(1).as_deref() {
        Some("local") => false,
        Some("icloud") => true,
        _ => {
            eprintln!("usage: keychain_check local | icloud");
            return std::process::ExitCode::FAILURE;
        }
    };
    if !keychain::is_entitled() {
        println!("not entitled: this executable is not signed with keychain access");
        return std::process::ExitCode::FAILURE;
    }
    let run = || -> Result<(), KeychainError> {
        keychain::put(SERVICE, ACCOUNT, synchronizable, b"nohack keychain check")?;
        let read = keychain::get(SERVICE, ACCOUNT, synchronizable)?;
        let matches = read.as_deref().map(Vec::as_slice) == Some(b"nohack keychain check".as_slice());
        keychain::delete(SERVICE, ACCOUNT, synchronizable)?;
        let gone = keychain::get(SERVICE, ACCOUNT, synchronizable)?.is_none();
        println!("write+read: {}, removed afterwards: {}", if matches { "ok" } else { "MISMATCH" }, if gone { "ok" } else { "STILL THERE" });
        if matches && gone { Ok(()) } else { Err(KeychainError::Failed) }
    };
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            println!("failed: {e}");
            std::process::ExitCode::FAILURE
        }
    }
}
