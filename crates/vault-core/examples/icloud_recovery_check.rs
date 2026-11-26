//! 署名したアプリの中で、iCloud キーチェーンに預けた復旧断片を確かめるための小さなプログラム。
//!
//! 使い方:
//!   icloud_recovery_check check <vault.db の写し>
//!       iCloud キーチェーンにある断片だけで、その Vault を復旧できるかを確かめる。
//!       渡したファイルは書き換えられるので、必ず写しを渡すこと。
//!   icloud_recovery_check purge <vault_id>
//!       その Vault の断片を iCloud キーチェーンから消す（検証の後片付け）。

use std::path::Path;
use std::process::ExitCode;

use hardware_security::{KeyProtection, SecureEnclave};
use rand_core::OsRng;
use recovery_engine::placement::{clear, collect, ShareStore};
use vault_core::keychain_store::KeychainShareStore;
use vault_core::Vault;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let icloud = KeychainShareStore::icloud();
    if !icloud.is_available() {
        println!("not entitled: this executable is not signed with keychain access");
        return ExitCode::FAILURE;
    }
    match args.iter().map(String::as_str).collect::<Vec<_>>().as_slice() {
        ["check", path] => {
            let path = Path::new(path);
            let Some(vault_id) = Vault::<SecureEnclave>::stored_vault_id(path) else {
                println!("no vault at that path");
                return ExitCode::FAILURE;
            };
            let shares = collect(&vault_id, &[&icloud]);
            println!("shares found in iCloud Keychain: {}", shares.len());
            let refs: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
            let Ok(provider) = SecureEnclave::new() else { return ExitCode::FAILURE };
            match Vault::recover(path, provider, &refs, KeyProtection::DeviceOnly, &mut OsRng) {
                Ok((vault, _)) => {
                    let titles: Vec<String> = vault.list().map(|l| l.into_iter().map(|i| i.title).collect()).unwrap_or_default();
                    println!("recovered with those shares alone; items: {titles:?}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    println!("recovery failed: {e}");
                    ExitCode::FAILURE
                }
            }
        }
        ["purge", vault_id] => {
            clear(vault_id, &[&icloud]);
            println!("remaining shares in iCloud Keychain: {}", collect(vault_id, &[&icloud]).len());
            ExitCode::SUCCESS
        }
        _ => {
            eprintln!("usage: icloud_recovery_check check <copy of vault.db> | purge <vault_id>");
            ExitCode::FAILURE
        }
    }
}
