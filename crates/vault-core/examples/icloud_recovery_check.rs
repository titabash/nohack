//! 署名したアプリの中で、iCloud キーチェーンに預けた復旧断片を確かめるための小さなプログラム。
//!
//! 使い方:
//!   icloud_recovery_check check <vault.db の写し>
//!       iCloud キーチェーンにある断片だけで、その Vault を復旧できるかを確かめる。
//!       渡したファイルは書き換えられるので、必ず写しを渡すこと。
//!   icloud_recovery_check restore <バックアップ> <新しい vault.db の場所>
//!       バックアップと iCloud キーチェーンの断片だけで、新しい場所に復元できるかを確かめる。
//!   icloud_recovery_check purge <vault_id>
//!       その Vault の断片を iCloud キーチェーンから消す（検証の後片付け）。

// macOS と iOS のキーチェーンを確かめるためのもの。ほかの OS では何もしない。
#[cfg(any(target_os = "macos", target_os = "ios"))]
mod apple {
use std::path::Path;
use std::process::ExitCode;

use hardware_security::{KeyProtection, SecureEnclave};
use rand_core::OsRng;
use recovery_engine::placement::{clear, collect, ShareStore};
use vault_core::keychain_store::KeychainShareStore;
use vault_core::Vault;

pub fn main() -> ExitCode {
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
        ["restore", backup, new_db] => {
            let Ok(bytes) = std::fs::read(backup) else {
                println!("cannot read the backup");
                return ExitCode::FAILURE;
            };
            let Some((vault_id, _)) = vault_core::backup::peek(&bytes) else {
                println!("not a backup file");
                return ExitCode::FAILURE;
            };
            let shares = collect(&vault_id, &[&icloud]);
            println!("backup size: {} bytes; shares found in iCloud Keychain: {}", bytes.len(), shares.len());
            let refs: Vec<&str> = shares.iter().map(|s| s.as_str()).collect();
            let Ok(provider) = SecureEnclave::new() else { return ExitCode::FAILURE };
            match Vault::restore_from_backup(Path::new(new_db), provider, &bytes, &refs, KeyProtection::DeviceOnly, &mut OsRng) {
                Ok((vault, _)) => {
                    let titles: Vec<String> = vault.list().map(|l| l.into_iter().map(|i| i.title).collect()).unwrap_or_default();
                    println!("restored onto a fresh database from the backup and iCloud shares alone; items: {titles:?}");
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    println!("restore failed: {e}");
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
            eprintln!("usage: icloud_recovery_check check <copy of vault.db> | restore <backup> <new vault.db> | purge <vault_id>");
            ExitCode::FAILURE
        }
    }
}
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
fn main() -> std::process::ExitCode {
    apple::main()
}

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
fn main() {
    eprintln!("this helper needs macOS or iOS (keychain)");
}
