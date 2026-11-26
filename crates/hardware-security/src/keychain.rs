//! データ保護キーチェーンへの小さな値の保存（macOS / iOS）。
//!
//! ログインキーチェーンは使わない。データ保護キーチェーンは、署名とプロビジョニング
//! プロファイルで権限を与えられたアプリだけが使え、確認ダイアログを出さない。
//! 権限のない実行ファイル（署名していない開発ビルドやテスト）からは [`KeychainError::NotEntitled`] になる。
//!
//! `synchronizable` を真にすると、利用者の iCloud キーチェーンで端末間に同期される。
//! iCloud キーチェーンが有効かどうかは、この API からは確かめられない。無効なら値は
//! この端末にだけ残る。

use std::ffi::CString;
use std::os::raw::{c_char, c_int};

use zeroize::Zeroizing;

extern "C" {
    fn nh_kc_put(service: *const c_char, account: *const c_char, synchronizable: c_int, data: *const u8, len: isize) -> c_int;
    fn nh_kc_get(
        service: *const c_char,
        account: *const c_char,
        synchronizable: c_int,
        out: *mut u8,
        cap: isize,
        out_len: *mut isize,
    ) -> c_int;
    fn nh_kc_delete(service: *const c_char, account: *const c_char, synchronizable: c_int) -> c_int;
    fn nh_kc_entitled() -> c_int;
}

/// 1 項目の大きさの上限。
const MAX_VALUE_BYTES: usize = 4096;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KeychainError {
    /// この実行ファイルにはキーチェーンを使う権限がない（署名とプロファイルが必要）。
    #[error("this executable is not entitled to use the keychain")]
    NotEntitled,
    #[error("invalid input")]
    InvalidInput,
    #[error("keychain operation failed")]
    Failed,
}

fn names(service: &str, account: &str) -> Result<(CString, CString), KeychainError> {
    Ok((
        CString::new(service).map_err(|_| KeychainError::InvalidInput)?,
        CString::new(account).map_err(|_| KeychainError::InvalidInput)?,
    ))
}

fn check(status: c_int) -> Result<bool, KeychainError> {
    match status {
        0 => Ok(true),
        1 => Ok(false),
        -4 => Err(KeychainError::NotEntitled),
        -2 => Err(KeychainError::InvalidInput),
        _ => Err(KeychainError::Failed),
    }
}

/// 値を保存する。同じ名前の値があれば置き換える。
pub fn put(service: &str, account: &str, synchronizable: bool, value: &[u8]) -> Result<(), KeychainError> {
    if value.len() > MAX_VALUE_BYTES {
        return Err(KeychainError::InvalidInput);
    }
    let (service, account) = names(service, account)?;
    // SAFETY: 文字列は NUL 終端、value は value.len() バイトの有効な読み取り元。
    let status = unsafe {
        nh_kc_put(service.as_ptr(), account.as_ptr(), c_int::from(synchronizable), value.as_ptr(), value.len() as isize)
    };
    check(status).map(|_| ())
}

/// 値を読む。無ければ None。
pub fn get(service: &str, account: &str, synchronizable: bool) -> Result<Option<Zeroizing<Vec<u8>>>, KeychainError> {
    let (service, account) = names(service, account)?;
    let mut buf = Zeroizing::new(vec![0u8; MAX_VALUE_BYTES]);
    let mut len: isize = 0;
    // SAFETY: 文字列は NUL 終端、buf は MAX_VALUE_BYTES バイトの有効な書き込み先、len は有効な書き込み先。
    let status = unsafe {
        nh_kc_get(
            service.as_ptr(),
            account.as_ptr(),
            c_int::from(synchronizable),
            buf.as_mut_ptr(),
            MAX_VALUE_BYTES as isize,
            &mut len,
        )
    };
    if !check(status)? {
        return Ok(None);
    }
    let len = usize::try_from(len).ok().filter(|&l| l <= MAX_VALUE_BYTES).ok_or(KeychainError::Failed)?;
    buf.truncate(len);
    Ok(Some(buf))
}

/// 値を消す。無くても成功として扱う。
pub fn delete(service: &str, account: &str, synchronizable: bool) -> Result<(), KeychainError> {
    let (service, account) = names(service, account)?;
    // SAFETY: 文字列は NUL 終端。
    check(unsafe { nh_kc_delete(service.as_ptr(), account.as_ptr(), c_int::from(synchronizable)) }).map(|_| ())
}

/// この実行ファイルの署名に、キーチェーンを使う権限が入っているか。何も読み書きせずに確かめる。
pub fn is_entitled() -> bool {
    // SAFETY: 引数のない関数で、状態を変えない。
    unsafe { nh_kc_entitled() == 1 }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unsigned_test_binaries_are_refused_without_a_prompt() {
        // テストの実行ファイルは署名されていないので、権限がないと返るはず。
        // ここで確かめたいのは「確認ダイアログを出さず、ログインキーチェーンにも触れずに断る」こと。
        if is_entitled() {
            eprintln!("this test binary is entitled; skipping the refusal check");
            return;
        }
        assert_eq!(put("com.moontechnica.nohack.test", "a", false, b"x"), Err(KeychainError::NotEntitled));
        assert_eq!(put("bad\0name", "a", false, b"x"), Err(KeychainError::InvalidInput));
    }
}
