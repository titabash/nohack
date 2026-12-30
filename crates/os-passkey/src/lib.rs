//! パソコンの OS のパスキーの画面を出す（macOS と Windows）。
//!
//! 利用者の操作を待つ。画面のスレッドから呼ばないこと。返る値はどれも秘密ではないが、**正しいかは確かめて
//! いない**。呼び出し側が、チャレンジと公開鍵に照らして確かめること。

#[cfg(target_os = "macos")]
mod macos;
#[cfg(windows)]
mod windows;

#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("the user closed the passkey dialog")]
    Cancelled,
    #[error("passkeys are not available")]
    Unavailable,
}

/// 作るパスキー。
pub struct NewPasskey<'a> {
    pub rp_id: &'a str,
    /// パスキーの一覧に出る名前。
    pub name: &'a str,
    pub user_id: &'a [u8],
    pub challenge: &'a [u8],
    /// 既に登録済みのもの。同じ認証器には重ねて作らない。
    pub existing: Vec<&'a [u8]>,
}

pub struct Signed {
    pub credential_id: Vec<u8>,
    pub authenticator_data: Vec<u8>,
    pub client_data: Vec<u8>,
    pub signature: Vec<u8>,
}

/// パスキーを作り、attestationObject を返す。
pub fn create(new: &NewPasskey) -> Result<Vec<u8>, Error> {
    #[cfg(target_os = "macos")]
    return macos::create(new);
    #[cfg(windows)]
    return windows::create(new);
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = new;
        Err(Error::Unavailable)
    }
}

/// `allowed` のどれかで署名してもらう。
pub fn sign(rp_id: &str, challenge: &[u8], allowed: &[&[u8]]) -> Result<Signed, Error> {
    #[cfg(target_os = "macos")]
    return macos::sign(rp_id, challenge, allowed);
    #[cfg(windows)]
    return windows::sign(rp_id, challenge, allowed);
    #[cfg(not(any(target_os = "macos", windows)))]
    {
        let _ = (rp_id, challenge, allowed);
        Err(Error::Unavailable)
    }
}
