//! 確認コード（2FA）の計算。RFC 6238（TOTP）と RFC 4226（HOTP）。
//!
//! 秘密鍵は、Base32 の文字列か、認証アプリ用の QR コードの中身（`otpauth://totp/...`）で受け取る。
//! 秘密鍵は Drop 時に消す。

use hmac::{Hmac, Mac};
use zeroize::{Zeroize, ZeroizeOnDrop};

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum TotpError {
    #[error("the secret key is empty or not valid Base32")]
    BadSecret,
    #[error("unsupported or invalid otpauth URI")]
    BadUri,
    #[error("unsupported parameter: {0}")]
    BadParameter(&'static str),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Algorithm {
    Sha1,
    Sha256,
    Sha512,
}

/// 確認コードの設定と秘密鍵。
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Totp {
    secret: Vec<u8>,
    #[zeroize(skip)]
    algorithm: Algorithm,
    #[zeroize(skip)]
    digits: u32,
    #[zeroize(skip)]
    period: u64,
}

/// いまのコードと、あと何秒で切り替わるか。
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Code {
    pub code: String,
    pub seconds_left: u64,
    pub period: u64,
}

impl Totp {
    /// Base32 の秘密鍵、または `otpauth://totp/...` の URI から作る。
    pub fn parse(input: &str) -> Result<Self, TotpError> {
        let input = input.trim();
        if input.to_ascii_lowercase().starts_with("otpauth://") {
            return Self::from_uri(input);
        }
        Ok(Self { secret: decode_base32(input)?, algorithm: Algorithm::Sha1, digits: 6, period: 30 })
    }

    fn from_uri(uri: &str) -> Result<Self, TotpError> {
        let rest = &uri["otpauth://".len()..];
        let (kind, rest) = rest.split_once('/').ok_or(TotpError::BadUri)?;
        if !kind.eq_ignore_ascii_case("totp") {
            return Err(TotpError::BadUri);
        }
        let query = rest.split_once('?').map(|(_, q)| q).ok_or(TotpError::BadUri)?;
        let mut secret = None;
        let (mut algorithm, mut digits, mut period) = (Algorithm::Sha1, 6u32, 30u64);
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            match key.to_ascii_lowercase().as_str() {
                "secret" => secret = Some(decode_base32(&percent_decode(value))?),
                "algorithm" => {
                    algorithm = match value.to_ascii_uppercase().as_str() {
                        "SHA1" => Algorithm::Sha1,
                        "SHA256" => Algorithm::Sha256,
                        "SHA512" => Algorithm::Sha512,
                        _ => return Err(TotpError::BadParameter("algorithm")),
                    }
                }
                "digits" => {
                    digits = value.parse().map_err(|_| TotpError::BadParameter("digits"))?;
                    if !(6..=8).contains(&digits) {
                        return Err(TotpError::BadParameter("digits"));
                    }
                }
                "period" => {
                    period = value.parse().map_err(|_| TotpError::BadParameter("period"))?;
                    if period == 0 || period > 3600 {
                        return Err(TotpError::BadParameter("period"));
                    }
                }
                _ => {}
            }
        }
        Ok(Self { secret: secret.ok_or(TotpError::BadSecret)?, algorithm, digits, period })
    }

    /// 同じコードを出す設定か。
    pub fn same(&self, other: &Self) -> bool {
        (&self.secret, self.algorithm, self.digits, self.period) == (&other.secret, other.algorithm, other.digits, other.period)
    }

    /// 指定した時刻（UNIX 秒）のコード。
    pub fn at(&self, unix_seconds: u64) -> Code {
        let counter = unix_seconds / self.period;
        Code {
            code: self.hotp(counter),
            seconds_left: self.period - unix_seconds % self.period,
            period: self.period,
        }
    }

    fn hotp(&self, counter: u64) -> String {
        let message = counter.to_be_bytes();
        let digest = match self.algorithm {
            Algorithm::Sha1 => mac::<hmac::Hmac<sha1::Sha1>>(&self.secret, &message),
            Algorithm::Sha256 => mac::<Hmac<sha2::Sha256>>(&self.secret, &message),
            Algorithm::Sha512 => mac::<Hmac<sha2::Sha512>>(&self.secret, &message),
        };
        let offset = (digest[digest.len() - 1] & 0x0f) as usize;
        let binary = u32::from_be_bytes([digest[offset] & 0x7f, digest[offset + 1], digest[offset + 2], digest[offset + 3]]);
        let value = binary % 10u32.pow(self.digits);
        format!("{value:0width$}", width = self.digits as usize)
    }
}

fn mac<M: Mac + hmac::digest::KeyInit>(key: &[u8], message: &[u8]) -> Vec<u8> {
    let mut mac = <M as Mac>::new_from_slice(key).expect("HMAC accepts any key length");
    mac.update(message);
    mac.finalize().into_bytes().to_vec()
}

/// Base32（RFC 4648）。空白・ハイフン・小文字・末尾の `=` を許す。
fn decode_base32(text: &str) -> Result<Vec<u8>, TotpError> {
    let mut out = Vec::new();
    let (mut buffer, mut bits) = (0u32, 0u32);
    let mut any = false;
    for c in text.chars() {
        if c.is_whitespace() || c == '-' || c == '=' {
            continue;
        }
        let value = match c.to_ascii_uppercase() {
            c @ 'A'..='Z' => c as u32 - 'A' as u32,
            c @ '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => return Err(TotpError::BadSecret),
        };
        any = true;
        buffer = (buffer << 5) | value;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buffer >> bits) as u8);
            buffer &= (1 << bits) - 1;
        }
    }
    if !any || out.is_empty() {
        return Err(TotpError::BadSecret);
    }
    Ok(out)
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            // `%` の後ろが 16 進の 2 桁でなければ、そのままの文字として残す（後の検査で弾かれる）。
            // 文字の途中で切れる位置（`%` の後ろが日本語など）では `get` が None を返す。
            let hex = text.get(i + 1..i + 3).filter(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
            if let Some(v) = hex.and_then(|h| u8::from_str_radix(h, 16).ok()) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests;
