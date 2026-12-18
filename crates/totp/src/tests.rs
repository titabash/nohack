use super::*;

fn base32(bytes: &[u8]) -> String {
    const A: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    let (mut out, mut buffer, mut bits) = (String::new(), 0u32, 0u32);
    for &b in bytes {
        buffer = (buffer << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(A[((buffer >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(A[((buffer << (5 - bits)) & 31) as usize] as char);
    }
    out
}

// RFC 6238 の付録 B のテストベクトル（8 桁、30 秒）。
const TIMES: [u64; 6] = [59, 1111111109, 1111111111, 1234567890, 2000000000, 20000000000];

fn check(algorithm: &str, secret: &[u8], expected: [&str; 6]) {
    let uri = format!("otpauth://totp/x?secret={}&algorithm={algorithm}&digits=8", base32(secret));
    let totp = Totp::parse(&uri).unwrap();
    for (t, want) in TIMES.iter().zip(expected) {
        assert_eq!(totp.at(*t).code, want, "{algorithm} at {t}");
    }
}

#[test]
fn rfc6238_sha1() {
    check("SHA1", b"12345678901234567890", ["94287082", "07081804", "14050471", "89005924", "69279037", "65353130"]);
}

#[test]
fn rfc6238_sha256() {
    check("SHA256", b"12345678901234567890123456789012", ["46119246", "68084774", "67062674", "91819424", "90698825", "77737706"]);
}

#[test]
fn rfc6238_sha512() {
    check(
        "SHA512",
        b"1234567890123456789012345678901234567890123456789012345678901234",
        ["90693936", "25091201", "99943326", "93441116", "38618901", "47863826"],
    );
}

#[test]
fn a_plain_base32_secret_gives_six_digits_every_thirty_seconds() {
    // 認証アプリの標準の例（RFC 4226 の秘密鍵）
    let totp = Totp::parse("GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ").unwrap();
    let code = totp.at(59);
    assert_eq!(code.code, "287082");
    assert_eq!(code.seconds_left, 1);
    assert_eq!(code.period, 30);
    assert_eq!(totp.at(60).seconds_left, 30);
}

#[test]
fn spaces_hyphens_and_lowercase_are_accepted() {
    let a = Totp::parse("GEZD GNBV-GY3T qojq").unwrap();
    let b = Totp::parse("GEZDGNBVGY3TQOJQ").unwrap();
    assert_eq!(a.at(1000).code, b.at(1000).code);
}

#[test]
fn bad_input_is_rejected() {
    assert_eq!(Totp::parse("").err(), Some(TotpError::BadSecret));
    assert_eq!(Totp::parse("!!!!").err(), Some(TotpError::BadSecret));
    assert_eq!(Totp::parse("otpauth://hotp/x?secret=GEZDGNBV").err(), Some(TotpError::BadUri));
    assert_eq!(Totp::parse("otpauth://totp/x").err(), Some(TotpError::BadUri));
    assert_eq!(Totp::parse("otpauth://totp/x?secret=GEZDGNBV&digits=3").err(), Some(TotpError::BadParameter("digits")));
    assert_eq!(Totp::parse("otpauth://totp/x?secret=GEZDGNBV&period=0").err(), Some(TotpError::BadParameter("period")));
    assert_eq!(Totp::parse("otpauth://totp/x?secret=GEZDGNBV&algorithm=MD5").err(), Some(TotpError::BadParameter("algorithm")));
}

#[test]
fn a_uri_with_a_label_and_issuer_is_parsed() {
    let totp = Totp::parse("otpauth://totp/Example:alice%40example.com?secret=GEZDGNBVGY3TQOJQ&issuer=Example&period=60").unwrap();
    assert_eq!(totp.at(0).period, 60);
}

#[test]
fn malformed_percent_escapes_are_rejected_without_panicking() {
    // `%` の後ろが文字の途中で切れる（以前は範囲外の切り出しで異常終了した）
    assert_eq!(Totp::parse("otpauth://totp/x?secret=%aé").err(), Some(TotpError::BadSecret));
    assert_eq!(Totp::parse("otpauth://totp/x?secret=%é").err(), Some(TotpError::BadSecret));
    assert_eq!(Totp::parse("otpauth://totp/x?secret=GEZDGNBV%").err(), Some(TotpError::BadSecret));
    assert_eq!(Totp::parse("otpauth://totp/x?secret=GEZDGNBV%4").err(), Some(TotpError::BadSecret));
    assert_eq!(Totp::parse("otpauth://totp/x?secret=%z1GEZDGNBV").err(), Some(TotpError::BadSecret));
    // 符号つきの数は 16 進の 2 桁ではない
    assert_eq!(Totp::parse("otpauth://totp/x?secret=GEZDGNBV%+1").err(), Some(TotpError::BadSecret));
    // 正しい書き方は、末尾にあっても今までどおり読める（%3D は `=`、%47 は `G`）
    let plain = Totp::parse("GEZDGNBVGY3TQOJQ").unwrap();
    for uri in ["otpauth://totp/x?secret=GEZDGNBVGY3TQOJQ%3D", "otpauth://totp/x?secret=%47EZDGNBVGY3TQOJQ"] {
        assert_eq!(Totp::parse(uri).unwrap().at(1000).code, plain.at(1000).code);
    }
}
