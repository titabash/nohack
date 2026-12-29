//! つないできた相手の確認（macOS）。
//!
//! 拡張の呼び出し元（`chrome-extension://…`）は中継プログラムの自己申告なので、同じ利用者のプロセスなら
//! 誰でも名乗れる。利用者が許可した AI のログインのパスワードを、そういう相手に渡さないように、
//! 次の両方を署名で確かめる。
//!
//! 1. 相手が、このアプリと同じ開発者の署名が付いた `nohack-native-host` であること
//! 2. それを起動したのが、正規の署名が付いたブラウザであること（本物の中継プログラムを、ブラウザ以外が
//!    起動して話しかけるのを防ぐ）
//!
//! 相手は、プロセス番号ではなく監査トークンで特定する（番号は使い回される）。

use std::os::fd::RawFd;
use std::sync::OnceLock;

use core_foundation::base::{CFType, TCFType};
use core_foundation::data::CFData;
use core_foundation::dictionary::{CFDictionary, CFDictionaryRef};
use core_foundation::string::{CFString, CFStringRef};
use security_framework::os::macos::code_signing::{Flags, GuestAttributes, SecCode, SecRequirement};

#[link(name = "Security", kind = "framework")]
extern "C" {
    static kSecCodeInfoTeamIdentifier: CFStringRef;
    fn SecCodeCopySigningInformation(code: *const libc::c_void, flags: u32, information: *mut CFDictionaryRef) -> i32;
}
const SIGNING_INFORMATION: u32 = 1 << 1;

/// Developer ID（App Store の外で配る署名）で署名されていること。
const DEVELOPER_ID: &str = "anchor apple generic and certificate leaf[field.1.2.840.113635.100.6.1.13] exists";

/// 拡張を動かせるブラウザ（識別子、開発者）。
const BROWSERS: [(&str, &str); 11] = [
    ("com.google.Chrome", "EQHXZ8M8AV"),
    ("com.google.Chrome.beta", "EQHXZ8M8AV"),
    ("com.google.Chrome.dev", "EQHXZ8M8AV"),
    ("com.google.Chrome.canary", "EQHXZ8M8AV"),
    ("com.microsoft.edgemac", "UBF8T346G9"),
    ("com.microsoft.edgemac.Beta", "UBF8T346G9"),
    ("com.microsoft.edgemac.Dev", "UBF8T346G9"),
    ("com.microsoft.edgemac.Canary", "UBF8T346G9"),
    ("com.brave.Browser", "KL8N8XSYF4"),
    ("com.brave.Browser.beta", "KL8N8XSYF4"),
    ("com.brave.Browser.nightly", "KL8N8XSYF4"),
];

/// 監査トークン（カーネルが付ける、プロセスの身元）。
type Token = [u32; 8];

pub fn is_browser_host(socket: RawFd) -> bool {
    match own_team() {
        // 開発版。確かめる手がかりがない。
        Ok(None) => true,
        Ok(Some(team)) => comes_from_browser(socket, team),
        Err(()) => false,
    }
}

/// 自分が配布版なら、署名した開発者の番号。開発版（Developer ID でない）なら None。
fn own_team() -> Result<Option<&'static str>, ()> {
    static TEAM: OnceLock<Result<Option<String>, ()>> = OnceLock::new();
    TEAM.get_or_init(|| {
        let me = SecCode::for_self(Flags::NONE).map_err(|_| ())?;
        if !satisfies(&me, DEVELOPER_ID) {
            return Ok(None);
        }
        let mut information: CFDictionaryRef = std::ptr::null();
        // SAFETY: `me` は生きているコードへの参照。成功したときだけ、所有権のある辞書が書き込まれる。
        let information: CFDictionary<CFString, CFType> = unsafe {
            if SecCodeCopySigningInformation(me.as_CFTypeRef(), SIGNING_INFORMATION, &mut information) != 0 || information.is_null() {
                return Err(());
            }
            TCFType::wrap_under_create_rule(information)
        };
        // SAFETY: Security framework が持つ定数。
        let key = unsafe { CFString::wrap_under_get_rule(kSecCodeInfoTeamIdentifier) };
        let team = information.find(&key).and_then(|v| v.downcast::<CFString>()).ok_or(())?.to_string();
        // 条件の式に埋め込むので、決まった形のものだけ。
        if team.is_empty() || !team.bytes().all(|b| b.is_ascii_alphanumeric()) {
            return Err(());
        }
        Ok(Some(team))
    })
    .as_ref()
    .map(|team| team.as_deref())
    .map_err(|_| ())
}

fn comes_from_browser(socket: RawFd, team: &str) -> bool {
    let Some(token) = peer_token(socket) else { return false };
    if !is_our_host(&token, team) {
        return false;
    }
    let Some(parent) = parent_of(token[5] as i32) else { return false };
    // 親を調べる間に入れ替わっていないこと（トークンは、番号を使い回した別のプロセスには当たらない）。
    is_browser(parent) && is_our_host(&token, team)
}

fn peer_token(socket: RawFd) -> Option<Token> {
    let mut token: Token = [0; 8];
    let mut size = std::mem::size_of::<Token>() as libc::socklen_t;
    // SAFETY: `token` は `size` バイトの書き込める領域。
    let result = unsafe { libc::getsockopt(socket, libc::SOL_LOCAL, libc::LOCAL_PEERTOKEN, token.as_mut_ptr().cast(), &mut size) };
    (result == 0 && size as usize == std::mem::size_of::<Token>()).then_some(token)
}

fn is_our_host(token: &Token, team: &str) -> bool {
    let bytes: Vec<u8> = token.iter().flat_map(|word| word.to_ne_bytes()).collect();
    let data = CFData::from_buffer(&bytes);
    let mut who = GuestAttributes::new();
    who.set_audit_token(data.as_concrete_TypeRef());
    let wanted = format!("identifier \"nohack-native-host\" and anchor apple generic and certificate leaf[subject.OU] = \"{team}\"");
    SecCode::copy_guest_with_attribues(None, &who, Flags::NONE).is_ok_and(|code| satisfies(&code, &wanted))
}

fn is_browser(pid: i32) -> bool {
    let mut who = GuestAttributes::new();
    who.set_pid(pid);
    let Ok(code) = SecCode::copy_guest_with_attribues(None, &who, Flags::NONE) else { return false };
    let any: Vec<String> = BROWSERS.iter().map(|(id, team)| format!("(identifier \"{id}\" and certificate leaf[subject.OU] = \"{team}\")")).collect();
    satisfies(&code, &format!("anchor apple generic and ({})", any.join(" or ")))
}

fn satisfies(code: &SecCode, requirement: &str) -> bool {
    requirement.parse::<SecRequirement>().is_ok_and(|r| code.check_validity(Flags::NONE, &r).is_ok())
}

fn parent_of(pid: i32) -> Option<i32> {
    // SAFETY: 全て 0 でも正しい、数値だけの構造体。
    let mut info: libc::proc_bsdinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_bsdinfo>() as i32;
    // SAFETY: `info` は `size` バイトの書き込める領域。
    let read = unsafe { libc::proc_pidinfo(pid, libc::PROC_PIDTBSDINFO, 0, (&mut info as *mut libc::proc_bsdinfo).cast(), size) };
    (read == size && info.pbi_ppid > 1).then_some(info.pbi_ppid as i32)
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;
    use std::os::unix::net::{UnixListener, UnixStream};

    use super::*;

    #[test]
    fn a_program_that_is_not_our_host_is_refused() {
        let (a, _b) = UnixStream::pair().unwrap();
        let me = std::process::id() as i32;
        assert_eq!(peer_token(a.as_raw_fd()).unwrap()[5] as i32, me);
        assert!(!comes_from_browser(a.as_raw_fd(), "ABCDE12345"));
        assert!(!is_browser(me));
        assert_eq!(parent_of(me), Some(std::os::unix::process::parent_id() as i32));
    }

    #[test]
    fn a_development_build_does_not_check() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(own_team(), Ok(None));
        assert!(is_browser_host(a.as_raw_fd()));
    }

    /// 条件の式が、文法として正しいこと（間違っていると、本物も全部断ってしまう）。
    #[test]
    fn the_requirements_are_well_formed() {
        assert!(DEVELOPER_ID.parse::<SecRequirement>().is_ok());
        for (id, team) in BROWSERS {
            assert!(format!("identifier \"{id}\" and certificate leaf[subject.OU] = \"{team}\"").parse::<SecRequirement>().is_ok());
        }
    }

    /// 入っている本物の配布版と、動いている本物の Chrome で確かめる。手で動かす:
    /// `NOHACK_HOST=<nohack-native-host> NOHACK_TEAM=<番号> BROWSER_PID=<pid> cargo test -p local-ipc -- --ignored --nocapture`
    #[test]
    #[ignore = "needs an installed release build and a running browser"]
    fn the_real_host_and_browser_are_recognized() {
        let var = |name: &str| std::env::var(name).unwrap();
        let dir = std::env::temp_dir().join(format!("nh-peer-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let listener = UnixListener::bind(dir.join("bridge.sock")).unwrap();
        let mut host = std::process::Command::new(var("NOHACK_HOST"))
            .arg("chrome-extension://hegckmhilbokehmpffklegbddlknokfo/")
            .env("NOHACK_DATA_DIR", &dir)
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let body = br#"{"type":"status"}"#;
        let mut input = host.stdin.take().unwrap();
        std::io::Write::write_all(&mut input, &(body.len() as u32).to_ne_bytes()).unwrap();
        std::io::Write::write_all(&mut input, body).unwrap();
        let (peer, _) = listener.accept().unwrap();
        let token = peer_token(peer.as_raw_fd()).unwrap();
        let started = std::time::Instant::now();
        let ours = is_our_host(&token, &var("NOHACK_TEAM"));
        let whole = comes_from_browser(peer.as_raw_fd(), &var("NOHACK_TEAM"));
        let browser = is_browser(var("BROWSER_PID").parse().unwrap());
        let took = started.elapsed();
        host.kill().unwrap();
        host.wait().unwrap();
        std::fs::remove_dir_all(&dir).unwrap();
        println!("host={ours} started-by-this-test={whole} browser={browser} took={took:?}");
        assert!(ours, "the genuine host is recognized");
        assert!(!whole, "but not when something other than a browser started it");
        assert!(browser, "the genuine browser is recognized");
    }
}
