//! macOS では、OS のパスキーの画面への橋渡し（Swift）を静的ライブラリにして組み込む。

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=swift");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let out = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86_64") => "x86_64",
        other => panic!("unsupported macOS architecture: {other:?}"),
    };
    let status = Command::new("xcrun")
        .args(["--sdk", "macosx", "swiftc", "-parse-as-library", "-emit-library", "-static", "-module-name", "NoHackPasskey", "-O"])
        .args(["-target", &format!("{arch}-apple-macos13")])
        .args(["swift/PasskeySheet.swift", "swift/Bridge.swift", "-o"])
        .arg(out.join("libnohack_passkey.a"))
        .status()
        .expect("failed to run swiftc (Xcode command line tools are needed)");
    assert!(status.success(), "swiftc failed");
    let run = |args: &[&str]| {
        let out = Command::new("xcrun").args(args).output().expect("xcrun failed");
        String::from_utf8(out.stdout).expect("a path").trim().to_owned()
    };
    let swiftc = PathBuf::from(run(&["--find", "swiftc"]));
    let toolchain = swiftc.parent().and_then(|bin| bin.parent()).expect("the toolchain folder").join("lib/swift/macosx");
    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=nohack_passkey");
    println!("cargo:rustc-link-search=native={}/usr/lib/swift", run(&["--sdk", "macosx", "--show-sdk-path"]));
    println!("cargo:rustc-link-search=native={}", toolchain.display());
    println!("cargo:rustc-link-lib=framework=AuthenticationServices");
    println!("cargo:rustc-link-lib=framework=AppKit");
    println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/lib/swift");
}
