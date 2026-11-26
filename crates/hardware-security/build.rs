//! macOS では Secure Enclave への橋渡し（Swift）を静的ライブラリにして組み込む。

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=swift/shim.swift");
    println!("cargo:rerun-if-changed=build.rs");
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("macos") {
        return;
    }
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86_64") => "x86_64",
        other => panic!("unsupported macOS architecture: {other:?}"),
    };
    let lib = out_dir.join("libnh_se_shim.a");
    let status = Command::new("xcrun")
        .args(["swiftc", "-parse-as-library", "-emit-library", "-static", "-O"])
        .args(["-swift-version", "5", "-module-name", "NhSeShim"])
        .args(["-target", &format!("{arch}-apple-macosx13.0")])
        .arg("swift/shim.swift")
        .arg("-o")
        .arg(&lib)
        .status()
        .expect("failed to run swiftc (Xcode command line tools are required)");
    assert!(status.success(), "swiftc failed to build the Secure Enclave shim");

    println!("cargo:rustc-link-search=native={}", out_dir.display());
    println!("cargo:rustc-link-lib=static=nh_se_shim");
    // Swift ランタイムは OS 同梱のものを使う。
    println!("cargo:rustc-link-search=native=/usr/lib/swift");
    if let Ok(out) = Command::new("xcrun").args(["--find", "swiftc"]).output() {
        let swiftc = PathBuf::from(String::from_utf8_lossy(&out.stdout).trim());
        if let Some(toolchain_lib) = swiftc.parent().and_then(|bin| bin.parent()) {
            println!("cargo:rustc-link-search=native={}", toolchain_lib.join("lib/swift/macosx").display());
        }
    }
    if let Ok(out) = Command::new("xcrun").args(["--show-sdk-path"]).output() {
        let sdk = String::from_utf8_lossy(&out.stdout).trim().to_owned();
        println!("cargo:rustc-link-search=native={sdk}/usr/lib/swift");
    }
    println!("cargo:rustc-link-lib=framework=CryptoKit");
    println!("cargo:rustc-link-lib=framework=Foundation");
    println!("cargo:rustc-link-lib=framework=LocalAuthentication");
    println!("cargo:rustc-link-lib=framework=Security");
}
