//! macOS では Secure Enclave への橋渡し（Swift）を静的ライブラリにして組み込む。

use std::path::PathBuf;
use std::process::Command;

fn main() {
    println!("cargo:rerun-if-changed=swift/shim.swift");
    println!("cargo:rerun-if-changed=build.rs");
    let target_os = std::env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    if target_os != "macos" && target_os != "ios" {
        return;
    }
    // iOS のシミュレーターは、同じ OS でも別の SDK と別のターゲットで作る。
    let simulator = std::env::var("CARGO_CFG_TARGET_ABI").as_deref() == Ok("sim");
    let (sdk_name, triple_suffix, swift_dir) = match (target_os.as_str(), simulator) {
        ("macos", _) => ("macosx", "macosx13.0".to_string(), "macosx"),
        ("ios", false) => ("iphoneos", "ios16.0".to_string(), "iphoneos"),
        _ => ("iphonesimulator", "ios16.0-simulator".to_string(), "iphonesimulator"),
    };
    let out_dir = PathBuf::from(std::env::var("OUT_DIR").expect("OUT_DIR"));
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86_64") => "x86_64",
        other => panic!("unsupported architecture: {other:?}"),
    };
    let sdk = Command::new("xcrun")
        .args(["--sdk", sdk_name, "--show-sdk-path"])
        .output()
        .expect("failed to run xcrun (Xcode is required)");
    let sdk = String::from_utf8_lossy(&sdk.stdout).trim().to_owned();
    let lib = out_dir.join("libnh_se_shim.a");
    let status = Command::new("xcrun")
        .args(["--sdk", sdk_name, "swiftc", "-parse-as-library", "-emit-library", "-static", "-O"])
        .args(["-swift-version", "5", "-module-name", "NhSeShim"])
        .args(["-sdk", &sdk])
        .args(["-target", &format!("{arch}-apple-{triple_suffix}")])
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
            println!("cargo:rustc-link-search=native={}", toolchain_lib.join("lib/swift").join(swift_dir).display());
        }
    }
    println!("cargo:rustc-link-search=native={sdk}/usr/lib/swift");
    println!("cargo:rustc-link-lib=framework=CryptoKit");
    println!("cargo:rustc-link-lib=framework=Foundation");
    println!("cargo:rustc-link-lib=framework=LocalAuthentication");
    println!("cargo:rustc-link-lib=framework=Security");
}
