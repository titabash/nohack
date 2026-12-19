fn main() {
    // macOS: ほかのパスワードマネージャーからの直接の受け取り（Swift の小さな橋渡し）を作ってつなぐ。
    if std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("macos") {
        build_swift_bridge();
    }
    tauri_build::build();
}

fn build_swift_bridge() {
    use std::path::PathBuf;
    use std::process::Command;

    let source = PathBuf::from("../macos/bridge/Exchange.swift");
    println!("cargo:rerun-if-changed={}", source.display());
    let out = PathBuf::from(std::env::var("OUT_DIR").unwrap());
    let arch = match std::env::var("CARGO_CFG_TARGET_ARCH").as_deref() {
        Ok("aarch64") => "arm64",
        Ok("x86_64") => "x86_64",
        Ok(other) => panic!("unsupported macOS architecture: {other}"),
        Err(_) => panic!("CARGO_CFG_TARGET_ARCH is not set"),
    };
    let lib = out.join("libnohack_exchange.a");
    let status = Command::new("xcrun")
        .args(["swiftc", "-parse-as-library", "-emit-library", "-static", "-module-name", "NoHackExchange", "-O"])
        .args(["-target", &format!("{arch}-apple-macos13")])
        .arg(&source)
        .arg("-o")
        .arg(&lib)
        .status()
        .expect("failed to run swiftc (Xcode command line tools are needed)");
    assert!(status.success(), "swiftc failed");

    let run = |args: &[&str]| {
        let out = Command::new("xcrun").args(args).output().expect("xcrun failed");
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    };
    let sdk = run(&["--sdk", "macosx", "--show-sdk-path"]);
    let swiftc = PathBuf::from(run(&["--find", "swiftc"]));
    let toolchain_lib = swiftc.parent().and_then(|bin| bin.parent()).map(|usr| usr.join("lib/swift/macosx")).unwrap();

    println!("cargo:rustc-link-search=native={}", out.display());
    println!("cargo:rustc-link-lib=static=nohack_exchange");
    println!("cargo:rustc-link-search=native={sdk}/usr/lib/swift");
    println!("cargo:rustc-link-search=native={}", toolchain_lib.display());
    println!("cargo:rustc-link-lib=framework=AuthenticationServices");
    println!("cargo:rustc-link-lib=framework=AppKit");
    // Swift の実行環境は OS に入っている。
    println!("cargo:rustc-link-arg=-Wl,-rpath,/usr/lib/swift");
}
