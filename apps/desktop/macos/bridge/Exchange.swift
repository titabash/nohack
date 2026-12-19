// ほかのパスワードマネージャーからの直接の受け取り（macOS 26 以降、FIDO Credential Exchange）。
//
// 前のアプリで「データをほかのアプリに書き出す」→ NoHack を選ぶと、OS が NoHack を起こし、
// ASCredentialExchangeActivity の NSUserActivity を渡す。その中の引き換え券（トークン）で
// ASCredentialImportManager から中身を受け取り、CXF の JSON にして Rust 側へ渡す。
// JSON はメモリーの中だけで扱い、渡し終えたら消す。
//
// Tauri（tao）のアプリのデリゲートは Rust 側で作られるので、そのクラスに
// application(_:continue:restorationHandler:) を足して受け取る。

import AppKit
import AuthenticationServices
import ObjectiveC

/// Rust 側の受け口。成功なら (JSON の先頭, 長さ, nil)、失敗なら (nil, 0, 理由)。
/// 理由は "token"（引き換え券が読めない）か "failed: <OS の説明>"。画面の文は Rust 側で作る。
public typealias ExchangeCallback = @convention(c) (UnsafePointer<UInt8>?, Int, UnsafePointer<CChar>?) -> Void

private var callback: ExchangeCallback?

@_cdecl("nohack_exchange_install")
public func nohackExchangeInstall(_ cb: ExchangeCallback) -> Bool {
    callback = cb
    guard let delegate = NSApplication.shared.delegate else { return false }
    let cls: AnyClass = type(of: delegate)
    let selector = #selector(NSApplicationDelegate.application(_:continue:restorationHandler:))
    let block: @convention(block) (AnyObject, NSApplication, NSUserActivity, AnyObject?) -> Bool = { _, _, activity, _ in
        handle(activity)
    }
    let imp = imp_implementationWithBlock(block)
    // B: 戻り値 BOOL、@: self、:: _cmd、@ @ ?: 引数（アプリ、アクティビティ、ブロック）
    if !class_addMethod(cls, selector, imp, "B@:@@@?") {
        guard let method = class_getInstanceMethod(cls, selector) else { return false }
        method_setImplementation(method, imp)
    }
    return true
}

private func handle(_ activity: NSUserActivity) -> Bool {
    guard #available(macOS 26.0, *) else { return false }
    guard activity.activityType == ASCredentialExchangeActivity else { return false }
    let raw = activity.userInfo?[ASCredentialImportToken]
    guard let token = (raw as? UUID) ?? (raw as? String).flatMap(UUID.init(uuidString:)) else {
        fail("token")
        return true
    }
    Task { @MainActor in
        do {
            let data = try await ASCredentialImportManager().importCredentials(token: token)
            let encoder = JSONEncoder()
            // CXF の時刻は 1970 年からの秒（Swift の既定は 2001 年から）。
            encoder.dateEncodingStrategy = .secondsSince1970
            var json = try encoder.encode(data)
            json.withUnsafeBytes { buffer in
                callback?(buffer.bindMemory(to: UInt8.self).baseAddress, buffer.count, nil)
            }
            json.resetBytes(in: 0..<json.count)
        } catch {
            fail("failed: \(error.localizedDescription)")
        }
    }
    return true
}

private func fail(_ message: String) {
    message.withCString { callback?(nil, 0, $0) }
}
