import Foundation

#if DEBUG
/// 実機での自動確認用（デバッグビルドで、起動引数 `-nohack-selftest` を付けたときだけ動く）。
/// 利用者のデータには触れず、一時的な場所に Vault を作って、本人確認が要らない範囲を確かめる。
/// 解錠（Face ID）は人の操作が要るので、ここでは確かめない。
enum SelfTest {
    static var requested: Bool { CommandLine.arguments.contains("-nohack-selftest") }

    static func run() {
        func log(_ s: String) { print("SELFTEST \(s)"); fflush(stdout) }
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("nohack-selftest-\(UUID().uuidString)")
        do {
            let vault = try MobileVault(dataDir: dir.path)
            log("opened, exists=\(vault.status().exists)")
            let info = try vault.create()
            log("created tier=\(info.tier) storedIn=\(info.storedIn) pending=\(vault.recoveryPending())")
            let id = try vault.add(form: ItemForm(title: "t", username: "u", url: "https://x.example", password: "p@ss", notes: "n", totp: ""))
            log("added")
            let secret = try vault.reveal(id: id)
            log("reveal ok=\(secret.password == "p@ss")")
            let id2 = try vault.add(form: ItemForm(title: "2fa", username: "u", url: "https://x.example", password: "p", notes: "", totp: "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ"))
            let code = try vault.totpCode(id: id2)
            log("totp digits=\(code.code.count) period=\(code.period) ok=\(code.code.count == 6)")
            let hash = Data(repeating: 3, count: 32)
            let reg = try vault.passkeyCreate(rpId: "example.com", userName: "u", displayName: "u", userHandle: Data("h".utf8), clientDataHash: hash)
            let asserted = try vault.passkeyAssert(rpId: "example.com", credentialId: reg.credentialId, clientDataHash: hash)
            log("passkey create+assert ok=\(!reg.attestationObject.isEmpty && asserted.authenticatorData.count == 37 && !asserted.signature.isEmpty) listed=\(try vault.passkeys().count)")
            vault.lock()
            do { _ = try vault.list(); log("list after lock: UNEXPECTEDLY OK") } catch { log("list after lock: refused (\(error))") }
            try vault.destroyForTesting()
            log("cleaned up shares and data")
            log("DONE")
        } catch {
            log("FAILED \(error)")
        }
    }
}
#endif
