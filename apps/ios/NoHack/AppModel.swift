import AuthenticationServices
import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// 画面の状態と、Rust のコア（MobileVault）への呼び出し。
/// 画面は鍵も Vault も持たない。パスワードを受け取るのは、編集画面を開いたときとコピーするときだけ。
@MainActor
final class AppModel: ObservableObject {
    enum Screen: Equatable {
        case loading
        case setup
        /// 利用者が控える復旧断片。控えたことを確かめるまで先へ進めない。
        case shares(RecoveryInfo)
        case locked
        case recover
        case list
    }

    @Published var screen: Screen = .loading
    @Published var items: [Item] = []
    @Published var error: String?
    @Published var notice: String?
    @Published var busy = false

    private var vault: MobileVault?
    private var didAutoUnlock = false

    init() {
        let dir = VaultLocation.dataDirectory()
        do {
            vault = try MobileVault(dataDir: dir.path)
            // 端末のパスコードを入力するまで読めないファイルにする。
            try? FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: dir.path)
            let status = vault!.status()
            screen = status.exists ? .locked : .setup
        } catch {
            self.error = "データ置き場を開けません。"
        }
    }

    // MARK: 画面の切り替え

    func go(_ next: Screen) {
        error = nil
        screen = next
    }

    /// 施錠する。`manual` は利用者が押したとき。その場で本人確認を始めたりはしない（前面に戻ったときだけ始める）。
    func lockNow(manual: Bool = false) {
        vault?.lock()
        items = []
        if screen == .list { screen = .locked }
        didAutoUnlock = manual
    }

    /// 前面に戻ったとき、施錠されていれば本人確認を始める（取り消されたら、ボタンで再開する）。
    func becameActive() {
        #if DEBUG
        if Preview.active { return }
        #endif
        if screen == .locked && !didAutoUnlock {
            didAutoUnlock = true
            Task { await unlock() }
        }
    }

    // MARK: コアの呼び出し

    /// コアの処理を、画面を止めない別スレッドで実行する。失敗は画面に出す。
    @discardableResult
    private func run<T: Sendable>(_ work: @escaping @Sendable (MobileVault) throws -> T) async -> T? {
        guard let vault, !busy else { return nil }
        busy = true
        error = nil
        defer { busy = false }
        do {
            return try await Task.detached { try work(vault) }.value
        } catch let e as MobileError {
            switch e {
            case .Locked: items = []; screen = .locked
            case .Cancelled: break
            case .Failed(let message): error = message
            }
        } catch {
            self.error = "操作に失敗しました。"
        }
        return nil
    }

    func create() async {
        guard let info = await run({ try $0.create() }) else { return }
        showRecovery(info)
    }

    func unlock() async {
        guard await run({ try $0.unlock() }) != nil else { return }
        screen = .list
        await reload()
    }

    func reload() async {
        #if DEBUG
        // 画面の確認用: 起動引数 -nohack-seedpasskey で、パスキーを 1 件作る（まだ無いときだけ）
        if CommandLine.arguments.contains("-nohack-seedpasskey"), (await run { try $0.passkeys() })?.isEmpty == true {
            _ = await run { try $0.passkeyCreate(rpId: "example.com", userName: "alice", displayName: "Alice", userHandle: Data("a".utf8), clientDataHash: Data(repeating: 1, count: 32)) }
        }
        #endif
        if let list = await run({ try $0.list() }) {
            items = list
            let passkeys = await run({ try $0.passkeys() }) ?? []
            await IdentityRegistrar.register(list, passkeys: passkeys)
        }
    }

    func recover(_ shares: [String]) async {
        guard let info = await run({ try $0.recover(shares: shares) }) else { return }
        showRecovery(info)
    }

    func save(id: String?, form: ItemForm) async -> Bool {
        let ok: Bool? = await run { vault in
            if let id { try vault.update(id: id, form: form) } else { _ = try vault.add(form: form) }
            return true
        }
        if ok == true { await reload() }
        return ok == true
    }

    func delete(_ id: String) async -> Bool {
        let ok: Bool? = await run { try $0.delete(id: id); return true }
        if ok == true { await reload() }
        return ok == true
    }

    func secret(_ id: String) async -> ItemSecret? {
        await run { try $0.reveal(id: id) }
    }

    func copyCode(_ id: String) async {
        guard let code = await totpCode(id) else { return }
        // 残りわずかのコードは、貼る前に切れやすい。次のコードまで待たずに、残り時間を知らせる。
        copy(code.code, label: code.secondsLeft <= 5 ? "確認コード（あと \(code.secondsLeft) 秒）" : "確認コード", clearAfter: 30)
    }

    func passkeys(of itemId: String) async -> [PasskeyInfo] {
        (await run { try $0.passkeys() } ?? []).filter { $0.itemId == itemId }
    }

    func removePasskey(itemId: String, credentialId: Data) async -> Bool {
        let ok: Bool? = await run { try $0.removePasskey(itemId: itemId, credentialId: credentialId); return true }
        if ok == true { await reload() }
        return ok == true
    }

    func totpCode(_ id: String) async -> TotpCode? {
        await run { try $0.totpCode(id: id) }
    }

    func generate() -> String { generatePassword(length: 20) }

    private func showRecovery(_ info: RecoveryInfo) {
        if info.manual.isEmpty {
            screen = .list
            var places: [String] = []
            for name in info.storedIn where !places.contains(name) { places.append(name) }
            flash("復旧の準備ができました（保存先: \(places.joined(separator: "、"))）。控えるものはありません。")
            Task { await reload() }
        } else {
            screen = .shares(info)
        }
    }

    // MARK: コピー

    func copy(_ text: String, label: String, clearAfter: TimeInterval = 30) {
        // 他の端末へ共有されず、一定時間で消えるようにして、クリップボードに置く。
        UIPasteboard.general.setItems(
            [[UTType.plainText.identifier: text]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(clearAfter)]
        )
        flash("\(label)をコピーしました。\(Int(clearAfter)) 秒後に消去します。")
    }

    func copyPassword(_ id: String) async {
        guard let secret = await secret(id) else { return }
        copy(secret.password, label: "パスワード")
    }

    func flash(_ message: String) {
        notice = message
        let shown = message
        Task {
            try? await Task.sleep(nanoseconds: UInt64(min(3 + message.count / 12, 12)) * 1_000_000_000)
            if notice == shown { notice = nil }
        }
    }
}
