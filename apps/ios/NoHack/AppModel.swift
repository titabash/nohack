import AuthenticationServices
import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// 書きかけの追加・編集。`item` が nil なら、新しい項目。`shared` なら、パソコンと共有している項目。
///
/// 画面ではなく AppModel に持つ。URL を写しに Safari へ切り替えると施錠されるが、戻って解錠したら
/// 続きから書ける。メモリの中だけに置き、保存・キャンセルしたときと、裏に回って 10 分たったときに消す。
@MainActor
final class Draft: ObservableObject, Identifiable {
    let item: Item?
    let shared: Bool
    @Published var title: String
    @Published var username: String
    @Published var url: String
    @Published var password = ""
    @Published var notes = ""
    @Published var totp = ""
    /// 既存の項目の秘密（パスワード・メモ・2FA）を読み込めたか。読み込む前に保存すると、空で上書きしてしまう。
    @Published var loaded: Bool
    /// 読み込みに失敗した（やり直しのボタンを出す）。
    @Published var loadFailed = false
    /// 読み込み・保存に失敗したときの、コアの知らせ（共有の項目は、パソコンに届かないと失敗する）。
    @Published var problem: String?

    init(item: Item?, shared: Bool = false) {
        self.item = item
        self.shared = shared
        title = item?.title ?? ""
        username = item?.username ?? ""
        url = item?.url ?? ""
        loaded = item == nil
    }
}

/// 画面の状態と、Rust のコア（MobileVault）への呼び出し。
/// 画面は鍵も Vault も持たない。パスワードを受け取るのは、編集画面を開いたときとコピーするときだけ。
@MainActor
final class AppModel: ObservableObject {
    enum Screen: Equatable {
        case loading
        case setup
        /// 復旧キット（利用者が保存する復旧断片）。保存は後回しにもできる。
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
    /// 復旧キットをまだ保存していない（一覧の上で知らせる）。
    @Published var recoveryPending = false
    /// 書きかけの追加・編集。あれば、一覧の上に編集画面を出す。
    @Published private(set) var draft: Draft?

    private var vault: MobileVault?
    private var didAutoUnlock = false
    /// 書きかけを残したまま施錠した時刻。施錠していなければ nil。
    private var draftLockedAt: Date?
    /// 書きかけを残しておく時間。
    private static let draftKeep: TimeInterval = 10 * 60

    init() {
        let dir = VaultLocation.dataDirectory()
        do {
            vault = try MobileVault(dataDir: dir.path)
            // 端末のパスコードを入力するまで読めないファイルにする。
            try? FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: dir.path)
            let status = vault!.status()
            screen = status.exists ? .locked : .setup
        } catch {
            self.error = String(localized: "データ置き場を開けません。")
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
        // 書きかけは、しばらくの間だけ残す。
        if draft != nil, draftLockedAt == nil { draftLockedAt = Date() }
    }

    /// 残す時間を過ぎた書きかけを消す。
    private func expireDraft() {
        if let since = draftLockedAt, Date().timeIntervalSince(since) >= Self.draftKeep { endDraft() }
    }

    /// 追加・編集を始める。
    func startDraft(_ item: Item?, shared: Bool = false) {
        draft = Draft(item: item, shared: shared)
    }

    /// 追加・編集を終える（保存した・キャンセルした・削除した）。
    func endDraft() {
        draftLockedAt = nil
        draft = nil
    }

    /// 編集する項目の秘密を読み込む。読み込めるまで、保存はさせない。
    /// 解錠の直後は一覧の読み込みと重なるので、ほかの処理が終わるのを待ってから読む。
    func loadDraft() async -> [PasskeyInfo] {
        guard let draft, let item = draft.item else { return [] }
        draft.loadFailed = false
        while busy { try? await Task.sleep(nanoseconds: 40_000_000) }
        let keys = item.hasPasskey ? await passkeys(of: item.id) : []
        if draft.loaded { return keys }
        while busy { try? await Task.sleep(nanoseconds: 40_000_000) }
        let secret = await secret(item.id)
        guard self.draft === draft else { return keys }
        if let secret {
            draft.password = secret.password
            draft.notes = secret.notes
            draft.totp = secret.totp
            draft.loaded = true
        } else if screen == .list {
            // 施錠で読めなかったときは、解錠のあとに読み直す。それ以外の失敗は、やり直しを出す。
            draft.loadFailed = true
        }
        return keys
    }

    /// 前面に戻ったとき、施錠されていれば本人確認を始める（取り消されたら、ボタンで再開する）。
    func becameActive() {
        #if DEBUG
        if Preview.active { return }
        #endif
        expireDraft()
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
            self.error = String(localized: "操作に失敗しました。")
        }
        return nil
    }

    func create() async {
        guard let info = await run({ try $0.create() }) else { return }
        showRecovery(info)
    }

    func unlock() async {
        guard await run({ try $0.unlock() }) != nil else { return }
        // 書きかけが残っていれば、続きから書ける（残す時間を過ぎていたら消す）。
        expireDraft()
        draftLockedAt = nil
        screen = .list
        await reload()
        fetchIcons()
    }

    func reload() async {
        #if DEBUG
        // 画面の確認用: 起動引数 -nohack-seedpasskey で、パスキーを 1 件作る（まだ無いときだけ）
        if CommandLine.arguments.contains("-nohack-seedpasskey"), (await run { try $0.passkeys() })?.isEmpty == true {
            _ = await run { try $0.passkeyCreate(rpId: "example.com", userName: "alice", displayName: "Alice", userHandle: Data("a".utf8), clientDataHash: Data(repeating: 1, count: 32)) }
        }
        #endif
        #if DEBUG
        let previewing = Preview.active
        #else
        let previewing = false
        #endif
        if !previewing, let vault { recoveryPending = vault.recoveryPending() }
        if let list = await run({ try $0.list() }) {
            items = list
            let passkeys = await run({ try $0.passkeys() }) ?? []
            await IdentityRegistrar.register(list, passkeys: passkeys)
        }
    }

    /// ロゴもアイコンもない項目について、サイトからアイコンを取ってくる（画面は止めない）。
    /// 保存できたら一覧を読み直す。取りに行く条件と守りは `SiteIconFetcher` に書いてある。
    func fetchIcons() {
        #if DEBUG
        if Preview.active { return }
        #endif
        guard let vault, screen == .list else { return }
        let targets = items.filter { $0.brand == nil && $0.icon.isEmpty }
        guard !targets.isEmpty else { return }
        Task { [weak self] in
            let stored = await SiteIconFetcher.shared.fetch(targets) { id, bytes in
                // ロックされていたら（Locked）保存しない。画像として使えなければ false。
                await Task.detached { (try? vault.setIcon(id: id, bytes: bytes)) ?? false }.value
            }
            if stored { await self?.refreshIcons() }
        }
    }

    /// アイコンを付けたあとに、一覧だけを読み直す（作業中の表示や他の操作は止めない）。
    private func refreshIcons() async {
        guard let vault, screen == .list else { return }
        if let list = try? await Task.detached(operation: { try vault.list() }).value, screen == .list {
            items = list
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
        if ok == true { await reload(); fetchIcons() }
        return ok == true
    }

    func delete(_ id: String) async -> Bool {
        let ok: Bool? = await run { try $0.delete(id: id); return true }
        if ok == true { await reload() }
        return ok == true
    }

    /// 移行の確かめ待ち（`importPreview`）を、この iPhone の Vault に保存する。保存した数を返す。
    /// 失敗は一覧の知らせではなく、取り込みの画面に出す（`message` が nil なら取り消し）。
    func importCommit(includeDuplicates: Bool) async -> Result<UInt32, SharedModel.Failure> {
        guard let vault else { return .failure(SharedModel.Failure(message: String(localized: "操作に失敗しました。"))) }
        // 解錠の直後の読み込みなど、ほかの処理が終わるのを待つ。
        while busy { try? await Task.sleep(nanoseconds: 40_000_000) }
        busy = true
        let result = await Task.detached { Result { try vault.importCommit(includeDuplicates: includeDuplicates) } }.value
        busy = false
        switch result {
        case .success(let count):
            await reload()
            fetchIcons()
            return .success(count)
        case .failure(let error):
            switch error as? MobileError {
            case .Locked?: items = []; screen = .locked; return .failure(SharedModel.Failure(message: nil))
            case .Cancelled?: return .failure(SharedModel.Failure(message: nil))
            case .Failed(let message)?: return .failure(SharedModel.Failure(message: message))
            default: return .failure(SharedModel.Failure(message: String(localized: "操作に失敗しました。")))
            }
        }
    }

    func secret(_ id: String) async -> ItemSecret? {
        await run { try $0.reveal(id: id) }
    }

    func copyCode(_ id: String) async {
        guard let code = await totpCode(id) else { return }
        // 残りわずかのコードは、貼る前に切れやすい。次のコードまで待たずに、残り時間を知らせる。
        copy(code.code, label: code.secondsLeft <= 5 ? String(localized: "確認コード（あと \(code.secondsLeft) 秒）") : String(localized: "確認コード"), clearAfter: 30)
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

    // MARK: 復旧キット

    /// 復旧キットの文章（保存・共有・印刷する中身）。
    func recoveryKit(_ info: RecoveryInfo) -> String {
        vault?.recoveryKit(manual: info.manual, storedIn: info.storedIn) ?? ""
    }

    /// 復旧キットの画面を閉じる。`saved` なら、保存した（控えた）ことを覚える。
    func finishRecovery(saved: Bool) {
        if saved {
            vault?.confirmRecovery()
            recoveryPending = false
        } else {
            recoveryPending = vault?.recoveryPending() ?? false
        }
        error = nil
        // 保存先の画面へ移っている間に施錠されていたら、解錠から。
        if vault?.status().unlocked == true {
            screen = .list
            Task { await reload() }
        } else {
            items = []
            screen = .locked
        }
        if saved { flash(String(localized: "復旧キットを保存しました。")) }
    }

    /// 一覧の知らせから。復旧鍵を作り直して、新しい復旧キットの画面を出す（古い断片は使えなくなる）。
    func renewRecovery() async {
        guard let info = await run({ try $0.refreshRecovery() }) else { return }
        if info.manual.isEmpty {
            // 預け先がそろい、控えるものがなくなった。
            recoveryPending = false
        } else {
            screen = .shares(info)
        }
    }

    private func showRecovery(_ info: RecoveryInfo) {
        if info.manual.isEmpty {
            screen = .list
            var places: [String] = []
            for name in info.storedIn where !places.contains(name) { places.append(name) }
            flash(String(localized: "復旧の準備ができました（保存先: \(places.formatted(.list(type: .and)))）。控えるものはありません。"))
            Task { await reload() }
        } else {
            screen = .shares(info)
        }
    }

    // MARK: コピー

    /// `label` は「パスワード」など、いまの言語の文（`String(localized:)`）。
    func copy(_ text: String, label: String, clearAfter: TimeInterval = 30) {
        // 他の端末へ共有されず、一定時間で消えるようにして、クリップボードに置く。
        UIPasteboard.general.setItems(
            [[UTType.plainText.identifier: text]],
            options: [.localOnly: true, .expirationDate: Date().addingTimeInterval(clearAfter)]
        )
        flash(String(localized: "\(label)をコピーしました。\(Int(clearAfter)) 秒後に消去します。"))
    }

    func copyPassword(_ id: String) async {
        guard let secret = await secret(id) else { return }
        copy(secret.password, label: String(localized: "パスワード"))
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
