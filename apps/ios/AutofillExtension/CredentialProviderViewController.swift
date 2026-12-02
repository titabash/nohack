import AuthenticationServices
import SwiftUI
import UIKit

/// パスワードの自動入力（Safari や他のアプリのログイン画面で、キーボードの上や「パスワード」から呼ばれる）。
///
/// 入力のたびに、Face ID（使えなければパスコード）で本人確認をしてから、選んだ 1 件のパスワードだけを
/// 読み出して渡す。一覧に出すのは題名とユーザー名だけ。OS の識別子の登録には、パスワードを入れない。
final class AutofillStatus: ObservableObject {
    @Published var text = "確認しています…"
}

final class CredentialProviderViewController: ASCredentialProviderViewController {
    private let status = AutofillStatus()
    private var vault: MobileVault?
    private var received = false
    private var wantsCode = false

    /// Vault がまだ作られていないか（作られていなければ、案内の画面を出す）。
    private func vaultExists() async -> Bool {
        await Task.detached { () -> Bool in
            (try? MobileVault(dataDir: VaultLocation.dataDirectory().path).status().exists) ?? false
        }.value
    }

    private func showNoVault() {
        AutofillLog.write("no vault")
        show(AutofillMessageView(
            title: "まだ Vault がありません",
            message: "NoHack アプリを開いて、Vault を作成してください。",
            close: { [weak self] in self?.cancel(.userCanceled) }
        ))
    }

    private func showList(hosts: [String]) async {
        guard await vaultExists() else { return showNoVault() }
        show(AutofillListView(
            hosts: hosts,
            unlock: { [weak self] in await self?.unlock() ?? false },
            list: { [weak self] in await self?.list() ?? [] },
            pick: { [weak self] id in await self?.complete(id: id) },
            title: wantsCode ? "確認コードを入れる項目" : nil,
            cancel: { [weak self] in self?.cancel(.userCanceled) }
        ))
    }

    private func openVault() -> MobileVault? {
        if vault == nil { vault = try? MobileVault(dataDir: VaultLocation.dataDirectory().path) }
        return vault
    }

    // MARK: 一覧から選ぶ

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        AutofillLog.write("prepareCredentialList ids=\(serviceIdentifiers.map(\.identifier))")
        let hosts = serviceIdentifiers.compactMap { id -> String? in
            switch id.type {
            case .domain: return id.identifier.lowercased()
            case .URL: return VaultLocation.host(of: id.identifier)
            @unknown default: return nil
            }
        }
        received = true
        Task { await showList(hosts: hosts) }
    }

    // MARK: キーボード上の候補から（本人確認が要るので、必ず画面を出す）

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        AutofillLog.write("provideWithoutUI(request) \(type(of: credentialRequest))")
        cancel(.userInteractionRequired)
    }

    // 古い形式の呼び出し口（OS によってはこちらが呼ばれる）
    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        AutofillLog.write("provideWithoutUI(identity)")
        cancel(.userInteractionRequired)
    }

    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        AutofillLog.write("prepare(identity)")
        provide(id: credentialIdentity.recordIdentifier ?? "")
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        AutofillLog.write("prepare(request) \(type(of: credentialRequest)) / \(type(of: credentialRequest.credentialIdentity))")
        guard let identity = credentialRequest.credentialIdentity as? ASPasswordCredentialIdentity else {
            return cancel(.failed)
        }
        provide(id: identity.recordIdentifier ?? "")
    }

    override func viewDidLoad() {
        super.viewDidLoad()
        AutofillLog.write("viewDidLoad")
        // どの入口も来なかったときの保険: 少し待って、一覧（または Vault が無い案内）に進む。
        DispatchQueue.main.asyncAfter(deadline: .now() + 1.5) { [weak self] in
            guard let self, !self.received else { return }
            AutofillLog.write("no entry received; fallback list")
            Task { await self.showList(hosts: []) }
        }
        // どの呼び出し口も来なかったときに、真っ黒な画面にならないようにする。
        show(AutofillWorkingView(status: status, cancel: { [weak self] in self?.cancel(.userCanceled) }))
    }

    private func provide(id: String) {
        AutofillLog.write("provide id=\(id.prefix(6))")
        show(AutofillWorkingView(status: status, cancel: { [weak self] in self?.cancel(.userCanceled) }))
        received = true
        Task {
            guard await vaultExists() else { return showNoVault() }
            status.text = "確認しています…"
            let opened = await Task.detached { () -> Result<MobileVault, Error> in
                Result { try MobileVault(dataDir: VaultLocation.dataDirectory().path) }
            }.value
            guard case .success(let vault) = opened else {
                if case .failure(let error) = opened { status.text = "Vault を開けませんでした: \(error)" }
                return
            }
            self.vault = vault
            status.text = "Face ID で確認してください"
            do {
                try await Task.detached { try vault.unlock() }.value
                AutofillLog.write("unlock ok")
            } catch {
                AutofillLog.write("unlock error \(error)")
                status.text = "ロックを解除できませんでした"; AutofillLog.write("unlock error \(error)")
                return
            }
            status.text = "入力しています…"
            await complete(id: id)
        }
    }


    // 他の入口が呼ばれたときに、記録して閉じる（原因調べ用）
    @available(iOS 18.0, *)
    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        AutofillLog.write("prepareOneTimeCodeCredentialList ids=\(serviceIdentifiers.map(\.identifier))")
        let hosts = serviceIdentifiers.compactMap { id -> String? in
            id.type == .domain ? id.identifier.lowercased() : VaultLocation.host(of: id.identifier)
        }
        received = true
        wantsCode = true
        Task { await showList(hosts: hosts) }
    }

    override func prepareInterfaceForUserChoosingTextToInsert() {
        AutofillLog.write("prepareInterfaceForUserChoosingTextToInsert"); cancel(.failed)
    }

    override func prepareInterfaceForExtensionConfiguration() {
        AutofillLog.write("prepareInterfaceForExtensionConfiguration"); extensionContext.completeExtensionConfigurationRequest()
    }

    @available(iOS 26.2, *)
    override func prepareInterface(for generatePasswordsRequest: ASGeneratePasswordsRequest) {
        AutofillLog.write("prepareInterface(generatePasswords)"); cancel(.failed)
    }

    @available(iOS 26.2, *)
    override func prepareInterface(for savePasswordRequest: ASSavePasswordRequest) {
        AutofillLog.write("prepareInterface(savePassword)"); cancel(.failed)
    }

    // MARK: Vault の操作（本人確認の画面が出るので、画面を止めない別スレッドで）

    private func unlock() async -> Bool {
        guard let vault = openVault() else { return false }
        return (try? await Task.detached { try vault.unlock() }.value) != nil
    }

    private func list() async -> [Item] {
        guard let vault = openVault() else { return [] }
        let items = (try? await Task.detached { try vault.list() }.value) ?? []
        await IdentityRegistrar.register(items)
        return items
    }

    private func complete(id: String) async {
        guard let vault = openVault() else { return cancel(.failed) }
        if wantsCode { return await completeCode(id: id, vault: vault) }
        let found = try? await Task.detached { () -> (String, String)? in
            guard let item = try vault.list().first(where: { $0.id == id }) else { return nil }
            return (item.username, try vault.reveal(id: id).password)
        }.value
        guard let (user, password) = found else { return cancel(.credentialIdentityNotFound) }
        vault.lock()
        extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: user, password: password))
    }

    private func completeCode(id: String, vault: MobileVault) async {
        let code = try? await Task.detached { try vault.totpCode(id: id).code }.value
        guard let code else {
            return show(AutofillMessageView(
                title: "確認コードがありません",
                message: "この項目には 2FA が設定されていません。NoHack アプリで秘密鍵を追加してください。",
                close: { [weak self] in self?.cancel(.userCanceled) }
            ))
        }
        vault.lock()
        if #available(iOS 18.0, *) {
            await extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code))
        } else {
            cancel(.failed)
        }
    }

    private func cancel(_ code: ASExtensionError.Code) {
        vault?.lock()
        extensionContext.cancelRequest(withError: NSError(domain: ASExtensionErrorDomain, code: code.rawValue))
    }

    private func show<V: View>(_ view: V) {
        children.forEach { $0.willMove(toParent: nil); $0.view.removeFromSuperview(); $0.removeFromParent() }
        let host = UIHostingController(rootView: view)
        addChild(host)
        host.view.frame = self.view.bounds
        host.view.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        self.view.addSubview(host.view)
        host.didMove(toParent: self)
    }
}

// MARK: 画面

struct AutofillWorkingView: View {
    @ObservedObject var status: AutofillStatus
    let cancel: () -> Void
    var body: some View {
        VStack(spacing: 16) {
            ProgressView()
            Text(status.text).foregroundStyle(.secondary).multilineTextAlignment(.center).padding(.horizontal)
            Button("キャンセル", action: cancel)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct AutofillListView: View {
    let hosts: [String]
    let unlock: () async -> Bool
    let list: () async -> [Item]
    let pick: (String) async -> Void
    var title: String? = nil
    let cancel: () -> Void

    @State private var items: [Item] = []
    @State private var unlocked = false
    @State private var asked = false
    @State private var query = ""

    private var matching: [Item] {
        items.filter { item in
            guard let host = VaultLocation.host(of: item.url) else { return false }
            return hosts.contains { VaultLocation.matches(itemHost: host, serviceHost: $0) }
        }
    }

    private func filtered(_ list: [Item]) -> [Item] {
        let q = query.lowercased()
        return q.isEmpty ? list : list.filter { $0.title.lowercased().contains(q) || $0.username.lowercased().contains(q) }
    }

    var body: some View {
        NavigationStack {
            Group {
                if !unlocked {
                    VStack(spacing: 14) {
                        Image(systemName: "lock.fill").font(.system(size: 40)).foregroundStyle(.secondary)
                        Text("NoHack").font(.title3.bold())
                        Button("ロックを解除") { Task { await start() } }.buttonStyle(.borderedProminent).controlSize(.large)
                    }
                } else {
                    List {
                        if !matching.isEmpty && query.isEmpty {
                            Section("このサイトの項目") { ForEach(matching, id: \.id) { row($0) } }
                        }
                        Section(query.isEmpty ? "すべての項目" : "検索結果") {
                            ForEach(filtered(items), id: \.id) { row($0) }
                        }
                    }
                    .searchable(text: $query, prompt: "検索")
                    .overlay { if items.isEmpty { Text("項目がありません").foregroundStyle(.secondary) } }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .navigationTitle(title ?? "NoHack")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("キャンセル", action: cancel) } }
        }
        .task { if !asked { asked = true; await start() } }
    }

    private func row(_ item: Item) -> some View {
        Button { Task { await pick(item.id) } } label: {
            VStack(alignment: .leading, spacing: 2) {
                Text(item.title).foregroundStyle(.primary)
                Text(item.username.isEmpty ? "ユーザー名なし" : item.username).font(.footnote).foregroundStyle(.secondary)
            }
        }
    }

    private func start() async {
        if await unlock() {
            items = await list()
            unlocked = true
        }
    }
}


struct AutofillMessageView: View {
    let title: String
    let message: String
    let close: () -> Void
    var body: some View {
        VStack(spacing: 14) {
            Image(systemName: "lock.slash").font(.system(size: 40)).foregroundStyle(.secondary)
            Text(title).font(.title3.bold())
            Text(message).foregroundStyle(.secondary).multilineTextAlignment(.center).padding(.horizontal)
            Button("閉じる", action: close).buttonStyle(.borderedProminent).controlSize(.large)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
