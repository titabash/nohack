import AuthenticationServices
import SwiftUI
import UIKit

/// パスワードの自動入力（Safari や他のアプリのログイン画面で、キーボードの上や「パスワード」から呼ばれる）。
///
/// 入力のたびに、Face ID（使えなければパスコード）で本人確認をしてから、選んだ 1 件のパスワードだけを
/// 読み出して渡す。一覧に出すのは題名とユーザー名だけ。OS の識別子の登録には、パスワードを入れない。
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private var vault: MobileVault?

    private func openVault() -> MobileVault? {
        if vault == nil { vault = try? MobileVault(dataDir: VaultLocation.dataDirectory().path) }
        return vault
    }

    // MARK: 一覧から選ぶ

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let hosts = serviceIdentifiers.compactMap { id -> String? in
            switch id.type {
            case .domain: return id.identifier.lowercased()
            case .URL: return VaultLocation.host(of: id.identifier)
            @unknown default: return nil
            }
        }
        show(AutofillListView(
            hosts: hosts,
            unlock: { [weak self] in await self?.unlock() ?? false },
            list: { [weak self] in await self?.list() ?? [] },
            pick: { [weak self] id in await self?.complete(id: id) },
            cancel: { [weak self] in self?.cancel(.userCanceled) }
        ))
    }

    // MARK: キーボード上の候補から（本人確認が要るので、必ず画面を出す）

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        cancel(.userInteractionRequired)
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        guard let identity = credentialRequest.credentialIdentity as? ASPasswordCredentialIdentity else {
            return cancel(.failed)
        }
        let id = identity.recordIdentifier ?? ""
        show(AutofillWorkingView(cancel: { [weak self] in self?.cancel(.userCanceled) }))
        Task {
            guard await unlock() else { return cancel(.userCanceled) }
            await complete(id: id)
        }
    }

    // MARK: Vault の操作（本人確認の画面が出るので、画面を止めない別スレッドで）

    private func unlock() async -> Bool {
        guard let vault = openVault() else { return false }
        return (try? await Task.detached { try vault.unlock() }.value) != nil
    }

    private func list() async -> [Item] {
        guard let vault = openVault() else { return [] }
        return (try? await Task.detached { try vault.list() }.value) ?? []
    }

    private func complete(id: String) async {
        guard let vault = openVault() else { return cancel(.failed) }
        let found = try? await Task.detached { () -> (String, String)? in
            guard let item = try vault.list().first(where: { $0.id == id }) else { return nil }
            return (item.username, try vault.reveal(id: id).password)
        }.value
        guard let (user, password) = found else { return cancel(.credentialIdentityNotFound) }
        vault.lock()
        extensionContext.completeRequest(withSelectedCredential: ASPasswordCredential(user: user, password: password))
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
    let cancel: () -> Void
    var body: some View {
        VStack(spacing: 16) {
            ProgressView()
            Text("本人確認を待っています…").foregroundStyle(.secondary)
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
            .navigationTitle("NoHack")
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
