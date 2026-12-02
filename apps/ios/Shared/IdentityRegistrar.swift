import AuthenticationServices

/// OS の自動入力の候補（キーボードの上の「NoHack: ユーザー名」）に出すため、
/// サイトとユーザー名だけを登録する。パスワードは渡さない。
/// アプリ本体と自動入力の拡張のどちらからでも呼べる（拡張から呼べば、設定でオンにした直後から候補が出る）。
enum IdentityRegistrar {
    static func register(_ items: [Item]) async {
        let store = ASCredentialIdentityStore.shared
        // state().isEnabled を先に見ると、有効でも false になることがあった。直接登録して、失敗を記録する。
        AutofillLog.write("identities: state enabled=\(await store.state().isEnabled)")
        let identities = items.compactMap { item -> ASPasswordCredentialIdentity? in
            guard let host = VaultLocation.host(of: item.url), !item.username.isEmpty else { return nil }
            return ASPasswordCredentialIdentity(
                serviceIdentifier: ASCredentialServiceIdentifier(identifier: host, type: .domain),
                user: item.username,
                recordIdentifier: item.id
            )
        }
        do {
            try await store.replaceCredentialIdentities(identities)
            AutofillLog.write("identities: registered \(identities.count) of \(items.count)")
        } catch {
            AutofillLog.write("identities: error \(error)")
        }
    }
}
