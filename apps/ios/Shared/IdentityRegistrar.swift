import AuthenticationServices

/// OS の自動入力の候補（キーボードの上の「NoHack: ユーザー名」）に出すため、
/// サイトとユーザー名だけを登録する。パスワードは渡さない。
/// アプリ本体と自動入力の拡張のどちらからでも呼べる（拡張から呼べば、設定でオンにした直後から候補が出る）。
enum IdentityRegistrar {
    static func register(_ items: [Item], passkeys: [PasskeyInfo] = []) async {
        let store = ASCredentialIdentityStore.shared
        // state().isEnabled を先に見ると、有効でも false になることがあった。直接登録して、失敗を記録する。
        AutofillLog.write("identities: state enabled=\(await store.state().isEnabled)")
        let passwordIdentities = items.compactMap { item -> ASPasswordCredentialIdentity? in
            guard let host = VaultLocation.host(of: item.url), !item.username.isEmpty else { return nil }
            return ASPasswordCredentialIdentity(
                serviceIdentifier: ASCredentialServiceIdentifier(identifier: host, type: .domain),
                user: item.username,
                recordIdentifier: item.id
            )
        }
        // パスキーは、サイトとユーザー名と資格情報 ID だけを渡す（秘密鍵は渡さない）。
        let passkeyIdentities = passkeys.map {
            ASPasskeyCredentialIdentity(
                relyingPartyIdentifier: $0.rpId, userName: $0.userName,
                credentialID: $0.credentialId, userHandle: $0.userHandle, recordIdentifier: $0.itemId
            )
        }
        let identities: [any ASCredentialIdentity] = passwordIdentities + passkeyIdentities
        do {
            try await store.replaceCredentialIdentities(identities)
            AutofillLog.write("identities: registered \(passwordIdentities.count) passwords + \(passkeyIdentities.count) passkeys")
        } catch {
            AutofillLog.write("identities: error \(error)")
        }
    }
}
