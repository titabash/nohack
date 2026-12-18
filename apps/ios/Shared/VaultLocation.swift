import Foundation

/// Vault のデータ置き場。アプリと自動入力の拡張が、同じ Vault を使うために App Group の共有フォルダーに置く。
enum VaultLocation {
    static let appGroup = "group.com.moontechnica.nohack"

    /// 共有フォルダー内のデータ置き場。以前のアプリ専用の場所にデータがあれば、一度だけ移す。
    static func dataDirectory() -> URL {
        let fm = FileManager.default
        let legacy = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
            .appendingPathComponent("NoHack", isDirectory: true)
        guard let container = fm.containerURL(forSecurityApplicationGroupIdentifier: appGroup) else {
            // App Group を使えない（署名の不備など）。拡張とは共有できないが、アプリは動かす。
            NSLog("NoHack: App Group が使えないため、アプリ専用の場所を使います")
            return legacy
        }
        let shared = container.appendingPathComponent("NoHack", isDirectory: true)
        if !fm.fileExists(atPath: shared.path), fm.fileExists(atPath: legacy.appendingPathComponent("vault.db").path) {
            do {
                try fm.moveItem(at: legacy, to: shared)
                NSLog("NoHack: データを共有フォルダーへ移しました")
            } catch {
                NSLog("NoHack: データの移動に失敗しました: \(error)")
                return legacy
            }
        }
        return shared
    }

    /// 項目の URL から、自動入力の照合に使うホスト名を取り出す。
    static func host(of url: String) -> String? {
        let trimmed = url.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return nil }
        let candidate = trimmed.contains("://") ? trimmed : "https://\(trimmed)"
        guard let host = URL(string: candidate)?.host?.lowercased(), !host.isEmpty else { return nil }
        return host.hasPrefix("www.") ? String(host.dropFirst(4)) : host
    }

    /// 項目のホスト名が、入力を求められているサイトのホスト名と合うか（同じ、またはサブドメイン）。
    static func matches(itemHost: String, serviceHost: String) -> Bool {
        let service = serviceHost.lowercased().hasPrefix("www.") ? String(serviceHost.lowercased().dropFirst(4)) : serviceHost.lowercased()
        return itemHost == service || service.hasSuffix("." + itemHost) || itemHost.hasSuffix("." + service)
    }
}

/// 画面の言語。アプリと拡張で同じ決め方にする。
enum AppLanguage {
    /// いま画面に使っている言語（"ja" / "en"）。OS が、利用者の言語の順と、アプリが持つ言語（日本語・英語）から選んだもの。
    /// コア（Rust）の知らせ（失敗の文など）も、これに合わせる。
    static var tag: String { Bundle.main.preferredLocalizations.first ?? Locale.preferredLanguages.first ?? "en" }
}
