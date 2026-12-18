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

    /// 項目のホスト名が、入力を求められているサイトのホスト名と同じか（大文字・小文字と先頭の "www." は区別しない）。
    /// サブドメインや親ドメインは、同じサイトとは見なさない（example.com の項目を evil.example.com に出さない）。
    /// 合わない項目も選べるが、入れる前に確かめる（AutofillListView）。
    static func matches(itemHost: String, serviceHost: String) -> Bool {
        func bare(_ host: String) -> String {
            let lower = host.lowercased()
            return lower.hasPrefix("www.") ? String(lower.dropFirst(4)) : lower
        }
        return bare(itemHost) == bare(serviceHost)
    }
}

/// 画面の言語。アプリと拡張で同じ決め方にする。
enum AppLanguage {
    /// いま画面に使っている言語（"ja" / "en"）。OS が、利用者の言語の順と、アプリが持つ言語（日本語・英語）から選んだもの。
    /// コア（Rust）の知らせ（失敗の文など）も、これに合わせる。
    static var tag: String { Bundle.main.preferredLocalizations.first ?? Locale.preferredLanguages.first ?? "en" }
}
