import Foundation

/// サイトのアイコンを、そのサイトから直接取ってくる（アイコンを配る外部のサービスは使わない）。
///
/// - 取りに行くのは、同梱のロゴがなく、まだアイコンもなく、公開されたホスト名（`iconHomePage` が返す）の項目だけ。
/// - Cookie もキャッシュも持たない使い捨ての通信で、https だけ。https 以外へ転送されたら、そこでやめる。
/// - 読むのは `iconMaxBytes()` まで。超えたら読むのをやめる。
/// - 同じホストには、アプリを起動しているあいだに 1 回だけ取りに行く。
/// - 取ってきたものは、そのまま使わない。Rust のコア（`setIcon`）が画像として確かめて作り直してから保存する。
actor SiteIconFetcher {
    static let shared = SiteIconFetcher()

    /// 取りに行ったホーム（成功・失敗を問わない）。
    private var tried: Set<String> = []
    /// 取れたアイコン（ホームごと）。同じサイトの項目が後から増えたら、通信せずに使い回す。
    private var found: [String: Data] = [:]
    private let session: URLSession
    private let maxBytes: Int

    private init() {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieAcceptPolicy = .never
        config.httpShouldSetCookies = false
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.requestCachePolicy = .reloadIgnoringLocalAndRemoteCacheData
        config.timeoutIntervalForRequest = 8
        config.timeoutIntervalForResource = 8
        config.httpMaximumConnectionsPerHost = 2
        config.waitsForConnectivity = false
        session = URLSession(configuration: config)
        maxBytes = Int(iconMaxBytes())
    }

    /// アイコンのない項目について取りに行き、取れたら `store`（項目 ID, 生のバイト列）に渡す。
    /// `store` は、使える画像として保存できたら true を返す。1 つでも保存できたら true を返す。
    func fetch(_ items: [Item], store: @escaping @Sendable (String, Data) async -> Bool) async -> Bool {
        // ホームごとに、アイコンが要る項目をまとめる。
        var byHome: [String: [String]] = [:]
        for item in items where item.brand == nil && item.icon.isEmpty {
            guard let home = iconHomePage(url: item.url) else { continue }
            byHome[home, default: []].append(item.id)
        }
        var stored = false
        // すでに取れているサイトは、通信せずに付ける。
        for (home, ids) in byHome {
            guard let bytes = found[home] else { continue }
            for id in ids where await store(id, bytes) { stored = true }
            byHome[home] = nil
        }
        let groups = byHome
        let homes = byHome.keys.filter { !tried.contains($0) }.sorted()
        tried.formUnion(homes)
        guard !homes.isEmpty else { return stored }

        // 同時に取りに行くのは 4 サイトまで。
        let results: [(String, Data?)] = await withTaskGroup(of: (String, Data?).self) { group in
            var out: [(String, Data?)] = []
            var next = 0
            func add() {
                guard next < homes.count else { return }
                let home = homes[next]
                next += 1
                group.addTask { [self] in (home, await self.icon(for: home, ids: groups[home] ?? [], store: store)) }
            }
            for _ in 0..<4 { add() }
            while let result = await group.next() {
                out.append(result)
                add()
            }
            return out
        }
        for (home, bytes) in results {
            guard let bytes else { continue }
            found[home] = bytes
            stored = true
        }
        return stored
    }

    /// 1 つのサイトについて、ホームを読んで候補を順に試す。最初に保存できたもののバイト列を返す。
    private nonisolated func icon(for home: String, ids: [String], store: @escaping @Sendable (String, Data) async -> Bool) async -> Data? {
        guard let homeURL = URL(string: home) else { return nil }
        var candidates: [String]
        if let page = await get(homeURL, allowPartial: true) {
            let html = String(decoding: page.body, as: UTF8.self)
            candidates = iconCandidates(pageUrl: page.url.absoluteString, html: html)
        } else {
            candidates = iconCandidates(pageUrl: home, html: "")
        }
        // 候補が多すぎるサイトでも、試すのは数個まで。
        candidates = Array(candidates.prefix(6))
        for candidate in candidates {
            guard let url = URL(string: candidate), url.scheme?.lowercased() == "https",
                  let response = await get(url, allowPartial: false), !response.body.isEmpty else { continue }
            guard let first = ids.first else { return nil }
            if await store(first, response.body) {
                for id in ids.dropFirst() { _ = await store(id, response.body) }
                return response.body
            }
        }
        return nil
    }

    /// https で GET する。`maxBytes` を超えたら読むのをやめる（`allowPartial` なら、そこまでを返す）。
    private nonisolated func get(_ url: URL, allowPartial: Bool) async -> (url: URL, body: Data)? {
        guard url.scheme?.lowercased() == "https" else { return nil }
        var request = URLRequest(url: url)
        request.httpShouldHandleCookies = false
        request.setValue("text/html,image/*;q=0.9,*/*;q=0.5", forHTTPHeaderField: "Accept")
        do {
            let (bytes, response) = try await session.bytes(for: request, delegate: HTTPSOnlyRedirects())
            guard let http = response as? HTTPURLResponse, (200..<300).contains(http.statusCode),
                  let final = http.url, final.scheme?.lowercased() == "https" else {
                bytes.task.cancel()
                return nil
            }
            if http.expectedContentLength > Int64(maxBytes) && !allowPartial {
                bytes.task.cancel()
                return nil
            }
            var body = Data()
            body.reserveCapacity(min(Int(max(http.expectedContentLength, 0)), maxBytes))
            for try await byte in bytes {
                if body.count >= maxBytes {
                    bytes.task.cancel()
                    return allowPartial ? (final, body) : nil
                }
                body.append(byte)
            }
            return (final, body)
        } catch {
            return nil
        }
    }
}

/// 転送は https のあいだだけ、5 回まで従う。
private final class HTTPSOnlyRedirects: NSObject, URLSessionTaskDelegate, @unchecked Sendable {
    private var count = 0
    private let lock = NSLock()

    func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                    newRequest request: URLRequest) async -> URLRequest? {
        let n = lock.withLock { count += 1; return count }
        guard n <= 5, request.url?.scheme?.lowercased() == "https" else { return nil }
        var next = request
        next.httpShouldHandleCookies = false
        return next
    }
}
