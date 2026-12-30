import SwiftUI
import UIKit

#if DEBUG
/// 見た目の確認用（デバッグビルドだけ）。起動引数 `-nohack-preview <名前>` で、見本のデータを入れた画面を出す。
/// Vault・通信・本人確認には触れない。見本は架空のもの（GitHub / octo-dev / claude-code など）。
enum Preview {
    static let name: String? = {
        let args = CommandLine.arguments
        guard let i = args.firstIndex(of: "-nohack-preview"), i + 1 < args.count else { return nil }
        return args[i + 1]
    }()

    static var active: Bool { name != nil }

    /// 見本の項目。ロゴは URL から引く（GitHub・Google・Notion・Spotify・X など）。
    /// Example Bank はサイトのアイコン（ここで描いた見本の PNG）、社内ポータルは頭文字の箱になる。
    static let items: [Item] = [
        sample("1", "GitHub", "octo-dev", "https://github.com", totp: true, passkey: true),
        sample("2", "Example Bank", "sample.user@example.com", "https://bank.example.com", totp: true, icon: sampleIcon()),
        sample("3", "Notion", "sample.user@example.com", "https://notion.so"),
        sample("4", "社内ポータル（経費精算・勤怠・ワークフロー申請システム）", "a-very-long-user-name-for-truncation-check@corp.example.co.jp", "https://portal.example.co.jp"),
        sample("5", "Google", "sample.user@gmail.com", "https://accounts.google.com", passkey: true),
        sample("6", "Spotify", "octo-dev", "https://open.spotify.com"),
        sample("7", "X", "@octo_dev", "https://x.com", totp: true),
        sample("8", "Slack", "", "https://slack.com", passkey: true),
        sample("9", "AWS", "octo-dev", "https://aws.amazon.com", totp: true),
    ]

    /// パソコンと共有している項目の見本。
    static let sharedItems: [Item] = [
        sample("s1", "AWS（本番）", "octo-admin", "https://console.aws.amazon.com", totp: true),
        sample("s2", "Figma", "sample.user@example.com", "https://figma.com"),
        sample("s3", "Example Bank（法人口座）", "corp-0042", "https://bank.example.com", totp: true, icon: sampleIcon()),
        sample("s4", "オフィスの Wi-Fi", "", ""),
    ]

    private static func sample(_ id: String, _ title: String, _ user: String, _ url: String,
                               totp: Bool = false, passkey: Bool = false, icon: Data = Data()) -> Item {
        Item(id: id, title: title, username: user, url: url, hasTotp: totp, hasPasskey: passkey,
             brand: brandIcon(url: url), icon: icon)
    }

    /// サイトのアイコンの見本（64×64 の PNG。通信はしない）。
    private static func sampleIcon() -> Data {
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        let image = UIGraphicsImageRenderer(size: CGSize(width: 64, height: 64), format: format).image { context in
            UIColor(red: 0.13, green: 0.36, blue: 0.85, alpha: 1).setFill()
            UIBezierPath(roundedRect: CGRect(x: 0, y: 0, width: 64, height: 64), cornerRadius: 14).fill()
            UIColor.white.setFill()
            // 柱の建物（銀行らしい形）。
            UIBezierPath(rect: CGRect(x: 12, y: 46, width: 40, height: 6)).fill()
            for x in stride(from: 16, through: 44, by: 10) { UIBezierPath(rect: CGRect(x: x, y: 26, width: 5, height: 18)).fill() }
            let roof = UIBezierPath()
            roof.move(to: CGPoint(x: 32, y: 10)); roof.addLine(to: CGPoint(x: 54, y: 23)); roof.addLine(to: CGPoint(x: 10, y: 23)); roof.close()
            roof.fill()
        }
        return image.pngData() ?? Data()
    }

    static let totpSecret = "JBSWY3DPEHPK3PXP"

    /// AI エージェントが申告する作業の説明の見本。
    static var purpose: String { String(localized: "GitHub の Issue #42 にあなたの代わりに返信するため、ログインが必要です") }

    /// パソコンの承認の見本。`agentFirst` なら AI エージェントの依頼（説明つき）を先頭にする。
    static func pending(agentFirst: Bool = false) -> [PendingApproval] {
        let later = UInt64(Date().timeIntervalSince1970 * 1000) + 600_000
        // 説明（summary）はパソコンが作る文。見本は、いまの言語で出す。
        let fill = PendingApproval(requestId: "a", kind: "use", op: "fill", summary: String(localized: "https://github.com に GitHub（octo-dev）を入力"), origin: "https://github.com", agent: "", purpose: "", expiresAtMs: later, hash: "")
        let agent = PendingApproval(requestId: "b", kind: "use", op: "agent_fill", summary: String(localized: "AI エージェント（claude-code）の依頼: https://github.com に GitHub（octo-dev）でログイン（ユーザー名・パスワード・確認コードを入力）"), origin: "https://github.com", agent: "claude-code", purpose: purpose, expiresAtMs: later, hash: "")
        return agentFirst ? [agent, fill] : [fill, agent]
    }

    static func request(locked: Bool = false, long: Bool = false) -> DecryptRequest {
        DecryptRequest(
            id: locked ? "r2" : (long ? "r3" : "r1"), itemId: "1",
            title: locked ? "" : (long ? "社内ポータル（経費精算・勤怠・ワークフロー申請システム）" : "GitHub"),
            username: locked ? "" : (long ? "a-very-long-user-name-for-truncation-check@corp.example.co.jp" : "octo-dev"),
            url: long ? "https://portal.intranet.example.co.jp" : "https://github.com", kind: long ? "passkey_get" : "agent_fill", agent: "claude-code",
            origin: long ? "https://portal.intranet.example.co.jp" : "https://github.com", purpose: purpose, secondsLeft: 48
        )
    }

    /// 預かっている復旧の備えの見本。
    static func guardStatus(holding: Bool) -> RecoveryGuardStatus {
        RecoveryGuardStatus(holding: holding, currentComputer: holding, generation: holding ? 3 : 0, shares: holding ? 1 : 0,
                            place: holding ? "cloud" : "", backup: holding,
                            updatedAtMs: holding ? UInt64(Date().timeIntervalSince1970 * 1000) - 3_600_000 : 0)
    }

    @MainActor
    static func apply(model: AppModel, approval: ApprovalModel, shared: SharedModel) {
        guard let name else { return }
        switch name {
        case "setup": model.screen = .setup
        case "recovery-banner": model.screen = .list; model.items = items; model.recoveryPending = true
        case "locked": model.screen = .locked
        // recover-notfound は、自動の復旧で見つからなかったあとの案内（RootView が見分ける）。
        case "recover", "recover-notfound": model.screen = .recover
        // パソコンの復旧の備え（預かっている・まだ）と、新しいパソコンへの復旧の各段階。通信はしない。
        case "guard-holding":
            model.screen = .locked; approval.state = .paired; approval.sheet = true
            approval.guardStatus = guardStatus(holding: true)
        case "guard-waiting":
            model.screen = .locked; approval.state = .paired; approval.sheet = true
            approval.guardStatus = guardStatus(holding: false)
        case "restore-confirm": model.screen = .locked; approval.state = .paired; approval.restore = .confirm(sas: "482 915"); approval.sheet = true
        case "restore-sending": model.screen = .locked; approval.state = .paired; approval.restore = .sending(sas: "482 915"); approval.sheet = true
        case "restore-waiting": model.screen = .locked; approval.state = .paired; approval.restore = .waitingComputer; approval.sheet = true
        case "restore-done": model.screen = .locked; approval.state = .paired; approval.restore = .done; approval.sheet = true
        case "restore-failed": model.screen = .locked; approval.state = .unpaired; approval.restore = .failed(message: nil); approval.sheet = true
        case "list-empty": model.screen = .list
        case "sync", "sync-invite":
            model.screen = .list; model.items = items
            model.sync = SyncState(state: "on", peers: [SyncPeer(id: "a", name: "MacBook Air", syncedAt: UInt64(Date().timeIntervalSince1970) - 120, addedBy: "", brought: [SyncBrought(id: "b", name: "Pixel 9")], split: false), SyncPeer(id: "b", name: "Pixel 9", syncedAt: nil, addedBy: "MacBook Air", brought: [], split: true)], invite: nil, notices: [SyncNotice(added: true, passkey: false, name: "Pixel 9", by: "MacBook Air")], passkeys: [SyncPasskey(id: "01", addedBy: "MacBook Air")], passkeysSafe: false, passkeysReady: true, mailbox: "on", mailboxDoubt: false, mailboxReady: true)
        case "list-sync":
            model.screen = .list; model.items = items
            model.sync = SyncState(state: "on", peers: [SyncPeer(id: "a", name: "MacBook Air", syncedAt: UInt64(Date().timeIntervalSince1970) - 120, addedBy: "", brought: [SyncBrought(id: "b", name: "Pixel 9")], split: false), SyncPeer(id: "b", name: "Pixel 9", syncedAt: nil, addedBy: "MacBook Air", brought: [], split: true)], invite: nil, notices: [SyncNotice(added: true, passkey: false, name: "Pixel 9", by: "MacBook Air")], passkeys: [SyncPasskey(id: "01", addedBy: "MacBook Air")], passkeysSafe: false, passkeysReady: true, mailbox: "on", mailboxDoubt: false, mailboxReady: true)
        case "sync-first":
            model.screen = .list; model.items = items
            model.sync = SyncState(state: "off", peers: [], invite: nil, notices: [], passkeys: [], passkeysSafe: true, passkeysReady: true, mailbox: "off", mailboxDoubt: false, mailboxReady: false)
        case "sync-check":
            model.screen = .list; model.items = items
            model.sync = SyncState(state: "off", peers: [], invite: SyncInvite(state: "check", name: "MacBook Air", code: "482913"), notices: [], passkeys: [], passkeysSafe: true, passkeysReady: true, mailbox: "off", mailboxDoubt: false, mailboxReady: false)
        case "toast":
            model.screen = .list; model.items = items
            model.notice = String(localized: "\(String(localized: "パスワード"))をコピーしました。\(30) 秒後に消去します。")
            model.error = String(localized: "パソコンに接続できません。同じネットワークにあるか確かめてください。")
        case "approval-unpaired": model.screen = .locked; approval.state = .unpaired; approval.sheet = true
        case "approval-pairing": model.screen = .locked; approval.state = .pairing(sas: "482 915"); approval.sheet = true
        case "approval-empty": model.screen = .locked; approval.state = .paired; approval.sheet = true
        case "approval-request": model.screen = .locked; approval.state = .paired; approval.pending = pending(); approval.sheet = true
        case "approval-agent": model.screen = .locked; approval.state = .paired; approval.pending = pending(agentFirst: true); approval.sheet = true
        case "approval-error":
            model.screen = .locked; approval.state = .paired; approval.sheet = true
            approval.message = String(localized: "パソコンに接続できません。同じネットワークにあるか確かめてください。")
        case "shared-code": model.screen = .locked; approval.state = .paired; shared.stage = .code("nhs1-k7m2q9x4c8v5b3n6w1e0r8t7y5u3i2o9p4a6s8d1f3g5h7j9"); approval.sheet = true
        case "shared-proposal": model.screen = .locked; approval.state = .paired; shared.stage = .proposal(fingerprint: "3f9a-0c41-77d2-e5b8-1a6f", devices: 2); approval.sheet = true
        case "shared-waiting": model.screen = .locked; approval.state = .paired; shared.stage = .waitingKeys; approval.sheet = true
        case "shared-ready": model.screen = .locked; approval.state = .paired; shared.stage = .ready; approval.sheet = true
        case "shared-request": model.screen = .locked; approval.state = .paired; shared.stage = .ready; shared.unlocked = true; shared.itemCount = 6; shared.requests = [request()]; approval.sheet = true
        case "shared-request-locked": model.screen = .locked; approval.state = .paired; shared.stage = .ready; shared.requests = [request(locked: true)]; approval.sheet = true
        case "shared-request-long": model.screen = .locked; approval.state = .paired; shared.stage = .ready; shared.unlocked = true; shared.itemCount = 6; shared.requests = [request(long: true)]; approval.sheet = true
        case "badge": model.screen = .list; model.items = items; approval.state = .paired; approval.pending = pending()
        // パソコンと共有している項目（一覧の区画・詳細・編集）。通信はしない。
        // 共有の区画が 1 画面に収まるよう、この iPhone の項目は少なめにする。
        case "shared-list", "shared-item", "shared-item-error", "shared-edit":
            model.screen = .list; model.items = Array(items.prefix(3)); approval.state = .paired
            shared.stage = .ready; shared.unlocked = true; shared.items = sharedItems; shared.itemCount = sharedItems.count
        // 移行の画面（ファイルは読まない）。import / import-preview / import-done はパソコンと共有ありで、取り込み先を選べる。
        case "import", "import-steps", "import-preview", "import-done", "import-preview-keep", "import-direct", "import-shared",
             "import-receive", "import-done-direct":
            model.screen = .list; model.items = items; approval.state = .paired
            shared.stage = .ready; shared.unlocked = true; shared.items = sharedItems; shared.itemCount = sharedItems.count
        // 取り込み先を選ばない（パソコンと共有なし）。
        case "import-phone": model.screen = .list; model.items = items
        case "shared-list-locked":
            model.screen = .list; model.items = Array(items.prefix(3)); approval.state = .paired; shared.stage = .ready
        default:
            // list / edit / edit-new / scanner など: 一覧を土台にする。
            model.screen = .list; model.items = items
        }
    }

    /// 移行の画面の、始める段階。
    /// import-preview: ファイルから・この iPhone（違いの各種類）。import-direct: 直接受け取った（パスキーあり）。
    /// import-shared: パソコンと共有へ（パスキーは保存できない）。import-receive: 直接受け取る前に取り込み先を選ぶ。
    static var importStep: ImportView.Step {
        switch name {
        case "import-preview", "import-preview-keep": return .preview(importPreview(direct: false, shared: false))
        case "import-direct": return .preview(importPreview(direct: true, shared: false))
        case "import-shared": return .preview(importPreview(direct: true, shared: true))
        case "import-receive", "import-receive-failed": return .receive
        case "import-done", "import-done-direct": return .done(38)
        default: return .pick
        }
    }

    static var importDestination: ImportView.Destination { name == "import-shared" ? .shared : .phone }

    static var importChoice: ImportChoice { name == "import-preview-keep" ? .keepCurrent : .keepBoth }

    static var importIncoming: TransferInbox.Incoming? {
        name == "import-receive" ? .token(UUID(uuid: (1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16))) : nil
    }

    static var importDirectDone: Bool { name == "import-done-direct" }

    /// 取り込む前の確認の見本（架空の書き出し）。GitHub と Notion は、見本の一覧にすでにある。
    static func importPreview(direct: Bool, shared: Bool) -> ImportPreview {
        let samples: [ImportSample] = [
            ImportSample(title: "GitHub", username: "octo-dev", host: "github.com", status: .conflict, passkey: false),
            ImportSample(title: "Amazon", username: "sample.user@example.com", host: "amazon.com", status: .new, passkey: direct),
            ImportSample(title: "Notion", username: "sample.user@example.com", host: "notion.so", status: shared ? .conflict : .update, passkey: false),
            ImportSample(title: "Google", username: "sample.user@gmail.com", host: "accounts.google.com", status: .same, passkey: false),
            ImportSample(title: "社内ポータル（経費精算・勤怠・ワークフロー申請システム）", username: "a-very-long-user-name-for-truncation-check@corp.example.co.jp", host: "portal.example.co.jp", status: .new, passkey: false),
            ImportSample(title: "Netflix", username: "octo-dev", host: "netflix.com", status: .new, passkey: false),
            ImportSample(title: String(localized: "銀行の暗証番号のメモ"), username: "", host: "", status: .new, passkey: false),
            ImportSample(title: "Discord", username: "octo_dev", host: "discord.com", status: .new, passkey: direct),
        ]
        if shared {
            return ImportPreview(source: "Apple Passwords", direct: true, total: 42, newItems: 38, same: 1, update: 0, conflict: 3,
                                 passkeys: 2, withTotp: 7, passkeysUnsupported: true, skipped: 0, merged: 0, samples: samples)
        }
        return ImportPreview(source: direct ? "Apple Passwords" : "1Password", direct: direct, total: 42, newItems: 36, same: 2, update: 3, conflict: 1,
                             passkeys: direct ? 2 : 0, withTotp: 7, passkeysUnsupported: false, skipped: direct ? 0 : 3, merged: direct ? 0 : 1, samples: samples)
    }

    /// アプリの画面の代わりに出す、拡張の画面（拡張はシミュレーターで単独では開けないため）。
    @MainActor @ViewBuilder
    static func standalone() -> some View {
        switch name {
        case "autofill-working": AutofillWorkingView(status: AutofillStatus(), cancel: {})
        case "autofill-locked": AutofillListView(hosts: ["github.com"], unlock: { .cancelled }, list: { [] }, pick: { _ in }, cancel: {})
        case "autofill-list": AutofillListView(hosts: ["github.com"], unlock: { .ok }, list: { items }, pick: { _ in }, cancel: {})
        case "autofill-empty": AutofillListView(hosts: ["github.com"], unlock: { .ok }, list: { [] }, pick: { _ in }, cancel: {})
        case "autofill-code": AutofillListView(hosts: ["github.com"], unlock: { .ok }, list: { items }, pick: { _ in }, title: "確認コードを入れる項目", cancel: {})
        case "autofill-message": AutofillMessageView(title: "まだ Vault がありません", message: "NoHack アプリを開いて、Vault を作成してください。", close: {})
        case "passkey-confirm": PasskeyConfirmView(site: "github.com", user: "octo-dev", create: { nil }, cancel: {})
        case "passkey-list":
            PasskeyListView(site: "github.com", unlock: { .ok }, load: {
                [PasskeyInfo(itemId: "1", credentialId: Data([1]), rpId: "github.com", userName: "octo-dev", userHandle: Data()),
                 PasskeyInfo(itemId: "1", credentialId: Data([2]), rpId: "github.com", userName: "octo-dev-work", userHandle: Data())]
            }, pick: { _ in }, usePassword: {}, cancel: {})
        case "marks": marks
        case "passkey-list-empty": PasskeyListView(site: "github.com", unlock: { .ok }, load: { [] }, pick: { _ in }, usePassword: {}, cancel: {})
        default: EmptyView()
        }
    }

    static var isStandalone: Bool { name.map { $0.hasPrefix("autofill-") || $0.hasPrefix("passkey-") || $0 == "marks" } ?? false }

    /// 印の見え方の確認（大きさ違いで並べる。頭文字の箱と大きさがそろっているか、ロゴが切れていないか）。
    @MainActor
    private static var marks: some View {
        let failures = SVGPathCheck.run()
        return ScrollView {
            VStack(alignment: .leading, spacing: 18) {
                Text(failures.isEmpty ? "path の確認: すべて OK" : "path の確認: \(failures.joined(separator: " / "))")
                    .font(.footnote.weight(.semibold)).foregroundStyle(failures.isEmpty ? Brand.brandText : Brand.danger)
                ForEach([30.0, 40.0, 72.0], id: \.self) { size in
                    LazyVGrid(columns: [GridItem(.adaptive(minimum: size, maximum: size), spacing: 10, alignment: .leading)],
                              alignment: .leading, spacing: 10) {
                        ForEach(items, id: \.id) { item in ItemMark(item: item, size: size) }
                    }
                }
                HStack(spacing: 12) {
                    ForEach(["https://github.com", "https://google.com", "https://spotify.com"], id: \.self) { url in
                        ItemMark(title: url, brand: brandIcon(url: url), size: 110)
                    }
                }
            }
            .padding(20).padding(.top, 40)
        }
    }
}
#endif
