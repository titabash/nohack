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

    @MainActor
    static func apply(model: AppModel, approval: ApprovalModel, shared: SharedModel) {
        guard let name else { return }
        switch name {
        case "setup": model.screen = .setup
        case "shares":
            model.screen = .shares(RecoveryInfo(manual: ["nhr1-2-1-k7m2q9x4c8v5b3n6-w1e0r8t7y5u3i2o9-p4a6s8d1f3g5h7j9", "nhr1-2-2-z8x6c4v2b0n9m7k5-j3h1g9f7d5s3a1p0-o8i6u4y2t0r8e6w4"], storedIn: [], tier: "manual"))
        case "shares-cloud":
            model.screen = .shares(RecoveryInfo(manual: ["nhr1-2-2-z8x6c4v2b0n9m7k5-j3h1g9f7d5s3a1p0-o8i6u4y2t0r8e6w4"], storedIn: ["iCloud"], tier: "single_cloud"))
        case "recovery-banner": model.screen = .list; model.items = items; model.recoveryPending = true
        case "locked": model.screen = .locked
        case "recover": model.screen = .recover
        case "list-empty": model.screen = .list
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
        case "import", "import-steps", "import-preview", "import-done":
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
    static var importStep: ImportView.Step {
        switch name {
        case "import-preview": return .preview(importPreview)
        case "import-done": return .done(38)
        default: return .pick
        }
    }

    static var importDestination: ImportView.Destination { .phone }

    /// 取り込む前の確認の見本（架空の書き出し）。GitHub と Notion は、見本の一覧にすでにある。
    static let importPreview: ImportPreview = {
        let samples: [ImportSample] = [
            ImportSample(title: "GitHub", username: "octo-dev", host: "github.com", duplicate: true),
            ImportSample(title: "Amazon", username: "sample.user@example.com", host: "amazon.com", duplicate: false),
            ImportSample(title: "Notion", username: "sample.user@example.com", host: "notion.so", duplicate: true),
            ImportSample(title: "Dropbox", username: "sample.user@example.com", host: "dropbox.com", duplicate: false),
            ImportSample(title: "社内ポータル（経費精算・勤怠・ワークフロー申請システム）", username: "a-very-long-user-name-for-truncation-check@corp.example.co.jp", host: "portal.example.co.jp", duplicate: false),
            ImportSample(title: "Netflix", username: "octo-dev", host: "netflix.com", duplicate: false),
            ImportSample(title: String(localized: "銀行の暗証番号のメモ"), username: "", host: "", duplicate: false),
            ImportSample(title: "Discord", username: "octo_dev", host: "discord.com", duplicate: false),
        ]
        return ImportPreview(source: "1Password", total: 42, duplicates: 2, skipped: 3, merged: 1, withTotp: 7, samples: samples)
    }()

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
