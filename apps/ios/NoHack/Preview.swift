import SwiftUI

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

    static let items: [Item] = [
        Item(id: "1", title: "GitHub", username: "octo-dev", url: "https://github.com", hasTotp: true, hasPasskey: true),
        Item(id: "2", title: "Example Bank", username: "sample.user@example.com", url: "https://bank.example.com", hasTotp: true, hasPasskey: false),
        Item(id: "3", title: "Notion", username: "sample.user@example.com", url: "https://notion.so", hasTotp: false, hasPasskey: false),
        Item(id: "4", title: "社内ポータル（経費精算・勤怠・ワークフロー申請システム）", username: "a-very-long-user-name-for-truncation-check@corp.example.co.jp", url: "https://portal.example.co.jp", hasTotp: false, hasPasskey: false),
        Item(id: "5", title: "Slack", username: "", url: "https://slack.com", hasTotp: false, hasPasskey: true),
        Item(id: "6", title: "AWS", username: "octo-dev", url: "https://aws.amazon.com", hasTotp: true, hasPasskey: false),
    ]

    static let totpSecret = "JBSWY3DPEHPK3PXP"

    static func pending() -> [PendingApproval] {
        let later = UInt64(Date().timeIntervalSince1970 * 1000) + 600_000
        return [
            PendingApproval(requestId: "a", kind: "use", op: "fill", summary: "https://github.com に GitHub（octo-dev）を入力", origin: "https://github.com", expiresAtMs: later),
            PendingApproval(requestId: "b", kind: "use", op: "agent_fill", summary: "AI エージェント（claude-code）の依頼: https://github.com に GitHub（octo-dev）でログイン（ユーザー名・パスワード・確認コードを入力）", origin: "https://github.com", expiresAtMs: later),
        ]
    }

    static func request(locked: Bool = false, long: Bool = false) -> DecryptRequest {
        DecryptRequest(
            id: locked ? "r2" : (long ? "r3" : "r1"), itemId: "1",
            title: locked ? "" : (long ? "社内ポータル（経費精算・勤怠・ワークフロー申請システム）" : "GitHub"),
            username: locked ? "" : (long ? "a-very-long-user-name-for-truncation-check@corp.example.co.jp" : "octo-dev"),
            url: "https://github.com", kind: long ? "passkey_get" : "agent_fill", agent: "claude-code",
            origin: long ? "https://portal.intranet.example.co.jp" : "https://github.com", secondsLeft: 48
        )
    }

    @MainActor
    static func apply(model: AppModel, approval: ApprovalModel, shared: SharedModel) {
        guard let name else { return }
        switch name {
        case "setup": model.screen = .setup
        case "shares":
            model.screen = .shares(RecoveryInfo(manual: ["nhr1-2-1-k7m2q9x4c8v5b3n6-w1e0r8t7y5u3i2o9-p4a6s8d1f3g5h7j9", "nhr1-2-2-z8x6c4v2b0n9m7k5-j3h1g9f7d5s3a1p0-o8i6u4y2t0r8e6w4"], storedIn: [], tier: "manual"))
        case "locked": model.screen = .locked
        case "recover": model.screen = .recover
        case "list-empty": model.screen = .list
        case "toast":
            model.screen = .list; model.items = items
            model.notice = "パスワードをコピーしました。30 秒後に消去します。"
            model.error = "パソコンに接続できません。同じネットワークにあるか確かめてください。"
        case "approval-unpaired": model.screen = .locked; approval.state = .unpaired; approval.sheet = true
        case "approval-pairing": model.screen = .locked; approval.state = .pairing(sas: "482 915"); approval.sheet = true
        case "approval-empty": model.screen = .locked; approval.state = .paired; approval.sheet = true
        case "approval-request": model.screen = .locked; approval.state = .paired; approval.pending = pending(); approval.sheet = true
        case "approval-error":
            model.screen = .locked; approval.state = .paired; approval.sheet = true
            approval.message = "パソコンに接続できません。同じネットワークにあるか確かめてください。"
        case "shared-code": model.screen = .locked; approval.state = .paired; shared.stage = .code("nhs1-k7m2q9x4c8v5b3n6w1e0r8t7y5u3i2o9p4a6s8d1f3g5h7j9"); approval.sheet = true
        case "shared-proposal": model.screen = .locked; approval.state = .paired; shared.stage = .proposal(fingerprint: "7391 5028", devices: 2); approval.sheet = true
        case "shared-waiting": model.screen = .locked; approval.state = .paired; shared.stage = .waitingKeys; approval.sheet = true
        case "shared-ready": model.screen = .locked; approval.state = .paired; shared.stage = .ready; approval.sheet = true
        case "shared-request": model.screen = .locked; approval.state = .paired; shared.stage = .ready; shared.unlocked = true; shared.itemCount = 6; shared.requests = [request()]; approval.sheet = true
        case "shared-request-locked": model.screen = .locked; approval.state = .paired; shared.stage = .ready; shared.requests = [request(locked: true)]; approval.sheet = true
        case "shared-request-long": model.screen = .locked; approval.state = .paired; shared.stage = .ready; shared.unlocked = true; shared.itemCount = 6; shared.requests = [request(long: true)]; approval.sheet = true
        case "badge": model.screen = .list; model.items = items; approval.state = .paired; approval.pending = pending()
        default:
            // list / edit / edit-new / scanner など: 一覧を土台にする。
            model.screen = .list; model.items = items
        }
    }

    /// アプリの画面の代わりに出す、拡張の画面（拡張はシミュレーターで単独では開けないため）。
    @MainActor @ViewBuilder
    static func standalone() -> some View {
        switch name {
        case "autofill-working": AutofillWorkingView(status: AutofillStatus(), cancel: {})
        case "autofill-locked": AutofillListView(hosts: ["github.com"], unlock: { false }, list: { [] }, pick: { _ in }, cancel: {})
        case "autofill-list": AutofillListView(hosts: ["github.com"], unlock: { true }, list: { items }, pick: { _ in }, cancel: {})
        case "autofill-empty": AutofillListView(hosts: ["github.com"], unlock: { true }, list: { [] }, pick: { _ in }, cancel: {})
        case "autofill-code": AutofillListView(hosts: ["github.com"], unlock: { true }, list: { items }, pick: { _ in }, title: "確認コードを入れる項目", cancel: {})
        case "autofill-message": AutofillMessageView(title: "まだ Vault がありません", message: "NoHack アプリを開いて、Vault を作成してください。", close: {})
        case "passkey-confirm": PasskeyConfirmView(site: "github.com", user: "octo-dev", create: {}, cancel: {})
        case "passkey-list":
            PasskeyListView(site: "github.com", unlock: { true }, load: {
                [PasskeyInfo(itemId: "1", credentialId: Data([1]), rpId: "github.com", userName: "octo-dev", userHandle: Data()),
                 PasskeyInfo(itemId: "1", credentialId: Data([2]), rpId: "github.com", userName: "octo-dev-work", userHandle: Data())]
            }, pick: { _ in }, usePassword: {}, cancel: {})
        case "passkey-list-empty": PasskeyListView(site: "github.com", unlock: { true }, load: { [] }, pick: { _ in }, usePassword: {}, cancel: {})
        default: EmptyView()
        }
    }

    static var isStandalone: Bool { name.map { $0.hasPrefix("autofill-") || $0.hasPrefix("passkey-") } ?? false }
}
#endif
