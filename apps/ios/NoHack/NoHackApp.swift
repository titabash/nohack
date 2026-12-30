import SwiftUI

@main
struct NoHackApp: App {
    @StateObject private var model = AppModel()
    @StateObject private var approval = ApprovalModel()
    @StateObject private var shared = SharedModel()
    /// ほかのパスワードマネージャーから直接受け取るもの（iOS 26 以降）。
    @StateObject private var inbox = TransferInbox()
    @Environment(\.scenePhase) private var scenePhase

    init() {
        // コアの知らせ（失敗の文など）を、画面と同じ言語にする。
        setLanguage(tag: AppLanguage.tag)
        installPlatformPasskeys(passkeys: OSPasskeys())
        #if DEBUG
        if CommandLine.arguments.contains("-nohack-dumplog") { let dir = VaultLocation.dataDirectory(); let files = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []; let exists = (try? MobileVault(dataDir: dir.path).status().exists).map { String($0) } ?? "?"; print("AUTOFILLLOG-BEGIN\nvault dir=\(dir.lastPathComponent) exists=\(exists) files=\(files)\n" + AutofillLog.read() + "AUTOFILLLOG-END"); fflush(stdout) }
        // 検証用: 起動引数で、Mac のペアリングコードを渡す（シミュレーターにはカメラがない）。
        if CommandLine.arguments.contains("-nohack-p2p-direct") { setenv("NOHACK_P2P", "direct", 1) }
        if SelfTest.requested { DispatchQueue.global().async { SelfTest.run() } }
        if CommandLine.arguments.contains("-nohack-pathcheck") {
            let failures = SVGPathCheck.run()
            print(failures.isEmpty ? "PATHCHECK OK" : "PATHCHECK FAILED \(failures)"); fflush(stdout)
        }
        #endif
    }

    @ViewBuilder
    private var content: some View {
        #if DEBUG
        if Preview.isStandalone { Preview.standalone().tint(Brand.accent).background { VaultBackground() } } else { RootView() }
        #else
        RootView()
        #endif
    }

    var body: some Scene {
        WindowGroup {
            content
                // 「暗い金庫」: OS が明るい設定でも、常に暗い表示。
                .preferredColorScheme(.dark)
                .environmentObject(model)
                .environmentObject(approval)
                .environmentObject(shared)
                .environmentObject(inbox)
                // ほかのパスワードマネージャーの「ほかのアプリに書き出す」から開かれたとき。
                .modifier(CredentialExchangeReceiver(inbox: inbox))
                .task { approval.start(); shared.start() }
                #if DEBUG
                .task {
                    Preview.apply(model: model, approval: approval, shared: shared)
                    let args = CommandLine.arguments
                    // 検証用: 見本の CXF を、OS から受け取ったときと同じ道筋で取り込む（`importCredentials` の後から同じ）。
                    if let i = args.firstIndex(of: "-nohack-cxf-sample"), i + 1 < args.count { inbox.pending = .sample(args[i + 1]) }
                    if let i = args.firstIndex(of: "-nohack-pair-file"), i + 1 < args.count,
                       let code = try? String(contentsOfFile: args[i + 1], encoding: .utf8) {
                        approval.pair(code: code)
                    }
                    // 検証用: この端末のコードを、データ置き場のファイルに書き出す（シミュレーターの画面から写せないため）。
                    if args.contains("-nohack-shared-code") {
                        let file = VaultLocation.dataDirectory().appendingPathComponent("shared-code.txt")
                        try? FileManager.default.removeItem(at: file)
                        for attempt in 0..<60 {
                            if case .code(let code) = shared.stage, !code.isEmpty {
                                try? code.write(to: file, atomically: true, encoding: .utf8)
                                break
                            }
                            if attempt % 8 == 0, shared.stage == .off { shared.begin() }
                            try? await Task.sleep(nanoseconds: 250_000_000)
                        }
                    }
                }
                #endif
                .onChange(of: scenePhase) { _, phase in
                    // 前面にいない間（アプリの切り替え・コントロールセンター・通知センターなど）は、画面を覆う。
                    if phase == .active { PrivacyCover.hide() } else { PrivacyCover.show() }
                    // バックグラウンドに回ったら、すぐ施錠する。戻ってきたら解錠を求める。
                    switch phase {
                    case .background: model.lockNow(); approval.stop(); shared.stop()
                    case .active: model.becameActive(); approval.start(); shared.start()
                    default: break
                    }
                }
        }
    }
}

/// アプリが前面にいない間、画面をまるごと覆う。
///
/// アプリの切り替えの一覧に写る画面や、コントロールセンターを引き出したときの後ろに、項目の一覧や
/// 表示中のパスワードを出さないため。開いているシート（編集・承認）も隠れるように、いちばん手前の
/// ウィンドウとして出す。操作は受けず、前面に戻ったらすぐ外す。
@MainActor
enum PrivacyCover {
    private static var window: UIWindow?

    static func show() {
        guard window == nil,
              let scene = UIApplication.shared.connectedScenes.compactMap({ $0 as? UIWindowScene }).first else { return }
        let cover = UIWindow(windowScene: scene)
        cover.windowLevel = .alert + 1
        cover.overrideUserInterfaceStyle = .dark
        cover.isUserInteractionEnabled = false
        let host = UIHostingController(rootView: PrivacyCoverView())
        host.view.backgroundColor = UIColor(red: 0.027, green: 0.035, blue: 0.039, alpha: 1)
        cover.rootViewController = host
        cover.isHidden = false
        window = cover
    }

    static func hide() {
        window?.isHidden = true
        window = nil
    }
}

/// 覆いの中身。アプリの地と印だけ。
private struct PrivacyCoverView: View {
    var body: some View {
        VaultRing(size: 96)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background { VaultBackground() }
            .preferredColorScheme(.dark)
            .accessibilityHidden(true)
    }
}
