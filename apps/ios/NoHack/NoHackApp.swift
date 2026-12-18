import SwiftUI

@main
struct NoHackApp: App {
    @StateObject private var model = AppModel()
    @StateObject private var approval = ApprovalModel()
    @StateObject private var shared = SharedModel()
    @Environment(\.scenePhase) private var scenePhase

    init() {
        // コアの知らせ（失敗の文など）を、画面と同じ言語にする。
        setLanguage(tag: AppLanguage.tag)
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
                .task { approval.start(); shared.start() }
                #if DEBUG
                .task {
                    Preview.apply(model: model, approval: approval, shared: shared)
                    let args = CommandLine.arguments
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
