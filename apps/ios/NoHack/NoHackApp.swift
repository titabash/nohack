import SwiftUI

@main
struct NoHackApp: App {
    @StateObject private var model = AppModel()
    @StateObject private var approval = ApprovalModel()
    @Environment(\.scenePhase) private var scenePhase

    init() {
        #if DEBUG
        if CommandLine.arguments.contains("-nohack-dumplog") { let dir = VaultLocation.dataDirectory(); let files = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []; let exists = (try? MobileVault(dataDir: dir.path).status().exists).map { String($0) } ?? "?"; print("AUTOFILLLOG-BEGIN\nvault dir=\(dir.lastPathComponent) exists=\(exists) files=\(files)\n" + AutofillLog.read() + "AUTOFILLLOG-END"); fflush(stdout) }
        // 検証用: 起動引数で、Mac のペアリングコードを渡す（シミュレーターにはカメラがない）。
        if CommandLine.arguments.contains("-nohack-p2p-direct") { setenv("NOHACK_P2P", "direct", 1) }
        if SelfTest.requested { DispatchQueue.global().async { SelfTest.run() } }
        #endif
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .environmentObject(approval)
                .task { approval.start() }
                #if DEBUG
                .task {
                    let args = CommandLine.arguments
                    if let i = args.firstIndex(of: "-nohack-pair-file"), i + 1 < args.count,
                       let code = try? String(contentsOfFile: args[i + 1], encoding: .utf8) {
                        approval.pair(code: code)
                    }
                }
                #endif
                .onChange(of: scenePhase) { phase in
                    // バックグラウンドに回ったら、すぐ施錠する。戻ってきたら解錠を求める。
                    switch phase {
                    case .background: model.lockNow(); approval.stop()
                    case .active: model.becameActive(); approval.start()
                    default: break
                    }
                }
        }
    }
}
