import SwiftUI

@main
struct NoHackApp: App {
    @StateObject private var model = AppModel()
    @Environment(\.scenePhase) private var scenePhase

    init() {
        #if DEBUG
        if CommandLine.arguments.contains("-nohack-dumplog") { let dir = VaultLocation.dataDirectory(); let files = (try? FileManager.default.contentsOfDirectory(atPath: dir.path)) ?? []; let exists = (try? MobileVault(dataDir: dir.path).status().exists).map { String($0) } ?? "?"; print("AUTOFILLLOG-BEGIN\nvault dir=\(dir.lastPathComponent) exists=\(exists) files=\(files)\n" + AutofillLog.read() + "AUTOFILLLOG-END"); fflush(stdout) }
        if SelfTest.requested { DispatchQueue.global().async { SelfTest.run() } }
        #endif
    }

    var body: some Scene {
        WindowGroup {
            RootView()
                .environmentObject(model)
                .onChange(of: scenePhase) { phase in
                    // バックグラウンドに回ったら、すぐ施錠する。戻ってきたら解錠を求める。
                    switch phase {
                    case .background: model.lockNow()
                    case .active: model.becameActive()
                    default: break
                    }
                }
        }
    }
}
