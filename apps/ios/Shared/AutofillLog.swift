import Foundation

/// 自動入力の拡張の動きを、共有フォルダーのファイルに残す（デバッグ用。パスワードなどは書かない）。
enum AutofillLog {
    private static var url: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: VaultLocation.appGroup)?
            .appendingPathComponent("autofill.log")
    }

    static func write(_ line: String) {
        #if DEBUG
        guard let url else { return }
        let text = "\(ISO8601DateFormatter().string(from: Date())) \(line)\n"
        if let handle = try? FileHandle(forWritingTo: url) {
            handle.seekToEndOfFile(); handle.write(Data(text.utf8)); try? handle.close()
        } else {
            try? text.write(to: url, atomically: true, encoding: .utf8)
        }
        #endif
    }

    static func read() -> String {
        guard let url, let text = try? String(contentsOf: url, encoding: .utf8) else { return "(ログなし)" }
        return text
    }
}
