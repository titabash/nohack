import AuthenticationServices
import SwiftUI

/// ほかのパスワードマネージャーから、ファイルを使わずに直接受け取る（iOS 26 以降の Credential Exchange）。
///
/// 前のアプリで「ほかのアプリに書き出す」→ NoHack を選ぶと、OS が NoHack を開いて受け取りの合図
/// （`ASCredentialExchangeActivity`）を渡す。合図には使い捨ての受け取り番号だけが入っていて、中身は
/// 受け取りの画面で `ASCredentialImportManager` から取り出す。取り出した中身はメモリーの中だけで扱い、
/// ファイル・ログ・設定には書かない。
@MainActor
final class TransferInbox: ObservableObject {
    /// 受け取り待ちのもの。
    enum Incoming: Equatable {
        /// OS から渡された受け取り番号。
        case token(UUID)
        #if DEBUG
        /// 確認用: 見本の CXF のファイル（`importCredentials` の結果の代わり。あとの処理は本物と同じ）。
        case sample(String)
        #endif
    }

    /// 受け取り待ち。Vault を作る・解錠するまで残し、移行の画面が引き取る。
    @Published var pending: Incoming?

    /// OS からの合図を受ける。番号が読めなければ、移行の画面で知らせる。
    func receive(_ activity: NSUserActivity) {
        guard #available(iOS 26.0, *) else { return }
        let value = activity.userInfo?[ASCredentialImportToken]
        if let token = value as? UUID {
            pending = .token(token)
        } else if let text = value as? String, let token = UUID(uuidString: text) {
            pending = .token(token)
        } else if let text = value as? NSString, let token = UUID(uuidString: text as String) {
            pending = .token(token)
        } else {
            // 番号が無い合図。受け取りの画面で「受け取れませんでした」を出す。
            pending = .token(Self.unusable)
        }
    }

    /// 使えない合図の印（受け取りを試みずに、知らせだけ出す）。
    nonisolated static let unusable = UUID(uuid: (0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0))

    /// 受け取り番号から中身を取り出し、CXF の JSON（コアが読む形）にする。
    /// 返す `Data` は、呼んだ側がコアに渡したあと 0 で塗りつぶす。
    @available(iOS 26.0, *)
    nonisolated static func fetch(_ incoming: Incoming) async throws -> Data {
        let exported: ASExportedCredentialData
        switch incoming {
        case .token(let token):
            guard token != unusable else { throw Unusable() }
            exported = try await ASCredentialImportManager().importCredentials(token: token)
        #if DEBUG
        case .sample(let path):
            var raw = try Data(contentsOf: URL(fileURLWithPath: path))
            defer { raw.resetBytes(in: 0..<raw.count) }
            let decoder = JSONDecoder()
            decoder.dateDecodingStrategy = .secondsSince1970
            exported = try decoder.decode(ASExportedCredentialData.self, from: raw)
        #endif
        }
        return try encode(exported)
    }

    /// 取り出した中身を JSON にする。日時は CXF の決まりどおり 1970 年からの秒（既定の 2001 年からではない）。
    @available(iOS 26.0, *)
    nonisolated static func encode(_ exported: ASExportedCredentialData) throws -> Data {
        let encoder = JSONEncoder()
        encoder.dateEncodingStrategy = .secondsSince1970
        return try encoder.encode(exported)
    }

    struct Unusable: Error {}
}

/// OS からの受け取りの合図を、受け取り待ちに入れる（iOS 26 以降だけ）。
struct CredentialExchangeReceiver: ViewModifier {
    let inbox: TransferInbox

    func body(content: Content) -> some View {
        if #available(iOS 26.0, *) {
            content.onContinueUserActivity(ASCredentialExchangeActivity) { activity in inbox.receive(activity) }
        } else {
            content
        }
    }
}

/// Vault を作る前・解錠する前に、受け取り待ちがあることを知らせる帯。作る・解錠すると、続けて受け取る。
struct TransferWaitingBanner: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var inbox: TransferInbox

    var body: some View {
        if inbox.pending != nil, model.screen == .setup || model.screen == .locked || model.screen == .recover {
            HStack(alignment: .top, spacing: 12) {
                IconBox(systemName: "arrow.down.doc", size: 32)
                VStack(alignment: .leading, spacing: 2) {
                    Text("ほかのアプリから受け取るデータがあります").font(.subheadline.weight(.semibold)).foregroundStyle(Brand.text)
                    Text(model.screen == .setup
                         ? LocalizedStringKey("先に Vault を作ってください。作ると、続けて受け取ります。")
                         : LocalizedStringKey("ロックを解除すると、続けて受け取ります。"))
                        .font(.footnote).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                Button { inbox.pending = nil } label: {
                    Image(systemName: "xmark").font(.footnote.weight(.semibold))
                        .frame(width: 44, height: 44).contentShape(Rectangle())
                }
                .foregroundStyle(Brand.muted).accessibilityLabel("受け取りをやめる")
                .padding(.vertical, -12).padding(.trailing, -10)
            }
            .padding(.horizontal, 14).padding(.vertical, 12)
            .vaultCard(radius: Brand.radius)
            // 右上の承認ボタンの下に置く。
            .padding(.horizontal, 16).padding(.top, 56)
        }
    }
}
