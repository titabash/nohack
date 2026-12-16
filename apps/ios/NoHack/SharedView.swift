import CoreImage.CIFilterBuiltins
import SwiftUI

/// この iPhone を、パソコンと鍵を分けて持つ「確認する端末」として使う。
/// 鍵の持ち分は本人確認つきの鍵で封印してあり、依頼を認めるたびに Face ID を求める（Rust 側）。
@MainActor
final class SharedModel: ObservableObject {
    enum Stage: Equatable {
        case off
        /// パソコンにコードを渡して、構成の提案を待っている。
        case code(String)
        /// パソコンから構成が届いた。確認コードを見比べる。
        case proposal(fingerprint: String, devices: UInt32)
        /// 承認済み。パソコンが鍵を作るのを待っている。
        case waitingKeys
        case ready
    }

    @Published var stage: Stage = .off
    @Published var requests: [DecryptRequest] = []
    @Published var unlocked = false
    @Published var itemCount = 0
    @Published var message: String?
    @Published var busy = false

    private let device: SharedDevice?
    private var poller: Task<Void, Never>?
    private var direct: Bool { ProcessInfo.processInfo.environment["NOHACK_P2P"] == "direct" || getenv("NOHACK_P2P").map { String(cString: $0) } == "direct" }

    init() {
        let dir = VaultLocation.dataDirectory().appendingPathComponent("shared", isDirectory: true)
        device = try? SharedDevice(dataDir: dir.path)
    }

    var available: Bool { device != nil }

    private func text(_ error: Error) -> String? {
        switch error as? MobileError {
        case .Cancelled: return nil
        case .Locked: return "ロックを解除してください。"
        case .Failed(let message): return message
        default: return "操作に失敗しました。"
        }
    }

    /// 通信を伴う処理を、画面のスレッドの外で実行する。
    private func run(_ work: @escaping @Sendable (SharedDevice) throws -> Void) {
        guard let device, !busy else { return }
        busy = true
        Task {
            do {
                try await Task.detached { try work(device) }.value
                message = nil
            } catch {
                message = text(error)
            }
            busy = false
            await refresh()
        }
    }

    // MARK: 問い合わせ

    /// 前面にいる間だけ、依頼を受け取れる（アプリを閉じている間の通知は未対応）。
    func start() {
        guard poller == nil, let device else { return }
        let direct = self.direct
        poller = Task { [weak self] in
            // 前に始めていれば、続きから。
            _ = await Task.detached { if device.exists() { try? device.start(directOnly: direct) } }.value
            while !Task.isCancelled {
                await self?.refresh()
                try? await Task.sleep(nanoseconds: 1_000_000_000)
            }
        }
    }

    func stop() {
        poller?.cancel()
        poller = nil
        lock()
    }

    private func refresh() async {
        guard let device else { return }
        let snapshot = await Task.detached { () -> (SharedStatus, SharedProposal?, String?, [DecryptRequest], Int) in
            let status = device.status()
            guard status.started else { return (status, nil, nil, [], 0) }
            _ = device.tick()
            let count = (try? device.list().count) ?? 0
            return (status, device.proposal(), try? device.pairingCode(), device.pending(), count)
        }.value
        let (status, proposal, code, pending, count) = snapshot
        unlocked = status.unlocked
        itemCount = count
        requests = pending
        if !status.started {
            stage = .off
        } else if status.ready {
            stage = .ready
        } else if let proposal {
            stage = .proposal(fingerprint: proposal.fingerprint, devices: proposal.devices)
        } else if status.approved {
            stage = .waitingKeys
        } else {
            stage = .code(code ?? "")
        }
    }

    // MARK: 操作

    func begin() {
        let direct = self.direct
        run { try $0.start(directOnly: direct) }
    }

    func accept() { run { try $0.acceptProposal() } }
    func reject() { run { $0.rejectProposal() } }
    func unlock() { run { try $0.unlock() } }
    func lock() { device?.lock(); unlocked = false }

    func approve(_ request: DecryptRequest) {
        let id = request.id
        run { try $0.approve(id: id) }
    }

    func deny(_ request: DecryptRequest) {
        let id = request.id
        run { $0.deny(id: id) }
    }
}

private func qrImage(_ text: String) -> UIImage? {
    let filter = CIFilter.qrCodeGenerator()
    filter.message = Data(text.utf8)
    filter.correctionLevel = "L"
    guard let output = filter.outputImage?.transformed(by: CGAffineTransform(scaleX: 6, y: 6)),
          let image = CIContext().createCGImage(output, from: output.extent) else { return nil }
    return UIImage(cgImage: image)
}

/// 承認の画面の中の、「パソコンと鍵を分けて持つ」の部分。
struct SharedSections: View {
    @EnvironmentObject var shared: SharedModel
    @State private var copied = false

    var body: some View {
        switch shared.stage {
        case .off: offSection
        case .code(let code): codeSection(code)
        case .proposal(let fingerprint, let devices): proposalSection(fingerprint, devices)
        case .waitingKeys: waitingSection
        case .ready: readySection
        }
        if let message = shared.message {
            Section { Text(message).font(.footnote).foregroundStyle(.secondary) }
        }
    }

    private var offSection: some View {
        Section {
            VStack(alignment: .leading, spacing: 6) {
                Label("パソコンと鍵を分けて持つ", systemImage: "key.horizontal").font(.headline)
                Text("パスワードは、パソコンとこの iPhone の両方がそろったときだけ開きます。パソコンの前にいなくても、AI エージェントのログインをこの iPhone の Face ID で許可できます。")
                    .font(.subheadline).foregroundStyle(.secondary)
            }
            .padding(.vertical, 4)
            Button { shared.begin() } label: { Text("この iPhone のコードを作る") }
                .buttonStyle(SecondaryButtonStyle())
                .disabled(shared.busy || !shared.available)
                .listRowBackground(Color.clear).listRowInsets(EdgeInsets())
        }
        .listRowSeparator(.hidden)
    }

    private func codeSection(_ code: String) -> some View {
        Section {
            VStack(spacing: 14) {
                Text("パソコンの NoHack で「スマートフォンの確認で使う」を選び、このコードを入力してください。")
                    .font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center)
                if let image = qrImage(code) {
                    Image(uiImage: image).interpolation(.none).resizable().scaledToFit().frame(width: 200, height: 200)
                        .padding(10).background(Color.white, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                        .accessibilityLabel("この iPhone のコードの QR")
                }
                Button {
                    UIPasteboard.general.string = code
                    copied = true
                } label: { Label(copied ? "コピーしました" : "コードをコピー", systemImage: copied ? "checkmark" : "doc.on.doc") }
                    .buttonStyle(SecondaryButtonStyle())
                HStack(spacing: 8) { ProgressView(); Text("パソコンからの提案を待っています").font(.footnote).foregroundStyle(.secondary) }
            }
            .frame(maxWidth: .infinity).padding(.vertical, 8)
        } header: {
            Text("パソコンと鍵を分けて持つ")
        } footer: {
            Text("コードに秘密は含まれません。")
        }
    }

    private func proposalSection(_ fingerprint: String, _ devices: UInt32) -> some View {
        Section {
            VStack(spacing: 14) {
                Text("パソコンの画面の確認コードと同じか確かめてください。同じなら承認します。")
                    .font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center)
                Text(fingerprint).font(.system(size: 30, weight: .bold, design: .monospaced))
                    .frame(maxWidth: .infinity).padding(.vertical, 18)
                    .background(Color(uiColor: .tertiarySystemFill), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                Text("\(devices) 台の端末で鍵を分けます").font(.footnote).foregroundStyle(.secondary)
                HStack(spacing: 10) {
                    Button { shared.reject() } label: { Text("拒否") }.buttonStyle(SecondaryButtonStyle(danger: true))
                    Button { shared.accept() } label: { Text("承認") }.buttonStyle(PrimaryButtonStyle())
                }
                .disabled(shared.busy)
            }
            .frame(maxWidth: .infinity).padding(.vertical, 8)
        } header: {
            Text("パソコンと鍵を分けて持つ")
        }
    }

    private var waitingSection: some View {
        Section {
            HStack(spacing: 10) { ProgressView(); Text("パソコンで鍵の作成を進めてください").font(.subheadline).foregroundStyle(.secondary) }
                .frame(maxWidth: .infinity).padding(.vertical, 12)
        } header: {
            Text("パソコンと鍵を分けて持つ")
        }
    }

    private func headline(_ request: DecryptRequest) -> String {
        let site = URL(string: request.origin)?.host ?? request.origin
        switch request.kind {
        case "agent_fill": return "AI エージェントが \(site) へのログインを求めています"
        case "passkey_get": return "AI エージェントが \(site) へのパスキーでのログインを求めています"
        case "passkey_create": return "AI エージェントが \(site) にパスキーを作ろうとしています"
        default: return "パソコンがこの項目を開こうとしています"
        }
    }

    @ViewBuilder
    private var readySection: some View {
        ForEach(shared.requests, id: \.id) { request in
            Section {
                VStack(alignment: .leading, spacing: 14) {
                    Text(headline(request)).font(.headline)
                    HStack(spacing: 12) {
                        LetterAvatar(title: request.title.isEmpty ? "?" : request.title)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(request.title.isEmpty ? "項目名はロック解除後に表示されます" : request.title).font(.subheadline.weight(.semibold))
                            if !request.username.isEmpty { Text(request.username).font(.footnote).foregroundStyle(.secondary) }
                        }
                    }
                    if !request.agent.isEmpty || !request.origin.isEmpty {
                        VStack(alignment: .leading, spacing: 3) {
                            if !request.origin.isEmpty {
                                Text(request.origin).font(.system(.footnote, design: .monospaced)).lineLimit(2)
                            }
                            if !request.agent.isEmpty {
                                Text("依頼元（名乗り）: \(request.agent)").font(.footnote).foregroundStyle(.secondary)
                            }
                            Text("サイトと依頼元は、パソコンからの申告です。").font(.caption).foregroundStyle(.secondary)
                        }
                    }
                    if request.title.isEmpty && !shared.unlocked {
                        Button { shared.unlock() } label: { Label("ロックを解除して項目名を見る", systemImage: "faceid") }
                            .buttonStyle(SecondaryButtonStyle())
                    }
                    HStack(spacing: 10) {
                        Button { shared.deny(request) } label: { Text("拒否") }.buttonStyle(SecondaryButtonStyle(danger: true))
                        Button { shared.approve(request) } label: { Label("許可", systemImage: "faceid") }.buttonStyle(PrimaryButtonStyle())
                    }
                    .disabled(shared.busy)
                }
                .padding(.vertical, 6)
            } footer: {
                Text("あと \(request.secondsLeft) 秒で取り下げられます。許可すると、この項目 1 つだけがパソコンで開きます。")
            }
        }
        Section {
            HStack(spacing: 12) {
                Image(systemName: "key.horizontal.fill").foregroundStyle(Brand.accent)
                VStack(alignment: .leading, spacing: 2) {
                    Text("パソコンと鍵を分けて持っています").font(.subheadline.weight(.semibold))
                    Text(shared.unlocked ? "共有している項目: \(shared.itemCount) 件" : "依頼が届くと、ここに表示されます。")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 4)
        } footer: {
            Text("依頼を受け取れるのは、このアプリを開いている間だけです。")
        }
    }
}
