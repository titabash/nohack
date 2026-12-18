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
        case .Locked: return String(localized: "ロックを解除してください。")
        case .Failed(let message): return message
        default: return String(localized: "操作に失敗しました。")
        }
    }

    /// 通信を伴う処理を、画面のスレッドの外で実行する。
    private func run(feedback: (() -> Void)? = nil, _ work: @escaping @Sendable (SharedDevice) throws -> Void) {
        guard let device, !busy else { return }
        busy = true
        Task {
            do {
                try await Task.detached { try work(device) }.value
                message = nil
                feedback?()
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
        #if DEBUG
        if Preview.active { return }
        #endif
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
        // 新しい依頼が届いたら、振動で知らせる（パソコンの承認と同じ）。
        if pending.count > requests.count { UINotificationFeedbackGenerator().notificationOccurred(.warning) }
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
        run(feedback: { UINotificationFeedbackGenerator().notificationOccurred(.success) }) { try $0.approve(id: id) }
    }

    func deny(_ request: DecryptRequest) {
        let id = request.id
        run(feedback: { UIImpactFeedbackGenerator(style: .light).impactOccurred() }) { $0.deny(id: id) }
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


/// パソコンから届いた「項目を開く」依頼（1 件）。承認の画面のいちばん上に並べる。
struct SharedRequestCard: View {
    @EnvironmentObject var shared: SharedModel
    let request: DecryptRequest
    var hero = false

    /// サイトへのログイン・パスキーの依頼か（見出しにサイトを出す）。
    private var forSite: Bool { ["agent_fill", "passkey_get", "passkey_create"].contains(request.kind) }
    /// AI エージェントの依頼か（ログイン・パスキーの依頼か、エージェントが名乗った名前があるか）。
    private var fromAgent: Bool { forSite || !request.agent.isEmpty }
    /// 見出しは登録ドメインだけ（全体はカードの「サイト」に出す）。
    private var site: String { siteName(url: request.origin) }

    /// 見出し（「github.com に / ログインしようとしています」）。サイトが分からなければ、操作の種類だけ。
    private var headline: String {
        guard forSite, !site.isEmpty else {
            switch request.kind {
            case "agent_fill": return String(localized: "ログイン")
            case "passkey_get": return String(localized: "パスキーでログイン")
            case "passkey_create": return String(localized: "パスキーを作成")
            default: return String(localized: "項目を開く")
            }
        }
        switch request.kind {
        case "agent_fill": return String(localized: "\(site) に\nログインしようとしています")
        case "passkey_get": return String(localized: "\(site) に\nパスキーでログインしようとしています")
        default: return String(localized: "\(site) に\nパスキーを作ろうとしています")
        }
    }

    /// AI の説明。AI エージェント（名乗った名前がある）の依頼のときだけ出す。
    private var purpose: String { fromAgent ? request.purpose : "" }

    var body: some View {
        RequestCard(
            hero: hero, fromAgent: fromAgent, headline: headline, purpose: purpose,
            secondsLeft: request.secondsLeft, busy: shared.busy,
            deny: { shared.deny(request) }, approve: { shared.approve(request) },
            rows: {
                if !request.origin.isEmpty { SiteRow(origin: request.origin) }
                if request.title.isEmpty {
                    RequestRow(label: "項目", icon: IconBox(systemName: "lock.fill", tint: Brand.muted, background: Brand.surface3)) {
                        Text("ロック解除後に表示されます").font(.subheadline).foregroundStyle(Brand.muted)
                    }
                } else {
                    RequestRow(label: "項目", icon: ItemMark(title: request.title, brand: BrandLookup.icon(for: request.url.isEmpty ? request.origin : request.url), size: 30)) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(request.title).font(.subheadline.weight(.semibold)).foregroundStyle(Brand.text).lineLimit(2)
                            if !request.username.isEmpty {
                                Text(request.username).font(.footnote).foregroundStyle(Brand.muted).lineLimit(1).truncationMode(.middle)
                            }
                        }
                    }
                }
                if !request.agent.isEmpty {
                    RequestRow(label: "依頼元", icon: IconBox(systemName: "sparkles", tint: Brand.muted, background: Brand.surface3)) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(request.agent).font(.subheadline.weight(.semibold)).foregroundStyle(Brand.text).lineLimit(2)
                            Text("AI が名乗った名前").font(.footnote).foregroundStyle(Brand.muted)
                        }
                    }
                }
            },
            extra: {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    Image(systemName: "checkmark.shield").font(.caption.weight(.semibold)).foregroundStyle(Brand.brandText)
                        .accessibilityHidden(true)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("承認すると、この項目 1 つだけがパソコンで開きます。")
                        if !request.agent.isEmpty || !request.origin.isEmpty {
                            Text("サイトと依頼元は、パソコンからの申告です。")
                        }
                    }
                }
                .font(.caption).foregroundStyle(Brand.faint).fixedSize(horizontal: false, vertical: true)
                .padding(.horizontal, 4)
                if request.title.isEmpty && !shared.unlocked {
                    Button { shared.unlock() } label: { Label("ロックを解除して項目名を見る", systemImage: "faceid") }
                        .buttonStyle(SecondaryButtonStyle())
                        .disabled(shared.busy)
                }
            }
        )
    }
}

/// 承認の画面の中の、「パソコンと鍵を分けて持つ」の設定と状態。
struct SharedSections: View {
    @EnvironmentObject var shared: SharedModel
    @State private var copied = false

    private let title: LocalizedStringKey = "パソコンと鍵を分けて持つ"

    var body: some View {
        switch shared.stage {
        case .off: offSection
        case .code(let code): codeSection(code)
        case .proposal(let fingerprint, let devices): proposalSection(fingerprint, devices)
        case .waitingKeys: waitingSection
        case .ready: readySection
        }
        if let message = shared.message {
            NoticeRow(text: message)
        }
    }

    private func point(_ icon: String, _ text: LocalizedStringKey) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: icon).font(.footnote.weight(.semibold)).foregroundStyle(Brand.brandText).frame(width: 20)
                .accessibilityHidden(true)
            Text(text).font(.subheadline).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
        }
    }

    private var offSection: some View {
        VaultSection(header: title) {
            VStack(alignment: .leading, spacing: 14) {
                VStack(alignment: .leading, spacing: 10) {
                    point("lock.fill", "パスワードは、パソコンとこの iPhone がそろったときだけ開きます。")
                    point("sparkles", "AI エージェントのログインも、離れた場所から Face ID で承認できます。")
                }
                Button { shared.begin() } label: { Text(shared.busy ? "準備しています…" : "設定を始める") }
                    .buttonStyle(SecondaryButtonStyle())
                    .disabled(shared.busy || !shared.available)
            }
            .padding(16)
        }
    }

    private func codeSection(_ code: String) -> some View {
        VaultSection(header: title, footer: "コードに秘密は含まれません。") {
            VStack(spacing: 16) {
                VStack(alignment: .leading, spacing: 8) {
                    StepRow(number: 1, text: "パソコンの NoHack で「スマートフォンの確認で使う」を選ぶ")
                    StepRow(number: 2, text: "この iPhone のコードを入力する")
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                if code.isEmpty {
                    ProgressView().tint(Brand.brandText).frame(width: 200, height: 200)
                } else if let image = qrImage(code) {
                    // QR は読み取れるよう、白地のまま。
                    Image(uiImage: image).interpolation(.none).resizable().scaledToFit().frame(width: 200, height: 200)
                        .padding(12).background(Color.white, in: RoundedRectangle(cornerRadius: Brand.radius, style: .continuous))
                        .accessibilityLabel("この iPhone のコードの QR")
                }
                Button {
                    UIPasteboard.general.string = code
                    UINotificationFeedbackGenerator().notificationOccurred(.success)
                    copied = true
                    Task { try? await Task.sleep(nanoseconds: 2_000_000_000); copied = false }
                } label: { Label(copied ? "コピーしました" : "コードをコピー", systemImage: copied ? "checkmark" : "doc.on.doc") }
                    .buttonStyle(SecondaryButtonStyle())
                    .disabled(code.isEmpty)
                WaitingRow(text: "パソコンからの提案を待っています")
            }
            .padding(16)
        }
    }

    private func proposalSection(_ fingerprint: String, _ devices: UInt32) -> some View {
        VaultSection(header: title) {
            VStack(alignment: .leading, spacing: 14) {
                Text("確認コードを見比べてください").font(.headline).foregroundStyle(Brand.text)
                Text("パソコンの画面と同じなら、承認します。").font(.subheadline).foregroundStyle(Brand.muted)
                CodeDisplay(text: fingerprint, size: 32).accessibilityLabel("確認コード \(fingerprint)")
                Label("\(devices) 台の端末で鍵を分けます", systemImage: "key.horizontal")
                    .labelStyle(ButtonLabelStyle()).font(.footnote).foregroundStyle(Brand.muted)
                    .frame(maxWidth: .infinity)
                RequestActionsPlain(busy: shared.busy, deny: { shared.reject() }, approve: { shared.accept() })
            }
            .padding(16)
        }
    }

    private var waitingSection: some View {
        VaultSection(header: title) {
            WaitingRow(text: "パソコンで鍵の作成を進めてください").padding(.vertical, 18)
        }
    }

    private var readySection: some View {
        VaultSection(header: title, footer: "依頼を受け取れるのは、このアプリを開いている間だけです。") {
            HStack(spacing: 12) {
                IconBox(systemName: "key.horizontal.fill", size: 34)
                VStack(alignment: .leading, spacing: 2) {
                    Text("パソコンと鍵を分けて持っています").font(.subheadline.weight(.semibold)).foregroundStyle(Brand.text)
                    Text(shared.unlocked ? "共有している項目: \(shared.itemCount) 件" : "依頼が届くと、ここに表示されます。")
                        .font(.footnote).foregroundStyle(Brand.muted)
                }
                Spacer(minLength: 0)
            }
            .padding(16)
            .accessibilityElement(children: .combine)
        }
    }
}

/// 構成の提案の拒否・承認（Face ID は使わないので、文字だけ）。
private struct RequestActionsPlain: View {
    let busy: Bool
    let deny: () -> Void
    let approve: () -> Void
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        let denyButton = Button(action: deny) { Text("拒否") }.buttonStyle(SecondaryButtonStyle())
        let approveButton = Button(action: approve) { Text("承認") }.buttonStyle(PrimaryButtonStyle())
        Group {
            if typeSize.isAccessibilitySize {
                VStack(spacing: 10) { approveButton; denyButton }
            } else {
                RatioHStack(ratio: 1.6, spacing: 10) { denyButton; approveButton }
            }
        }
        .disabled(busy)
    }
}
