import SwiftUI

/// この iPhone を「パソコンの操作を承認する端末」として使う。
/// 署名は Secure Enclave の鍵で行い、使うたびに Face ID を求める（Rust 側）。
@MainActor
final class ApprovalModel: ObservableObject {
    enum State: Equatable {
        case unpaired
        /// Mac で確認されるのを待っている。`sas` は Mac の画面と見比べる 6 桁（再起動後は不明）。
        case pairing(sas: String?)
        case paired
    }

    @Published var state: State = .unpaired
    @Published var pending: [PendingApproval] = []
    @Published var message: String?
    @Published var busy = false
    /// 承認の画面を出しているか（どの画面のボタンからでも開ける）。
    @Published var sheet = false
    /// 承認・拒否を済ませた依頼。問い合わせの途中結果に古い一覧が混ざっても、再び出さない。
    private var handled = Set<String>()

    private let device: ApprovalDevice?
    private var poller: Task<Void, Never>?

    init() {
        let dir = VaultLocation.dataDirectory().appendingPathComponent("approval", isDirectory: true)
        device = try? ApprovalDevice(dataDir: dir.path)
        if device?.isPaired() == true { state = .pairing(sas: nil) } // 確認済みかは、問い合わせて決める
    }

    var available: Bool { device != nil }

    // MARK: 問い合わせ

    /// 前面にいる間だけ、Mac に問い合わせる（アプリを閉じている間の通知は未対応）。
    func start() {
        #if DEBUG
        if Preview.active { return }
        #endif
        guard poller == nil, device != nil else { return }
        poller = Task { [weak self] in
            while !Task.isCancelled {
                await self?.tick()
                try? await Task.sleep(nanoseconds: 1_500_000_000)
            }
        }
    }

    func stop() {
        poller?.cancel()
        poller = nil
    }

    private func text(_ error: Error) -> String? {
        switch error as? MobileError {
        case .Cancelled: return nil
        case .Failed(let message): return message
        default: return "操作に失敗しました。"
        }
    }

    private func tick() async {
        guard let device else { return }
        switch state {
        case .unpaired:
            return
        case .pairing(let sas):
            do {
                let phase = try await Task.detached { try device.pairingPhase() }.value
                switch phase {
                case .confirmed:
                    state = .paired
                    message = "パソコンとの登録が完了しました。"
                case .rejected:
                    state = .unpaired
                    message = "パソコンで登録が拒否されました。"
                case .unknown:
                    state = .unpaired
                    message = "このペアリングは期限切れです。もう一度やり直してください。"
                    await forgetDetached()
                case .waiting:
                    state = .pairing(sas: sas)
                }
            } catch {
                if let t = text(error) { message = t }
            }
        case .paired:
            do {
                let list = try await Task.detached { try device.pending() }.value
                let now = UInt64(Date().timeIntervalSince1970 * 1000)
                let live = list.filter { $0.expiresAtMs > now && !handled.contains($0.requestId) }
                if live.count > pending.count { UINotificationFeedbackGenerator().notificationOccurred(.warning) }
                pending = live
                if message?.hasPrefix("パソコンに接続") == true { message = nil }
            } catch {
                pending = []
                if let t = text(error) { message = t }
            }
        }
    }

    private func forgetDetached() async {
        guard let device else { return }
        await Task.detached { device.forget() }.value
    }

    // MARK: 操作

    func pair(code: String) {
        guard let device, !busy else { return }
        busy = true
        message = nil
        let name = UIDevice.current.name
        Task {
            defer { busy = false }
            do {
                let sas = try await Task.detached { try device.beginPairing(code: code, deviceName: name) }.value
                state = .pairing(sas: sas)
            } catch {
                message = text(error)
            }
        }
    }

    func approve(_ item: PendingApproval) {
        guard let device, !busy else { return }
        busy = true
        Task {
            defer { busy = false }
            do {
                try await Task.detached { try device.approve(requestId: item.requestId) }.value
                handled.insert(item.requestId)
                pending.removeAll { $0.requestId == item.requestId }
                UINotificationFeedbackGenerator().notificationOccurred(.success)
            } catch {
                message = text(error)
                await tick()
            }
        }
    }

    func deny(_ item: PendingApproval) {
        guard let device, !busy else { return }
        busy = true
        Task {
            defer { busy = false }
            do {
                try await Task.detached { try device.deny(requestId: item.requestId) }.value
                handled.insert(item.requestId)
                pending.removeAll { $0.requestId == item.requestId }
                UIImpactFeedbackGenerator(style: .light).impactOccurred()
            } catch {
                message = text(error)
            }
        }
    }

    func unpair() {
        Task {
            await forgetDetached()
            state = .unpaired
            pending = []
            message = nil
        }
    }
}

/// 承認の画面。Vault を解錠していなくても使える。
/// 依頼が届いていれば、先頭の 1 件を大きく出し（拒否・承認は下に固定）、その下に残りの依頼・状態・設定を並べる。
struct ApprovalSheet: View {
    @EnvironmentObject var approval: ApprovalModel
    @EnvironmentObject var shared: SharedModel
    @Environment(\.dismiss) private var dismiss
    @State private var scanning = false
    @State private var confirmUnpair = false

    private var proposing: Bool { if case .proposal = shared.stage { return true } else { return false } }
    private var nothingWaiting: Bool { approval.pending.isEmpty && shared.requests.isEmpty && !proposing }

    /// 大きく出す依頼（パソコンの承認を先に）。
    private var leadApproval: PendingApproval? { approval.pending.first }
    private var leadShared: DecryptRequest? { leadApproval == nil ? shared.requests.first : nil }
    private var hasLead: Bool { leadApproval != nil || leadShared != nil }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    // 1. 届いている依頼（いちばん上）
                    if let item = leadApproval {
                        ApprovalRequestCard(item: item, hero: true)
                    } else if let request = leadShared {
                        SharedRequestCard(request: request, hero: true)
                    }
                    if hasLead, approval.pending.count + shared.requests.count > 1 {
                        SectionLabel(text: "ほかの依頼", count: approval.pending.count + shared.requests.count - 1)
                            .frame(maxWidth: .infinity, alignment: .leading).padding(.horizontal, 4).padding(.top, 12)
                    }
                    ForEach(approval.pending.dropFirst(leadApproval == nil ? 0 : 1), id: \.requestId) { item in
                        ApprovalRequestCard(item: item, hero: false)
                    }
                    ForEach(shared.requests.dropFirst(leadShared == nil ? 0 : 1), id: \.id) { request in
                        SharedRequestCard(request: request, hero: false)
                    }
                    if proposing { SharedSections() }

                    // 2. いまの状態
                    switch approval.state {
                    case .unpaired: unpairedSection
                    case .pairing(let sas): pairingSection(sas)
                    case .paired:
                        if nothingWaiting {
                            hero(nil, "承認待ちはありません", "パソコンで操作すると、ここに依頼が届きます。")
                        }
                    }
                    if let message = approval.message {
                        NoticeRow(text: message)
                    }
                    if !proposing { SharedSections() }

                    // 3. 解除
                    if approval.state == .paired {
                        VaultSection(footer: "このスマートフォンは、パソコンの承認に使う端末として登録されています。") {
                            Button(role: .destructive) { confirmUnpair = true } label: {
                                Text("ペアリングを解除").font(.body.weight(.semibold)).foregroundStyle(Brand.danger)
                                    .frame(maxWidth: .infinity, minHeight: 50).contentShape(Rectangle())
                            }
                            .buttonStyle(.plain)
                        }
                    }
                }
                .padding(.horizontal, 20).padding(.bottom, 24)
            }
            .scrollBounceBehavior(.basedOnSize)
            .vaultBackground()
            .safeAreaInset(edge: .bottom) {
                if let item = leadApproval {
                    RequestActions(secondsLeft: nil, busy: approval.busy,
                                   deny: { approval.deny(item) }, approve: { approval.approve(item) })
                } else if let request = leadShared {
                    RequestActions(secondsLeft: request.secondsLeft, busy: shared.busy,
                                   deny: { shared.deny(request) }, approve: { shared.approve(request) })
                }
            }
            .animation(.snappy(duration: 0.25), value: approval.pending)
            .animation(.snappy(duration: 0.25), value: shared.requests)
            .animation(.snappy(duration: 0.25), value: approval.state)
            .navigationTitle(hasLead ? "" : "パソコンの承認")
            .navigationBarTitleDisplayMode(.inline)
            .toolbarBackground(.hidden, for: .navigationBar)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("閉じる") { dismiss() }.foregroundStyle(Brand.brandText) } }
            .fullScreenCover(isPresented: $scanning) {
                QRScannerView(
                    onScan: { approval.pair(code: $0); scanning = false },
                    cancel: { scanning = false },
                    accepts: { $0.trimmingCharacters(in: .whitespaces).hasPrefix("nhq1-") },
                    title: "パソコンの QR を読み取る",
                    hint: "パソコンの NoHack「設定 → スマートフォンによる承認」の QR を枠に入れてください",
                    wrongHint: "これは NoHack のペアリングの QR ではありません",
                    deniedHint: "設定アプリの NoHack でカメラを許可してください。"
                )
            }
            .confirmationDialog("このスマートフォンのペアリングを解除しますか？", isPresented: $confirmUnpair, titleVisibility: .visible) {
                Button("解除する", role: .destructive) { approval.unpair() }
            } message: {
                Text("パソコン側の登録は、パソコンの設定で失効してください。")
            }
        }
        .presentationBackground(Brand.bg)
    }

    /// 中央寄せの案内（未登録・空の状態）。光る輪の中に印かアイコン。
    private func hero(_ icon: String?, _ title: String, _ text: String) -> some View {
        VStack(spacing: 0) {
            VaultRing(size: 96, systemName: icon)
            Text(title).font(.title2.bold()).foregroundStyle(Brand.text).multilineTextAlignment(.center).padding(.top, 14)
            Text(text).font(.subheadline).foregroundStyle(Brand.muted).multilineTextAlignment(.center).padding(.top, 8)
                .fixedSize(horizontal: false, vertical: true)
        }
        .frame(maxWidth: .infinity).padding(.top, 4).padding(.bottom, 8)
        .accessibilityElement(children: .combine)
    }

    private var unpairedSection: some View {
        VStack(spacing: 20) {
            hero("laptopcomputer.and.iphone", "パソコンの操作を、ここで承認", "パソコンでパスワードを使うとき、この iPhone の Face ID で承認できます。")
            Button { scanning = true } label: { Label("パソコンの QR を読み取る", systemImage: "qrcode.viewfinder") }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(approval.busy || !approval.available)
        }
        .padding(.bottom, 8)
    }

    private func pairingSection(_ sas: String?) -> some View {
        VaultSection(header: "ペアリング") {
            VStack(alignment: .leading, spacing: 14) {
                if let sas {
                    Text("番号を見比べてください").font(.headline).foregroundStyle(Brand.text)
                    VStack(alignment: .leading, spacing: 8) {
                        StepRow(number: 1, text: "パソコンの画面の 6 桁と同じか確かめる")
                        StepRow(number: 2, text: "同じなら、パソコンで「登録する」を押す")
                    }
                    CodeDisplay(text: sas, size: 40).accessibilityLabel("確認の番号 \(sas)")
                }
                WaitingRow(text: "パソコンでの確認を待っています")
                Button { approval.unpair() } label: { Text("やめる") }
                    .buttonStyle(SecondaryButtonStyle(danger: true))
            }
            .padding(16)
        }
    }
}

// MARK: 依頼

/// パソコンから届いた承認の依頼（1 件）。
struct ApprovalRequestCard: View {
    @EnvironmentObject var approval: ApprovalModel
    let item: PendingApproval
    var hero = false

    /// AI エージェントの依頼か（パソコンが付けた説明の書き出しで見分ける。説明そのものは下に全文を出す）。
    private var fromAgent: Bool { item.op == "agent_fill" || item.summary.hasPrefix("AI エージェント") }
    private var site: String { URL(string: item.origin)?.host ?? item.origin }

    private var action: String {
        switch item.op {
        case "fill": return "入力しようとしています"
        case "agent_fill": return "ログインしようとしています"
        case "passkey_create": return "パスキーを作ろうとしています"
        case "passkey_get": return "パスキーでログインしようとしています"
        default: return "操作しようとしています"
        }
    }

    var body: some View {
        RequestCard(
            hero: hero, fromAgent: fromAgent, site: site, action: action,
            fallback: item.kind == "admin" ? "設定の変更" : "操作の承認",
            secondsLeft: nil, busy: approval.busy,
            deny: { approval.deny(item) }, approve: { approval.approve(item) }
        ) {
            if !item.origin.isEmpty { SiteRow(origin: item.origin) }
            RequestRow(label: "内容", icon: IconBox(systemName: "text.alignleft", tint: Brand.muted, background: Brand.surface3)) {
                Text(item.summary).font(.subheadline).foregroundStyle(Brand.text).fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

/// 依頼のカード。「だれが」「どのサイトに」「どの項目を」を上から順に読めるようにする。
/// `hero` のときは画面の主役として大きく出し、ボタンは画面の下（`RequestActions`）に置く。
struct RequestCard<Rows: View, Extra: View>: View {
    var hero: Bool
    let fromAgent: Bool
    let site: String
    let action: String
    let fallback: String
    let secondsLeft: UInt64?
    let busy: Bool
    let deny: () -> Void
    let approve: () -> Void
    @ViewBuilder var rows: Rows
    @ViewBuilder var extra: Extra

    private var headline: String { site.isEmpty ? fallback : "\(site) に\n\(action)" }
    @Environment(\.dynamicTypeSize) private var typeSize

    private var tag: some View {
        BrandTag(text: fromAgent ? "AI エージェントからの依頼" : "パソコンからの依頼",
                 systemName: fromAgent ? "sparkles" : "laptopcomputer")
    }

    private var card: some View {
        _VariadicView.Tree(DividedLayout()) { rows }
            .frame(maxWidth: .infinity, alignment: .leading)
            .vaultCard()
    }

    var body: some View {
        if hero {
            VStack(spacing: 0) {
                tag
                // 文字を大きくしているときは、輪を小さくして中身に場所を譲る。
                VaultRing(size: typeSize.isAccessibilitySize ? 64 : 104).padding(.top, 14)
                Text(headline).font(.title2.bold()).foregroundStyle(Brand.text)
                    .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true)
                    .padding(.top, 14)
                    .accessibilityAddTraits(.isHeader)
                Text("頼んだ覚えがなければ、拒否してください。").font(.subheadline).foregroundStyle(Brand.muted)
                    .multilineTextAlignment(.center).padding(.top, 8)
                card.padding(.top, 22)
                VStack(alignment: .leading, spacing: 10) { extra }
                    .frame(maxWidth: .infinity, alignment: .leading).padding(.top, 12)
            }
        } else {
            VStack(alignment: .leading, spacing: 14) {
                tag
                Text(headline).font(.title3.bold()).foregroundStyle(Brand.text).fixedSize(horizontal: false, vertical: true)
                card
                extra
                RequestActions(secondsLeft: secondsLeft, busy: busy, deny: deny, approve: approve, inline: true)
            }
            .padding(.top, 8)
        }
    }
}

extension RequestCard where Extra == EmptyView {
    init(hero: Bool, fromAgent: Bool, site: String, action: String, fallback: String, secondsLeft: UInt64?, busy: Bool,
         deny: @escaping () -> Void, approve: @escaping () -> Void, @ViewBuilder rows: () -> Rows) {
        self.init(hero: hero, fromAgent: fromAgent, site: site, action: action, fallback: fallback, secondsLeft: secondsLeft,
                  busy: busy, deny: deny, approve: approve, rows: rows, extra: { EmptyView() })
    }
}

/// カードの行のあいだに区切り線を入れる。
struct DividedLayout: _VariadicView_UnaryViewRoot {
    @ViewBuilder
    func body(children: _VariadicView.Children) -> some View {
        let last = children.last?.id
        VStack(spacing: 0) {
            ForEach(children) { child in
                child
                if child.id != last { Rectangle().fill(Color.white.opacity(0.06)).frame(height: 1) }
            }
        }
    }
}

/// 拒否・承認のボタン（拒否 : 承認 = 1 : 1.6）と、残り時間。
struct RequestActions: View {
    let secondsLeft: UInt64?
    let busy: Bool
    let deny: () -> Void
    let approve: () -> Void
    /// カードの中に置くとき（画面の下に固定しないとき）。
    var inline = false
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        VStack(spacing: 12) {
            if let secondsLeft {
                Label("あと \(secondsLeft) 秒で自動的に拒否", systemImage: "clock")
                    .labelStyle(ButtonLabelStyle())
                    .font(.footnote.weight(.medium).monospacedDigit())
                    .foregroundStyle(secondsLeft <= 10 ? Brand.danger : Brand.faint)
                    .multilineTextAlignment(.center)
            }
            let denyButton = Button(action: deny) { Text("拒否") }.buttonStyle(SecondaryButtonStyle())
            let approveButton = Button(action: approve) { Label("Face ID で承認", systemImage: "faceid") }.buttonStyle(PrimaryButtonStyle())
            Group {
                if typeSize.isAccessibilitySize {
                    // 文字を大きくしているときは、縦に並べる（承認を上に）。
                    VStack(spacing: 10) { approveButton; denyButton }
                } else {
                    RatioHStack(ratio: 1.6, spacing: 10) { denyButton; approveButton }
                }
            }
            .disabled(busy)
        }
        .padding(.horizontal, inline ? 0 : 20)
        .padding(.top, inline ? 0 : 12).padding(.bottom, inline ? 0 : 8)
        .background { if !inline { BottomFade() } }
    }
}

/// 依頼のカードの中の 1 行（ラベル｜アイコンの箱｜値）。
struct RequestRow<Icon: View, Content: View>: View {
    let label: String
    let icon: Icon
    @ViewBuilder var content: Content
    @Environment(\.dynamicTypeSize) private var typeSize

    var body: some View {
        Group {
            if typeSize.isAccessibilitySize {
                // 文字を大きくしているときは、ラベルを上に置く（横に並べるとラベルが折れる）。
                VStack(alignment: .leading, spacing: 6) {
                    Text(label).font(.footnote.weight(.semibold)).foregroundStyle(Brand.faint)
                    content.frame(maxWidth: .infinity, alignment: .leading)
                }
            } else {
                HStack(spacing: 12) {
                    Text(label).font(.footnote.weight(.semibold)).foregroundStyle(Brand.faint)
                        .lineLimit(1).minimumScaleFactor(0.8)
                        .frame(width: 48, alignment: .leading)
                    icon
                    content.frame(maxWidth: .infinity, alignment: .leading)
                }
            }
        }
        .padding(.horizontal, 16).padding(.vertical, 13)
        .accessibilityElement(children: .combine)
    }
}

/// 依頼のカードの「サイト」の行。https でなければ、注意の箱と一言を出す。
struct SiteRow: View {
    let origin: String
    private var secure: Bool { origin.lowercased().hasPrefix("https://") }

    var body: some View {
        RequestRow(label: "サイト", icon: secure
                   ? IconBox(systemName: "lock.fill")
                   : IconBox(systemName: "exclamationmark.triangle.fill", tint: Brand.warn, background: Brand.warnSoft)) {
            VStack(alignment: .leading, spacing: 2) {
                // ドメインは省略せず、全部見せる（見分けるための情報なので）。
                DomainText(origin: origin).fixedSize(horizontal: false, vertical: true)
                if !secure {
                    Text("通信が暗号化されていません").font(.caption.weight(.medium)).foregroundStyle(Brand.warn)
                }
            }
        }
    }
}

// MARK: 部品

/// 「暗い金庫」の区画（小さな見出し + カード + 補足）。
struct VaultSection<Content: View>: View {
    var header: String? = nil
    var footer: String? = nil
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            if let header { SectionLabel(text: header).padding(.horizontal, 4) }
            VStack(alignment: .leading, spacing: 0) { content }
                .frame(maxWidth: .infinity, alignment: .leading)
                .vaultCard()
            if let footer {
                Text(footer).font(.footnote).foregroundStyle(Brand.faint).padding(.horizontal, 4)
                    .fixedSize(horizontal: false, vertical: true)
            }
        }
    }
}

/// 見比べる番号・コードの大きな表示。
struct CodeDisplay: View {
    let text: String
    var size: CGFloat = 40

    var body: some View {
        Text(text).font(.system(size: size, weight: .bold, design: .monospaced)).tracking(2)
            .foregroundStyle(Brand.brandText)
            .lineLimit(1).minimumScaleFactor(0.5)
            .frame(maxWidth: .infinity).padding(.vertical, 18)
            .background(Brand.surface3, in: RoundedRectangle(cornerRadius: Brand.radius, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Brand.radius, style: .continuous).strokeBorder(Brand.brandLine))
    }
}

/// 手順の 1 行（番号つき）。
struct StepRow: View {
    let number: Int
    let text: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text("\(number)").font(.caption.bold().monospacedDigit())
                .foregroundStyle(Brand.brandText)
                .frame(width: 22, height: 22)
                .background(Brand.brandSoft, in: Circle())
            Text(text).font(.subheadline).foregroundStyle(Brand.text).fixedSize(horizontal: false, vertical: true)
        }
        .accessibilityElement(children: .combine)
    }
}

/// 「待っています」の 1 行。
struct WaitingRow: View {
    let text: String

    var body: some View {
        HStack(spacing: 8) {
            ProgressView().tint(Brand.brandText)
            Text(text).font(.footnote).foregroundStyle(Brand.muted)
        }
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
    }
}

/// 状況や失敗を知らせる 1 行。
struct NoticeRow: View {
    let text: String

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: "info.circle.fill").foregroundStyle(Brand.warn).accessibilityHidden(true)
            Text(text).font(.footnote).foregroundStyle(Brand.text).fixedSize(horizontal: false, vertical: true)
            Spacer(minLength: 0)
        }
        .padding(.horizontal, 14).padding(.vertical, 12)
        .background(Brand.warnSoft, in: RoundedRectangle(cornerRadius: Brand.radius, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: Brand.radius, style: .continuous).strokeBorder(Brand.warn.opacity(0.25)))
    }
}

/// 承認の画面を開くボタン。承認待ちがあれば、色と件数で知らせる。
struct ApprovalButton: View {
    @EnvironmentObject var approval: ApprovalModel
    @EnvironmentObject var shared: SharedModel
    /// ツールバーの外（解錠の画面の右上など）に置くとき。見た目は同じ四角いボタン。
    var floating = false

    private var count: Int { approval.pending.count + shared.requests.count }

    var body: some View {
        Button { approval.sheet = true } label: {
            Image(systemName: count == 0 ? "checkmark.shield" : "exclamationmark.shield.fill")
                .foregroundStyle(count == 0 ? Brand.brandText : Brand.warn)
        }
        .buttonStyle(IconButtonStyle())
        .overlay(alignment: .topTrailing) {
            if count > 0 {
                Text("\(count)").font(.caption2.bold().monospacedDigit()).foregroundStyle(.white)
                    .frame(minWidth: 18, minHeight: 18)
                    .background(Color(red: 0.86, green: 0.27, blue: 0.22), in: Capsule())
                    .offset(x: 5, y: -5)
                    .allowsHitTesting(false)
            }
        }
        .accessibilityLabel(count == 0 ? "パソコンの承認" : "パソコンの承認、\(count) 件の依頼")
    }
}
