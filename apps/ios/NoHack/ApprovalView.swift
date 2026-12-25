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

    /// 新しいパソコンへの復旧（このスマートフォンが預かっている復旧の備えを送る）の段階。
    enum Restore: Equatable {
        case none
        /// 新しいパソコンに接続している。
        case joining
        /// パソコンの画面と見比べる 6 桁を出している。まだ何も送っていない。
        case confirm(sas: String)
        /// 本人確認を通して、送っている。
        case sending(sas: String)
        /// 送り終えた。パソコンでの復元を待っている。
        case waitingComputer
        case done
        /// 失敗。`message` はコアの知らせ（なければ決まった文を出す）。
        case failed(message: String?)

        /// パソコンに進み具合を尋ねる段階か。
        var polling: Bool {
            switch self {
            case .confirm, .waitingComputer: return true
            default: return false
            }
        }

        /// 進んでいる途中か（ふだんの問い合わせを止める）。
        var active: Bool {
            switch self {
            case .none, .done, .failed: return false
            default: return true
            }
        }
    }

    @Published var state: State = .unpaired
    @Published var restore: Restore = .none
    /// このスマートフォンが預かっている、パソコンの復旧の備え（まだ調べていなければ nil）。
    @Published var guardStatus: RecoveryGuardStatus?
    @Published var pending: [PendingApproval] = []
    @Published var message: String?
    @Published var busy = false
    /// 承認の画面を出しているか（どの画面のボタンからでも開ける）。
    @Published var sheet = false
    /// 承認・拒否を済ませた依頼。問い合わせの途中結果に古い一覧が混ざっても、再び出さない。
    private var handled = Set<String>()
    /// 問い合わせの失敗で出した知らせ。次に問い合わせが通ったら消す（言語によらず見分けるため、文言を覚えておく）。
    private var pollMessage: String?

    private let device: ApprovalDevice?
    private var poller: Task<Void, Never>?
    /// 復旧の備えの受け取り（預け入れ・バックアップ）を走らせているか。
    private var guardSyncing = false
    /// 次に復旧の備えを確かめる時刻。
    private var guardDue = Date.distantPast
    /// 復旧の備えを確かめる間隔（預け入れそのものは、承認の問い合わせのたびに見ている）。
    private static let guardEvery: TimeInterval = 20

    init() {
        let dir = VaultLocation.dataDirectory().appendingPathComponent("approval", isDirectory: true)
        device = try? ApprovalDevice(dataDir: dir.path)
        // 預かった復旧の備え（封印した断片・暗号化済みのバックアップ）も、端末のパスコードを入力するまで読めないファイルにする。
        try? FileManager.default.setAttributes([.protectionKey: FileProtectionType.complete], ofItemAtPath: dir.path)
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
        // 前面に来たら、復旧の備えをすぐ確かめる。
        guardDue = .distantPast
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
        default: return String(localized: "操作に失敗しました。")
        }
    }

    /// 復旧の備えを受け取る（預け入れ・置き場所の手入れ・バックアップ）。本人確認は求めない。
    /// バックアップは大きいことがあるので、承認の問い合わせとは別に走らせる。
    private func syncGuard(force: Bool = false) {
        guard let device, !guardSyncing, !restore.active, force || Date() >= guardDue else { return }
        guardSyncing = true
        guardDue = Date().addingTimeInterval(Self.guardEvery)
        let paired = state == .paired
        Task {
            let status = await Task.detached { () -> RecoveryGuardStatus in
                if paired { try? device.syncRecoveryGuard() }
                return device.recoveryGuardStatus()
            }.value
            guardStatus = status
            guardSyncing = false
        }
    }

    /// 新しいパソコンへの復旧の進み具合を確かめる。
    private func tickRestore() async {
        guard let device else { return }
        switch restore {
        case .confirm, .waitingComputer:
            guard let phase = try? await Task.detached(operation: { try device.restorePhase() }).value else { return }
            // 確かめている間に、利用者が進めた・やめた。
            guard restore.polling else { return }
            switch phase {
            case .done:
                restore = .done
                state = .paired
                pending = []
                message = nil
                UINotificationFeedbackGenerator().notificationOccurred(.success)
                syncGuard(force: true)
            case .failed: restore = .failed(message: nil)
            case .unknown: restore = .failed(message: String(localized: "この復旧は期限切れです。パソコンで、もう一度やり直してください。"))
            case .waiting, .sending, .received: break
            }
        default: break
        }
    }

    private func tick() async {
        guard let device else { return }
        if restore.active {
            await tickRestore()
            return
        }
        syncGuard()
        switch state {
        case .unpaired:
            return
        case .pairing(let sas):
            do {
                let phase = try await Task.detached { try device.pairingPhase() }.value
                switch phase {
                case .confirmed:
                    state = .paired
                    message = String(localized: "パソコンとの登録が完了しました。")
                    // 登録の直後に、パソコンが復旧の備えを預けてくる。
                    syncGuard(force: true)
                case .rejected:
                    state = .unpaired
                    message = String(localized: "パソコンで登録が拒否されました。")
                case .unknown:
                    state = .unpaired
                    message = String(localized: "このペアリングは期限切れです。もう一度やり直してください。")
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
                // 端末の時計がずれていても依頼が消えないように、期限は 2 分の余裕を見る（期限切れはパソコンが断る）。
                let now = UInt64(Date().timeIntervalSince1970 * 1000)
                let live = list.filter { $0.expiresAtMs &+ 120_000 > now && !handled.contains($0.requestId) }
                if live.count > pending.count { UINotificationFeedbackGenerator().notificationOccurred(.warning) }
                pending = live
                if let shown = pollMessage, message == shown { message = nil }
                pollMessage = nil
            } catch {
                pending = []
                if let t = text(error) { message = t; pollMessage = t }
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

    /// 読み取ったパソコンの QR を、種類で振り分ける（登録か、新しいパソコンへの復旧か）。
    func scanned(code: String) {
        switch scanKind(code: code) {
        case .restore: beginRestore(code: code)
        case .pairing, .unknown: pair(code: code)
        }
    }

    /// QR の代わりに、コピーしたコードでつなぐ。
    func paste() {
        let code = (UIPasteboard.general.string ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        if code.isEmpty {
            message = String(localized: "クリップボードに何もありません。")
        } else if scanKind(code: code) == .unknown {
            message = String(localized: "コピーされているのは、NoHack の連携用のコードではありません。パソコンで「コードをコピー」を押してください。")
        } else {
            scanned(code: code)
        }
    }

    // MARK: 新しいパソコンへの復旧

    func beginRestore(code: String) {
        guard let device, !busy, !restore.active else { return }
        busy = true
        message = nil
        restore = .joining
        let name = UIDevice.current.name
        Task {
            defer { busy = false }
            do {
                let sas = try await Task.detached { try device.beginRestore(code: code, deviceName: name) }.value
                restore = .confirm(sas: sas)
            } catch {
                restore = .failed(message: text(error))
            }
        }
    }

    /// 利用者が、番号がパソコンの画面と同じだと確かめた。本人確認（Face ID）はコアが求める。
    func confirmRestore() {
        guard let device, !busy, case .confirm(let sas) = restore else { return }
        busy = true
        restore = .sending(sas: sas)
        Task {
            defer { busy = false }
            do {
                try await Task.detached { try device.confirmRestore() }.value
                restore = .waitingComputer
            } catch {
                // 本人確認を取り消しただけなら、番号の確認に戻る。
                if case .Cancelled? = error as? MobileError { restore = .confirm(sas: sas) } else { restore = .failed(message: text(error)) }
            }
        }
    }

    /// 復旧をやめる・結果の表示を閉じる。
    func endRestore() {
        let wasActive = restore.active
        restore = .none
        guard let device, wasActive else { return }
        Task { await Task.detached { device.cancelRestore() }.value }
    }

    func approve(_ item: PendingApproval) {
        guard let device, !busy else { return }
        busy = true
        Task {
            defer { busy = false }
            do {
                // 承認は、画面に出した中身（H）に対してだけ。中身が変わっていたら、コアが断る。
                try await Task.detached { try device.approve(requestId: item.requestId, hash: item.hash) }.value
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
            syncGuard(force: true)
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
    /// 依頼の並びが変わった直後は false。ボタンを 1 秒だけ止める。
    @State private var settled = true
    @State private var settling: Task<Void, Never>?

    /// 出している依頼の並び。
    private var order: [String] { approval.pending.map(\.requestId) + shared.requests.map(\.id) }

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

                    // 2. いまの状態（新しいパソコンへの復旧の途中は、それだけを出す）
                    if approval.restore != .none {
                        RestoreSection()
                    } else {
                        switch approval.state {
                        case .unpaired: unpairedSection
                        case .pairing(let sas): pairingSection(sas)
                        case .paired:
                            if nothingWaiting {
                                hero(nil, "承認待ちはありません", "パソコンで操作すると、ここに依頼が届きます。")
                            }
                        }
                    }
                    if let message = approval.message {
                        NoticeRow(text: message)
                    }
                    if !proposing { SharedSections() }

                    // 3. パソコンの復旧の備え（預かっているもの）と、新しいパソコンへの復旧の入り口
                    if approval.restore == .none, approval.state == .paired || approval.guardStatus?.holding == true {
                        GuardSection { scanning = true }
                    }

                    // 4. 解除
                    if approval.state == .paired, approval.restore == .none {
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
            // 並びが変わった直後（別の依頼に入れ替わった・件数が変わった）は、ボタンを 1 秒だけ止める。
            // 押そうとした瞬間に、同じ場所のボタンが別の依頼のものに替わっても、押し間違えないようにする。
            .environment(\.requestsSettled, settled)
            .onChange(of: order) { _, _ in
                settling?.cancel()
                settled = false
                settling = Task {
                    try? await Task.sleep(nanoseconds: 1_000_000_000)
                    if !Task.isCancelled { settled = true }
                }
            }
            .animation(.snappy(duration: 0.25), value: approval.pending)
            .animation(.snappy(duration: 0.25), value: shared.requests)
            .animation(.snappy(duration: 0.25), value: approval.state)
            .navigationTitle(hasLead ? "" : "パソコンの承認")
            .navigationBarTitleDisplayMode(.inline)
            .toolbarBackground(.hidden, for: .navigationBar)
            .toolbar { ToolbarItem(placement: .confirmationAction) { CloseButton(bare: true) { dismiss() } } }
            .fullScreenCover(isPresented: $scanning) {
                QRScannerView(
                    // 登録の QR と、「スマートフォンから復旧」の QR のどちらも読める。種類はコアが見分ける。
                    onScan: { approval.scanned(code: $0); scanning = false },
                    cancel: { scanning = false },
                    // 版の違う QR（nhq1- など）もここでは通す。共通コアが「両方のアプリを更新する」案内を返す。
                    accepts: { scanKind(code: $0) != .unknown },
                    title: "パソコンの QR を読み取る",
                    hint: "パソコンの NoHack に出ている QR（端末の登録、または登録した端末から復旧）を枠に入れてください",
                    wrongHint: "これは NoHack のパソコンの QR ではありません",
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
    private func hero(_ icon: String?, _ title: LocalizedStringKey, _ text: LocalizedStringKey) -> some View {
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
            hero("laptopcomputer.and.iphone", "パソコンの操作を、ここで承認", "パソコンでパスワードを使うとき、この端末の生体認証で承認できます。")
            Button { scanning = true } label: { Label("パソコンの QR を読み取る", systemImage: "qrcode.viewfinder") }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(approval.busy || !approval.available)
            Button { approval.paste() } label: { Label("コードを貼り付ける", systemImage: "doc.on.clipboard") }
                .buttonStyle(SecondaryButtonStyle())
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

// MARK: パソコンの復旧

/// このスマートフォンが預かっている、パソコンの復旧の備え。新しいパソコンへの復旧の入り口も、ここに置く。
/// 利用者が保存するもの・書き写すものはない。
struct GuardSection: View {
    @EnvironmentObject var approval: ApprovalModel
    let scan: () -> Void

    /// いまのパソコンの分を預かっているか（登録していないときは、預かっているものがあれば真）。
    private var holding: Bool {
        guard let status = approval.guardStatus, status.holding else { return false }
        return status.currentComputer || approval.state != .paired
    }

    private var detail: String {
        guard let status = approval.guardStatus, holding else {
            return String(localized: "パソコンで NoHack を開いている間に、自動で受け取ります。")
        }
        var parts = [status.place == "cloud"
            ? String(localized: "保存先: iCloud キーチェーン（機種変更しても引き継がれます）")
            : String(localized: "保存先: この iPhone の中")]
        if status.updatedAtMs > 0 {
            let date = Date(timeIntervalSince1970: TimeInterval(status.updatedAtMs) / 1000)
            parts.append(String(localized: "最後の更新: \(date.formatted(date: .abbreviated, time: .shortened))"))
        }
        if !status.backup { parts.append(String(localized: "Vault のバックアップは、まだ受け取っていません。")) }
        return parts.joined(separator: "\n")
    }

    var body: some View {
        VaultSection(header: "パソコンの復旧の備え", footer: "パソコンを失ったときは、新しいパソコンの NoHack で「登録した端末から復旧」を選び、出てきた QR を読み取るか、コードを貼り付けます。") {
            HStack(alignment: .top, spacing: 12) {
                IconBox(systemName: holding ? "checkmark.shield.fill" : "hourglass",
                        tint: holding ? Brand.brandText : Brand.muted, background: holding ? Brand.brandSoft : Brand.surface3, size: 32)
                VStack(alignment: .leading, spacing: 3) {
                    Text(holding ? "このスマートフォンが、パソコンの復旧の備えを預かっています" : "まだ受け取っていません")
                        .font(.subheadline.weight(.semibold)).foregroundStyle(Brand.text).fixedSize(horizontal: false, vertical: true)
                    Text(verbatim: detail).font(.footnote).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 0)
            }
            .padding(16)
            .accessibilityElement(children: .combine)
            Rectangle().fill(Color.white.opacity(0.06)).frame(height: 1)
            Button(action: scan) {
                Label("新しいパソコンに復旧する", systemImage: "qrcode.viewfinder").font(.body.weight(.semibold))
                    .foregroundStyle(Brand.brandText).frame(maxWidth: .infinity, minHeight: 50).contentShape(Rectangle())
            }
            .buttonStyle(.plain).disabled(approval.busy || !approval.available)
            Rectangle().fill(Color.white.opacity(0.06)).frame(height: 1)
            Button { approval.paste() } label: {
                Label("コードを貼り付けて復旧する", systemImage: "doc.on.clipboard").font(.body.weight(.semibold))
                    .foregroundStyle(Brand.brandText).frame(maxWidth: .infinity, minHeight: 50).contentShape(Rectangle())
            }
            .buttonStyle(.plain).disabled(approval.busy || !approval.available)
        }
    }
}

/// 新しいパソコンへの復旧。番号を見比べ、本人確認をして、預かっている復旧の備えを送る。
struct RestoreSection: View {
    @EnvironmentObject var approval: ApprovalModel

    var body: some View {
        VaultSection(header: "パソコンを復旧") {
            VStack(alignment: .leading, spacing: 14) {
                switch approval.restore {
                case .none: EmptyView()
                case .joining:
                    WaitingRow(text: "パソコンに接続しています")
                case .confirm(let sas), .sending(let sas):
                    Text("パソコンの画面と同じ番号ですか？").font(.headline).foregroundStyle(Brand.text)
                    CodeDisplay(text: sas, size: 40).accessibilityLabel("確認の番号 \(sas)")
                    Text("同じ番号のときだけ進めてください。このスマートフォンが預かっている復旧の備えを、このパソコンへ送ります。")
                        .font(.footnote).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
                    if !approval.restore.polling {
                        WaitingRow(text: "パソコンへ送っています")
                    } else {
                        Button { approval.confirmRestore() } label: { Label("同じです。復旧する", systemImage: "faceid") }
                            .buttonStyle(PrimaryButtonStyle()).disabled(approval.busy)
                        Button { approval.endRestore() } label: { Text("ちがう・やめる") }
                            .buttonStyle(SecondaryButtonStyle(danger: true)).disabled(approval.busy)
                    }
                case .waitingComputer:
                    Text("パソコンに届きました").font(.headline).foregroundStyle(Brand.text)
                    StepRow(number: 1, text: "パソコンの画面で、番号が同じことを確かめて「復元する」を押す")
                    StepRow(number: 2, text: "復元が終わるまで、この画面を開いたままにする")
                    WaitingRow(text: "パソコンでの復元を待っています")
                    Button { approval.endRestore() } label: { Text("やめる") }
                        .buttonStyle(SecondaryButtonStyle(danger: true))
                case .done:
                    result("checkmark.circle.fill", Brand.brandText, "パソコンを復旧しました",
                           String(localized: "このスマートフォンは、新しいパソコンに登録されました。これまでどおり、ここで承認できます。"))
                case .failed(let message):
                    result("exclamationmark.triangle.fill", Brand.warn, "復旧できませんでした",
                           message ?? String(localized: "パソコンで、もう一度「登録した端末から復旧」を始めて、QR を読み取るかコードを貼り付け直してください。"))
                }
            }
            .padding(16)
        }
    }

    private func result(_ icon: String, _ tint: Color, _ title: LocalizedStringKey, _ text: String) -> some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack(alignment: .firstTextBaseline, spacing: 10) {
                Image(systemName: icon).foregroundStyle(tint).accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 4) {
                    Text(title).font(.headline).foregroundStyle(Brand.text)
                    Text(verbatim: text).font(.footnote).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
                }
            }
            Button { approval.endRestore() } label: { Text("閉じる") }.buttonStyle(SecondaryButtonStyle())
        }
    }
}

// MARK: 依頼

/// 依頼の並びが落ち着いているか（変わった直後は false で、拒否・承認のボタンを止める）。
private struct RequestsSettledKey: EnvironmentKey {
    static let defaultValue = true
}

extension EnvironmentValues {
    var requestsSettled: Bool {
        get { self[RequestsSettledKey.self] }
        set { self[RequestsSettledKey.self] = newValue }
    }
}

/// パソコンから届いた承認の依頼（1 件）。
struct ApprovalRequestCard: View {
    @EnvironmentObject var approval: ApprovalModel
    let item: PendingApproval
    var hero = false

    /// AI エージェントの依頼か（エージェントが名乗った名前があるか、AI の入力の依頼か）。
    private var fromAgent: Bool { item.op == "agent_fill" || item.op == "agent_signup" || item.op.hasPrefix("agent_2fa") || !item.agent.isEmpty }
    /// 見出しは登録ドメインだけ（全体はカードの「サイト」に出す）。
    private var site: String { siteName(url: item.origin) }

    /// 見出し（「github.com に / ログインしようとしています」）。サイトが分からなければ、操作の種類だけ。
    private var headline: String {
        guard !site.isEmpty else {
            return item.kind == "admin" ? String(localized: "設定の変更") : String(localized: "操作の承認")
        }
        switch item.op {
        case "fill": return String(localized: "\(site) に\n入力しようとしています")
        case "agent_fill": return String(localized: "\(site) に\nログインしようとしています")
        case "agent_signup": return String(localized: "\(site) に\nアカウントを作ろうとしています")
        case "agent_2fa", "agent_2fa_replace": return String(localized: "\(site) の\n2 段階認証を登録しようとしています")
        case "passkey_create": return String(localized: "\(site) に\nパスキーを作ろうとしています")
        case "passkey_get": return String(localized: "\(site) に\nパスキーでログインしようとしています")
        default: return String(localized: "\(site) に\n操作しようとしています")
        }
    }

    var body: some View {
        RequestCard(
            hero: hero, fromAgent: fromAgent, headline: headline,
            purpose: fromAgent ? item.purpose : "",
            secondsLeft: nil, busy: approval.busy,
            deny: { approval.deny(item) }, approve: { approval.approve(item) }
        ) {
            if !item.origin.isEmpty { SiteRow(origin: item.origin) }
            RequestRow(label: "内容", icon: IconBox(systemName: "text.alignleft", tint: Brand.muted, background: Brand.surface3)) {
                Text(item.summary).font(.subheadline).foregroundStyle(Brand.text).fixedSize(horizontal: false, vertical: true)
            }
            if !item.agent.isEmpty {
                RequestRow(label: "依頼元", icon: IconBox(systemName: "sparkles", tint: Brand.muted, background: Brand.surface3)) {
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: item.agent).font(.subheadline.weight(.semibold)).foregroundStyle(Brand.text).lineLimit(2)
                        Text("AI が名乗った名前").font(.footnote).foregroundStyle(Brand.muted)
                    }
                }
            }
        }
    }
}

/// 依頼のカード。「だれが」「どのサイトに」「どの項目を」を上から順に読めるようにする。
/// `hero` のときは画面の主役として大きく出し、ボタンは画面の下（`RequestActions`）に置く。
struct RequestCard<Rows: View, Extra: View>: View {
    var hero: Bool
    let fromAgent: Bool
    let headline: String
    /// AI エージェントが申告した作業の説明。空なら出さない。
    let purpose: String
    let secondsLeft: UInt64?
    let busy: Bool
    let deny: () -> Void
    let approve: () -> Void
    @ViewBuilder var rows: Rows
    @ViewBuilder var extra: Extra

    @Environment(\.dynamicTypeSize) private var typeSize

    private var tag: some View {
        BrandTag(text: fromAgent ? "AI エージェントからの依頼" : "パソコンからの依頼",
                 systemName: fromAgent ? "sparkles" : "laptopcomputer")
    }

    /// AI の説明（引用の箱）。カードの上に置く。
    @ViewBuilder
    private var note: some View {
        if !purpose.isEmpty { PurposeNote(text: purpose) }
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
                note.padding(.top, 22)
                card.padding(.top, purpose.isEmpty ? 22 : 12)
                VStack(alignment: .leading, spacing: 10) { extra }
                    .frame(maxWidth: .infinity, alignment: .leading).padding(.top, 12)
            }
        } else {
            VStack(alignment: .leading, spacing: 14) {
                tag
                Text(headline).font(.title3.bold()).foregroundStyle(Brand.text).fixedSize(horizontal: false, vertical: true)
                note
                card
                extra
                RequestActions(secondsLeft: secondsLeft, busy: busy, deny: deny, approve: approve, inline: true)
            }
            .padding(.top, 8)
        }
    }
}

extension RequestCard where Extra == EmptyView {
    init(hero: Bool, fromAgent: Bool, headline: String, purpose: String, secondsLeft: UInt64?, busy: Bool,
         deny: @escaping () -> Void, approve: @escaping () -> Void, @ViewBuilder rows: () -> Rows) {
        self.init(hero: hero, fromAgent: fromAgent, headline: headline, purpose: purpose, secondsLeft: secondsLeft,
                  busy: busy, deny: deny, approve: approve, rows: rows, extra: { EmptyView() })
    }
}

/// AI エージェントが申告した作業の説明。引用の箱で出し、AI の申告であることを右上に添える。
/// 文はパソコンの申告で、確かめる手段はない（コアで制御文字などを除き、長さを詰めてある）。
struct PurposeNote: View {
    let text: String

    private var caption: some View {
        Label("AI の説明", systemImage: "sparkles")
            .labelStyle(NoteLabelStyle())
            .font(.caption.weight(.semibold)).foregroundStyle(Brand.brandText)
    }

    private var reported: some View {
        Text("AI の申告です").font(.caption).foregroundStyle(Brand.faint)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            // 横に並ばないとき（文字を大きくしているときなど）は、「AI の申告です」を下に回す。
            ViewThatFits(in: .horizontal) {
                HStack(alignment: .firstTextBaseline, spacing: 8) {
                    caption.fixedSize()
                    Spacer(minLength: 8)
                    reported.fixedSize()
                }
                VStack(alignment: .leading, spacing: 2) { caption; reported }
            }
            Text(verbatim: text).font(.subheadline).foregroundStyle(Brand.text)
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
        }
        .padding(.horizontal, 14).padding(.vertical, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Brand.brand.opacity(0.06), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(Brand.brand.opacity(0.18), lineWidth: 1))
        .accessibilityElement(children: .combine)
    }
}

/// 小さな見出しの、アイコンと文字の間を詰めた並べ方。
private struct NoteLabelStyle: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 5) { configuration.icon.accessibilityHidden(true); configuration.title }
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
    @Environment(\.requestsSettled) private var settled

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
            .disabled(busy || !settled)
        }
        .padding(.horizontal, inline ? 0 : 20)
        .padding(.top, inline ? 0 : 12).padding(.bottom, inline ? 0 : 8)
        .background { if !inline { BottomFade() } }
    }
}

/// 依頼のカードの中の 1 行（ラベル｜アイコンの箱｜値）。
struct RequestRow<Icon: View, Content: View>: View {
    let label: LocalizedStringKey
    let icon: Icon
    @ViewBuilder var content: Content

    var body: some View {
        // 見出し語は値の上に小さく置く。値（長いドメインなど）に横幅をすべて使わせるため。
        HStack(alignment: .top, spacing: 12) {
            icon.padding(.top, 2)
            VStack(alignment: .leading, spacing: 1) {
                Text(label).font(.caption.weight(.semibold)).foregroundStyle(Brand.faint)
                content.frame(maxWidth: .infinity, alignment: .leading)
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
    var header: LocalizedStringKey? = nil
    var footer: LocalizedStringKey? = nil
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
    let text: LocalizedStringKey

    var body: some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Text(number, format: .number).font(.caption.bold().monospacedDigit())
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
    let text: LocalizedStringKey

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
                Text(count, format: .number).font(.caption2.bold().monospacedDigit()).foregroundStyle(.white)
                    .frame(minWidth: 18, minHeight: 18)
                    .background(Color(red: 0.86, green: 0.27, blue: 0.22), in: Capsule())
                    .offset(x: 5, y: -5)
                    .allowsHitTesting(false)
            }
        }
        .accessibilityLabel(count == 0 ? "パソコンの承認" : "パソコンの承認、\(count) 件の依頼")
    }
}
