import SwiftUI

/// この iPhone を「Mac の操作を承認する端末」として使う。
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
struct ApprovalSheet: View {
    @EnvironmentObject var approval: ApprovalModel
    @Environment(\.dismiss) private var dismiss
    @State private var scanning = false
    @State private var confirmUnpair = false

    var body: some View {
        NavigationStack {
            List {
                switch approval.state {
                case .unpaired: unpairedSection
                case .pairing(let sas): pairingSection(sas)
                case .paired: pairedSection
                }
                if let message = approval.message {
                    Section { Text(message).font(.footnote).foregroundStyle(.secondary) }
                }
                SharedSections()
            }
            .navigationTitle("パソコンの承認")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .confirmationAction) { Button("閉じる") { dismiss() } } }
            .fullScreenCover(isPresented: $scanning) {
                QRScannerView(
                    onScan: { approval.pair(code: $0); scanning = false },
                    cancel: { scanning = false },
                    accepts: { $0.trimmingCharacters(in: .whitespaces).hasPrefix("nhq1-") },
                    title: "パソコンの QR を読み取る",
                    hint: "パソコンの NoHack「設定 → スマートフォンによる承認」の QR を枠に入れてください",
                    wrongHint: "これは NoHack のペアリングの QR ではありません"
                )
            }
            .confirmationDialog("この iPhone のペアリングを解除しますか？", isPresented: $confirmUnpair, titleVisibility: .visible) {
                Button("解除する", role: .destructive) { approval.unpair() }
            } message: {
                Text("パソコン側の登録は、パソコンの設定で失効してください。")
            }
        }
    }

    /// 中央寄せの案内（未登録・待ち・空の状態）。
    private func hero(_ icon: String, tint: Color = .primary, _ title: String, _ text: String) -> some View {
        VStack(spacing: 0) {
            IconBadge(systemName: icon, tint: tint, size: 76)
            Text(title).font(.title3.bold()).multilineTextAlignment(.center).padding(.top, 18)
            Text(text).font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center).padding(.top, 6)
        }
        .frame(maxWidth: .infinity).padding(.vertical, 20)
    }

    private var unpairedSection: some View {
        Section {
            hero("laptopcomputer.and.iphone", "パソコンの操作を、この iPhone で承認", "パソコンの NoHack でのブラウザ拡張への入力などを、Face ID で承認できます。")
                .listRowBackground(Color.clear)
            Button { scanning = true } label: { Label("パソコンの QR を読み取る", systemImage: "qrcode.viewfinder") }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(approval.busy || !approval.available)
                .listRowBackground(Color.clear).listRowInsets(EdgeInsets())
        }
        .listRowSeparator(.hidden)
    }

    private func pairingSection(_ sas: String?) -> some View {
        Section {
            VStack(spacing: 14) {
                if let sas {
                    Text("パソコンの画面の 6 桁と同じか確かめてください。同じなら、パソコンで「登録する」を押します。")
                        .font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center)
                    Text(sas).font(.system(size: 44, weight: .bold, design: .monospaced)).tracking(4)
                        .frame(maxWidth: .infinity).padding(.vertical, 18)
                        .background(Color(uiColor: .tertiarySystemFill), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                }
                HStack(spacing: 8) { ProgressView(); Text("パソコンでの確認を待っています").font(.footnote).foregroundStyle(.secondary) }
            }
            .frame(maxWidth: .infinity).padding(.vertical, 8)
            Button("やめる", role: .destructive) { approval.unpair() }.frame(maxWidth: .infinity)
        }
    }

    @ViewBuilder
    private var pairedSection: some View {
        if approval.pending.isEmpty {
            Section {
                hero("checkmark.shield.fill", tint: Brand.accent, "承認待ちはありません", "パソコンで操作すると、ここに依頼が届きます。")
                    .listRowBackground(Color.clear)
            }
        } else {
            ForEach(approval.pending, id: \.requestId) { item in
                Section {
                    VStack(alignment: .leading, spacing: 16) {
                        HStack(alignment: .top, spacing: 12) {
                            Image(systemName: "laptopcomputer").font(.system(size: 18, weight: .medium)).foregroundStyle(Brand.accent)
                                .frame(width: 40, height: 40)
                                .background(Brand.accent.opacity(0.14), in: RoundedRectangle(cornerRadius: 11, style: .continuous))
                            VStack(alignment: .leading, spacing: 3) {
                                Text(item.summary).font(.headline)
                                if !item.origin.isEmpty && !item.summary.contains(item.origin) {
                                    Text(item.origin).font(.system(.footnote, design: .monospaced)).foregroundStyle(.secondary).lineLimit(2)
                                }
                            }
                        }
                        // List の行の中では、ボタンの種類を指定しないと行全体が押される（拒否も承認も同時に動く）。
                        HStack(spacing: 10) {
                            Button { approval.deny(item) } label: { Text("拒否") }
                                .buttonStyle(SecondaryButtonStyle(danger: true))
                            Button { approval.approve(item) } label: { Label("承認", systemImage: "faceid") }
                                .buttonStyle(PrimaryButtonStyle())
                        }
                        .disabled(approval.busy)
                    }
                    .padding(.vertical, 6)
                }
            }
        }
        Section {
            Button("ペアリングを解除", role: .destructive) { confirmUnpair = true }.frame(maxWidth: .infinity)
        } footer: {
            Text("この iPhone は、パソコンの承認に使う端末として登録されています。")
        }
    }
}

/// 承認の画面を開くボタン。承認待ちがあれば、色と件数で知らせる。
struct ApprovalButton: View {
    @EnvironmentObject var approval: ApprovalModel
    @EnvironmentObject var shared: SharedModel

    private var count: Int { approval.pending.count + shared.requests.count }

    var body: some View {
        Button { approval.sheet = true } label: {
            Image(systemName: count == 0 ? "checkmark.shield" : "exclamationmark.shield.fill")
                .foregroundStyle(count == 0 ? Color.accentColor : Color.orange)
        }
        .accessibilityLabel("パソコンの承認")
        .overlay(alignment: .topTrailing) {
            if count > 0 {
                Text("\(count)").font(.caption2.bold()).padding(3)
                    .background(Color.red, in: Circle()).foregroundStyle(.white).offset(x: 8, y: -8)
            }
        }
    }
}
