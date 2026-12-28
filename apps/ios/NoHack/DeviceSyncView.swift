import SwiftUI
import UIKit

/// 端末間の同期（どの端末でも単独で開ける方式）の画面。
/// 新しい端末を加える（この iPhone のコードを見せる）・加わる（相手のコードを読む）・外す。

/// この iPhone の呼び名。iOS は利用者が付けた名前を渡さないので、機種の名前になることがある。
@MainActor var thisDeviceName: String { UIDevice.current.name }

/// 相手に読み取ってもらう QR コード。升目はコア（Rust）が作る。
struct QRCodeView: View {
    let text: String

    var body: some View {
        if let qr = qrModules(text: text) {
            Canvas { context, size in
                let count = Int(qr.size)
                let step = (size.width / CGFloat(count + 8)).rounded(.down)
                let inset = (size.width - step * CGFloat(count)) / 2
                var path = Path()
                for (i, dark) in qr.dark.enumerated() where dark {
                    path.addRect(CGRect(x: inset + CGFloat(i % count) * step, y: inset + CGFloat(i / count) * step, width: step, height: step))
                }
                context.fill(path, with: .color(.black))
            }
            .aspectRatio(1, contentMode: .fit)
            .background(.white, in: RoundedRectangle(cornerRadius: Brand.radius, style: .continuous))
            .frame(maxWidth: 260).frame(maxWidth: .infinity)
            .accessibilityLabel("別の端末で読み取る QR コード")
        }
    }
}

/// 同期の設定。一覧のいちばん下から開く。
struct DeviceSyncView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var code: String?
    @State private var removing: SyncPeer?
    @State private var confirmReset = false
    @State private var confirmStartOver = false

    private var sync: SyncState { model.sync }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    if let message = model.error { NoticeRow(text: message) }
                    switch sync.state {
                    case "removed": removed
                    case "forked": forked
                    default:
                        if let code { invite(code) } else { devices }
                    }
                }
                .padding(20)
            }
            .vaultBackground()
            .navigationTitle("端末間の同期")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("閉じる") { close() }.foregroundStyle(Brand.brandText) } }
        }
        .preferredColorScheme(.dark)
        .interactiveDismissDisabled(code != nil)
        .task {
            #if DEBUG
            if Preview.name == "sync-invite" || Preview.name == "sync-check" { code = "nhd1-PREVIEW-0123456789abcdef0123456789abcdef" }
            #endif
            while !Task.isCancelled {
                model.refreshSync()
                try? await Task.sleep(nanoseconds: 700_000_000)
            }
        }
        .onDisappear { if code != nil { model.cancelInvite() } }
        .confirmationDialog("この端末を外しますか？", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }), titleVisibility: .visible, presenting: removing) { peer in
            Button("外して鍵を作り直す", role: .destructive) { Task { await model.removeDevice(peer.id) } }
        } message: { _ in
            Text("鍵を全て作り直すので、外した端末にはこれからの変更が届きません。外した端末に既にある項目は消せません。失くした端末なら、大切なパスワードも変更してください。")
        }
        .confirmationDialog("この iPhone の内容を正しいものとして、作り直しますか？", isPresented: $confirmReset, titleVisibility: .visible) {
            Button("作り直す", role: .destructive) { Task { await model.resetSync() } }
        } message: { Text("ほかの端末は、加え直してください。") }
        .confirmationDialog("最初の画面からやり直しますか？", isPresented: $confirmStartOver, titleVisibility: .visible) {
            Button("やり直す", role: .destructive) { Task { if await model.startOverSync() { dismiss() } } }
        } message: { Text("今の Vault は消さずに、別のファイルとして残します。") }
    }

    private func close() {
        if code != nil { model.cancelInvite(); code = nil }
        dismiss()
    }

    @ViewBuilder
    private var devices: some View {
        VaultSection(footer: "項目は暗号化したまま、端末どうしで直接やり取りします。どの端末も単独で開けます。") {
            if sync.peers.isEmpty {
                Text("まだ、この iPhone だけです。").font(.subheadline).foregroundStyle(Brand.muted).padding(16)
            }
            ForEach(sync.peers, id: \.id) { peer in
                HStack(spacing: 12) {
                    IconBox(systemName: "laptopcomputer.and.iphone", size: 32)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(verbatim: peer.name).font(.subheadline.weight(.semibold)).foregroundStyle(Brand.text).lineLimit(2)
                        if let at = peer.syncedAt {
                            Text("最後の同期: \(Date(timeIntervalSince1970: TimeInterval(at)).formatted(date: .abbreviated, time: .shortened))")
                                .font(.footnote).foregroundStyle(Brand.muted)
                        } else {
                            Text("まだ同期していません").font(.footnote).foregroundStyle(Brand.muted)
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    Button("外す") { removing = peer }.font(.subheadline.weight(.semibold)).foregroundStyle(Brand.danger)
                        .frame(minWidth: 44, minHeight: 44).disabled(model.busy)
                }
                .padding(.horizontal, 16).padding(.vertical, 8)
            }
        }
        Button { Task { code = await model.startInvite() } } label: { Label("端末を加える", systemImage: "plus") }
            .buttonStyle(PrimaryButtonStyle()).disabled(model.busy)
    }

    @ViewBuilder
    private func invite(_ code: String) -> some View {
        switch sync.invite?.state {
        case "check":
            VStack(alignment: .leading, spacing: 14) {
                Text("「\(sync.invite?.name ?? "")」の画面と同じ番号ですか？").font(.headline).foregroundStyle(Brand.text)
                CodeDisplay(text: sync.invite?.code ?? "")
                Text("同じ番号のときだけ進めてください。相手の端末で、全ての項目を開けるようになります。").font(.footnote).foregroundStyle(Brand.muted)
                    .fixedSize(horizontal: false, vertical: true)
                Button { Task { await model.confirmInvite(sync.invite?.code ?? "") } } label: { Label("同じです。鍵を渡す", systemImage: "faceid") }
                    .buttonStyle(PrimaryButtonStyle()).disabled(model.busy)
                Button { model.cancelInvite(); self.code = nil } label: { Text("ちがう・やめる") }.buttonStyle(SecondaryButtonStyle(danger: true)).disabled(model.busy)
            }
        case "confirmed":
            WaitingRow(text: "相手の端末での確認を待っています")
        case "joined":
            VStack(spacing: 14) {
                VaultRing(size: 88, systemName: "checkmark")
                Text("「\(sync.invite?.name ?? "")」を加えました").font(.headline).foregroundStyle(Brand.text).multilineTextAlignment(.center)
                Button { model.cancelInvite(); self.code = nil } label: { Text("完了") }.buttonStyle(PrimaryButtonStyle())
            }
        default:
            VStack(alignment: .leading, spacing: 14) {
                QRCodeView(text: code)
                StepRow(number: 1, text: "加える端末で NoHack を開き、「使っている端末とつなぐ」を選ぶ")
                StepRow(number: 2, text: "この QR を読み取る（パソコンでは、コードを貼り付ける）")
                Button { model.copy(code, label: String(localized: "コード"), clearAfter: 120) } label: { Label("コードをコピー", systemImage: "doc.on.doc") }
                    .buttonStyle(SecondaryButtonStyle())
                ShareLink(item: code) { Label("コードを送る", systemImage: "square.and.arrow.up") }.buttonStyle(SecondaryButtonStyle())
                Text("コードだけでは加われません。次の画面で、両方に出る番号を見比べます。").font(.footnote).foregroundStyle(Brand.faint)
                    .fixedSize(horizontal: false, vertical: true)
                WaitingRow(text: "相手の端末を待っています")
            }
        }
    }

    private var removed: some View {
        VStack(alignment: .leading, spacing: 14) {
            NoticeRow(text: String(localized: "この iPhone は、ほかの端末から外されました。これからの変更は届きません。"))
            Button { confirmStartOver = true } label: { Text("最初の画面からやり直す") }.buttonStyle(SecondaryButtonStyle(danger: true)).disabled(model.busy)
        }
    }

    private var forked: some View {
        VStack(alignment: .leading, spacing: 14) {
            NoticeRow(text: String(localized: "端末の一覧が 2 通りに分かれたため、同期を止めました。身に覚えのない端末が加えられたおそれがあります。"))
            Button { confirmReset = true } label: { Text("この iPhone を正しいものとして作り直す") }.buttonStyle(PrimaryButtonStyle()).disabled(model.busy)
            Button { confirmStartOver = true } label: { Text("最初の画面からやり直す") }.buttonStyle(SecondaryButtonStyle(danger: true)).disabled(model.busy)
        }
    }
}

/// 新しい iPhone の側: 使っている端末の QR を読み、番号を見比べて加わる。
struct JoinDeviceView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    @State private var scanning = false
    @State var join: SyncJoin?

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 14) {
                    if let message = model.error { NoticeRow(text: message) }
                    if let join {
                        Text("「\(join.name)」の画面と同じ番号ですか？").font(.headline).foregroundStyle(Brand.text)
                        CodeDisplay(text: join.code)
                        Text("同じ番号なら、両方の端末で進めてください。").font(.footnote).foregroundStyle(Brand.muted)
                        if model.busy { WaitingRow(text: "相手の端末での確認を待っています") }
                        Button { Task { if await model.finishJoin() { dismiss() } else { self.join = nil } } } label: { Label("同じです。つなぐ", systemImage: "faceid") }
                            .buttonStyle(PrimaryButtonStyle()).disabled(model.busy)
                        Button { model.cancelJoin(); self.join = nil } label: { Text("ちがう・やめる") }.buttonStyle(SecondaryButtonStyle(danger: true)).disabled(model.busy)
                    } else {
                        Text("使っている端末のパスワードとパスキーを、この iPhone でも開けるようにします。").font(.subheadline).foregroundStyle(Brand.muted)
                            .fixedSize(horizontal: false, vertical: true)
                        StepRow(number: 1, text: "使っている端末で NoHack を開き、「端末間の同期」から「端末を加える」を選ぶ")
                        StepRow(number: 2, text: "出てきた QR を、この iPhone で読み取る")
                        if model.busy { WaitingRow(text: "相手の端末に接続しています") }
                        Button { scanning = true } label: { Label("QR コードを読み取る", systemImage: "qrcode.viewfinder") }.buttonStyle(PrimaryButtonStyle()).disabled(model.busy)
                        PasteButton(payloadType: String.self) { texts in
                            if let text = texts.first { Task { @MainActor in start(text) } }
                        }
                        .tint(Brand.surface3).frame(maxWidth: .infinity).disabled(model.busy)
                    }
                }
                .padding(20)
            }
            .vaultBackground()
            .navigationTitle("使っている端末とつなぐ")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("戻る") { model.cancelJoin(); dismiss() }.foregroundStyle(Brand.brandText).disabled(model.busy) } }
        }
        .preferredColorScheme(.dark)
        .interactiveDismissDisabled(join != nil || model.busy)
        .fullScreenCover(isPresented: $scanning) {
            QRScannerView(
                onScan: { text in scanning = false; start(text) }, cancel: { scanning = false },
                accepts: { isSyncCode(text: $0) },
                hint: "使っている端末の NoHack に出ている QR コードを枠に入れてください",
                wrongHint: "これは端末を加えるための QR コードではありません",
                deniedHint: "設定アプリの NoHack でカメラを許可するか、コードを貼り付けてください。"
            )
        }
    }

    private func start(_ text: String) {
        Task { join = await model.startJoin(code: text.trimmingCharacters(in: .whitespacesAndNewlines)) }
    }
}
