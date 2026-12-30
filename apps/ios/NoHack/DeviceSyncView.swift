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
    @State private var droppingPasskey: SyncPasskey?
    @State private var confirmFresh = false
    @State private var confirmStartOver = false

    private var sync: SyncState { model.sync }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 16) {
                    if let message = model.error { NoticeRow(text: message) }
                    switch sync.state {
                    case "removed": removed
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
            if peer.brought.isEmpty {
                Button("外して鍵を作り直す", role: .destructive) { Task { await model.removeDevices([peer.id]) } }
            } else {
                Button("この端末が加えた端末も外す", role: .destructive) { Task { await model.removeDevices([peer.id] + peer.brought.map(\.id)) } }
                Button("この端末だけ外す", role: .destructive) { Task { await model.removeDevices([peer.id]) } }
            }
        } message: { peer in
            if !peer.brought.isEmpty {
                Text("この端末は、\(peer.brought.map(\.name).joined(separator: ", ")) を加えています。盗まれたときは、必ず一緒に外してください。")
            }
            Text("鍵を全て作り直すので、外した端末にはこれからの変更が届きません。外した端末に既にある項目は消せません。失くした端末なら、大切なパスワードも変更してください。")
        }
        .confirmationDialog("この iPhone の内容を正しいものとして、作り直しますか？", isPresented: $confirmReset, titleVisibility: .visible) {
            Button("作り直す", role: .destructive) { Task { await model.resetSync() } }
        } message: { Text("ほかの端末は、加え直してください。") }
        .confirmationDialog("このパスキーを外しますか？", isPresented: Binding(get: { droppingPasskey != nil }, set: { if !$0 { droppingPasskey = nil } }), titleVisibility: .visible, presenting: droppingPasskey) { passkey in
            Button("外す", role: .destructive) { Task { await model.removeSyncPasskey(passkey.id) } }
        } message: { _ in Text("このパスキーでは、端末を加えたり外したりできなくなります。") }
        .confirmationDialog("新しいパスキーで作り直しますか？", isPresented: $confirmFresh, titleVisibility: .visible) {
            Button("作り直す", role: .destructive) { Task { await model.resetSync(newPasskey: true) } }
        } message: { Text("新しいパスキーを作り、この端末の内容を正しいものとして作り直します。ほかの端末は、加え直してください。") }
        .confirmationDialog("最初の画面からやり直しますか？", isPresented: $confirmStartOver, titleVisibility: .visible) {
            Button("やり直す", role: .destructive) { Task { if await model.startOverSync() { dismiss() } } }
        } message: { Text("今の Vault は消さずに、別のファイルとして残します。") }
    }

    private func close() {
        if code != nil { model.cancelInvite(); code = nil }
        dismiss()
    }

    /// ほかの端末が一覧を変えたという知らせと、食い違いの案内。
    @ViewBuilder
    private var warnings: some View {
        if !sync.notices.isEmpty {
            VStack(alignment: .leading, spacing: 10) {
                ForEach(Array(sync.notices.enumerated()), id: \.offset) { _, notice in
                    NoticeRow(text: noticeText(notice))
                }
                Text("心当たりがなければ、変えた端末と加えられた端末を外してください。").font(.footnote).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
                Button { Task { await model.syncNoticesSeen() } } label: { Text("心当たりがある") }.buttonStyle(SecondaryButtonStyle()).disabled(model.busy)
            }
        }
        if sync.mailboxDoubt {
            VStack(alignment: .leading, spacing: 10) {
                NoticeRow(text: String(localized: "クラウドか、ほかの端末のどれかが、正しくないデータを送ってきました。偽の項目は取り込んでいません。失くした端末や、心当たりのない端末があれば、外してください。"))
                Button { Task { await model.syncNoticesSeen() } } label: { Text("確かめた") }.buttonStyle(SecondaryButtonStyle()).disabled(model.busy)
            }
        }
        if sync.peers.contains(where: \.split) {
            VStack(alignment: .leading, spacing: 10) {
                NoticeRow(text: String(localized: "端末の一覧が食い違ったので、一部の端末との同期を止めました。この端末の一覧が正しければ、その端末を外して加え直してください。心当たりがなければ、外したままにしてください。"))
                Button { confirmStartOver = true } label: { Text("この端末を、別の端末につなぎ直す") }.buttonStyle(SecondaryButtonStyle(danger: true)).disabled(model.busy)
            }
        }
    }

    private func noticeText(_ notice: SyncNotice) -> String {
        switch (notice.passkey, notice.added) {
        case (true, true): String(localized: "「\(notice.by)」がパスキーを加えました。")
        case (true, false): String(localized: "「\(notice.by)」がパスキーを外しました。")
        case (false, true): String(localized: "「\(notice.by)」が「\(notice.name)」を加えました。")
        case (false, false): String(localized: "「\(notice.by)」が「\(notice.name)」を外しました。")
        }
    }

    private var mailboxText: String {
        switch sync.mailbox {
        case "on": String(localized: "使っています")
        case "stale": String(localized: "7 日以上つながっていないので、同期を止めています")
        case "full": String(localized: "一杯です。復旧の設定で鍵を作り直すと空になります")
        default: String(localized: "使っていません")
        }
    }

    /// NoHack のクラウド（暗号化した変更を預かる場所）を使うか。
    private var mailbox: some View {
        VaultSection(footer: "暗号化した変更を預けるので、相手の端末が開いていなくても届きます。NoHack には、中身も、誰のものかも分かりません。") {
            HStack(spacing: 12) {
                IconBox(systemName: "cloud.fill", size: 32)
                VStack(alignment: .leading, spacing: 2) {
                    Text("NoHack のクラウド").font(.subheadline.weight(.semibold)).foregroundStyle(Brand.text)
                    Text(mailboxText).font(.footnote).foregroundStyle(sync.mailbox == "stale" || sync.mailbox == "full" ? Brand.danger : Brand.muted)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                Button(sync.mailbox == "off" ? "使う" : "使わない") { Task { await model.useMailbox(sync.mailbox == "off") } }
                    .font(.subheadline.weight(.semibold)).foregroundStyle(Brand.brandText)
                    .frame(minWidth: 44, minHeight: 44).disabled(model.busy)
            }
            .padding(.horizontal, 16).padding(.vertical, 8)
        }
    }

    /// 端末の一覧を変えるときに使うパスキー。
    @ViewBuilder
    private var passkeys: some View {
        VaultSection(header: "パスキー", footer: "端末を加えるときと外すときは、パスキーで確かめます。盗まれた端末だけでは、一覧を変えられません。") {
            ForEach(Array(sync.passkeys.enumerated()), id: \.element.id) { index, passkey in
                HStack(spacing: 12) {
                    IconBox(systemName: "person.badge.key.fill", size: 32)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("パスキー \(index + 1)").font(.subheadline.weight(.semibold)).foregroundStyle(Brand.text)
                        if !passkey.addedBy.isEmpty { Text("「\(passkey.addedBy)」が加えたパスキー").font(.footnote).foregroundStyle(Brand.muted) }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    if sync.passkeys.count > 1 {
                        Button("外す") { droppingPasskey = passkey }.font(.subheadline.weight(.semibold)).foregroundStyle(Brand.danger)
                            .frame(minWidth: 44, minHeight: 44).disabled(model.busy)
                    }
                }
                .padding(.horizontal, 16).padding(.vertical, 8)
            }
        }
        if !sync.passkeysSafe {
            NoticeRow(text: String(localized: "パスキーが 1 つだけです。失くすと端末を加えたり外したりできなくなるので、もう 1 つ加えてください。"))
        }
        Button { Task { await model.addSyncPasskey() } } label: { Label("パスキーを加える", systemImage: "plus") }
            .buttonStyle(SecondaryButtonStyle()).disabled(model.busy)
        lostPasskeys
    }

    private var lostPasskeys: some View {
        Button { confirmFresh = true } label: { Text("パスキーを全て失くした") }
            .font(.footnote).foregroundStyle(Brand.muted).frame(minHeight: 44).disabled(model.busy)
    }

    @ViewBuilder
    private var devices: some View {
        warnings
        VaultSection(footer: "項目は暗号化したままやり取りします。どの端末も単独で開けます。") {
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
                        if peer.split { Text("同期を止めています").font(.footnote).foregroundStyle(Brand.danger) }
                        if !peer.addedBy.isEmpty { Text("「\(peer.addedBy)」が加えた端末").font(.footnote).foregroundStyle(Brand.muted) }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                    Button("外す") { removing = peer }.font(.subheadline.weight(.semibold)).foregroundStyle(Brand.danger)
                        .frame(minWidth: 44, minHeight: 44).disabled(model.busy)
                }
                .padding(.horizontal, 16).padding(.vertical, 8)
            }
        }
        if !sync.passkeysReady {
            Text("この版では、まだ端末を加えられません。パスキーの準備ができた版から使えます。").font(.footnote).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
        } else {
            if sync.passkeys.isEmpty {
                Text("最初に、パスキーを 1 つ作ります。端末を加えるときと外すときに使います。").font(.footnote).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
            }
            Button { Task { code = await model.startInvite() } } label: { Label("端末を加える", systemImage: "plus") }
                .buttonStyle(PrimaryButtonStyle()).disabled(model.busy)
        }
        if !sync.passkeys.isEmpty {
            if sync.mailboxReady || sync.mailbox != "off" { mailbox }
            passkeys
        }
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
                Button { Task { await model.confirmInvite(sync.invite?.code ?? "") } } label: { Label("同じです。鍵を渡す", systemImage: "person.badge.key.fill") }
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
                if sync.mailbox != "off" { Text("2 台を同じ Wi-Fi につないでください。").font(.footnote).foregroundStyle(Brand.muted) }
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
            Text("自分で外した覚えがなければ、この iPhone を正しいものとして作り直し、ほかの端末を加え直してください。").font(.footnote).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
            Button { confirmReset = true } label: { Text("この iPhone を正しいものとして作り直す") }.buttonStyle(SecondaryButtonStyle()).disabled(model.busy)
            lostPasskeys.frame(maxWidth: .infinity)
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
