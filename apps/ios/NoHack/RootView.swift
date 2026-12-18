import SwiftUI

struct RootView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var approval: ApprovalModel
    @EnvironmentObject var shared: SharedModel

    var body: some View {
        Group {
            switch model.screen {
            case .loading: ProgressView().controlSize(.large).tint(Brand.brandText)
            case .setup: SetupView()
            case .shares(let info): SharesView(info: info)
            case .locked: LockedView()
            case .recover: RecoverView()
            case .list: ListView()
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background { VaultBackground() }
        .tint(Brand.accent)
        .overlay(alignment: .bottom) {
            VStack(spacing: 8) {
                if let message = model.error {
                    Toast(text: message, isError: true) { model.error = nil }
                        .transition(.move(edge: .bottom).combined(with: .opacity))
                }
                if let message = model.notice {
                    Toast(text: message, isError: false, onClose: nil)
                        .transition(.move(edge: .bottom).combined(with: .opacity))
                }
            }
            .padding(.horizontal, 16)
            .padding(.bottom, 8)
            .animation(.snappy(duration: 0.25), value: model.notice)
            .animation(.snappy(duration: 0.25), value: model.error)
        }
        // パソコンの承認。一覧ではツールバーのボタンから、解錠の画面では右上のボタンから開く。
        .overlay(alignment: .topTrailing) {
            // Vault をまだ作っていなくても、承認する端末としては使える。
            if model.screen == .locked || model.screen == .setup {
                ApprovalButton(floating: true).padding(.trailing, 20).padding(.top, 4)
            }
        }
        .sheet(isPresented: $approval.sheet) { ApprovalSheet() }
        // 承認の要求が届いたら、自動で承認の画面を開く。
        .onChange(of: approval.pending.count) { _, count in
            if count > 0 { approval.sheet = true }
        }
        .onChange(of: shared.requests.count) { _, count in
            if count > 0 { approval.sheet = true }
        }
        // パソコンから構成の提案が届いたときも、確認の画面を開く。
        .onChange(of: shared.stage) { _, stage in
            if case .proposal = stage { approval.sheet = true }
        }
        // 起動したとき、施錠されていれば本人確認を始める。
        .task { model.becameActive() }
    }
}

struct Toast: View {
    let text: String
    let isError: Bool
    let onClose: (() -> Void)?

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: isError ? "exclamationmark.triangle.fill" : "checkmark.circle.fill")
                .foregroundStyle(isError ? Brand.danger : Brand.brandText)
            Text(text).font(.footnote.weight(.medium)).foregroundStyle(Brand.text)
                .frame(maxWidth: .infinity, alignment: .leading)
                .fixedSize(horizontal: false, vertical: true)
            if let onClose {
                Button(action: onClose) {
                    Image(systemName: "xmark").font(.footnote.weight(.semibold))
                        .frame(width: 44, height: 44).contentShape(Rectangle())
                }
                .foregroundStyle(Brand.muted).accessibilityLabel("閉じる")
                .padding(.vertical, -14).padding(.trailing, -12)
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 13)
        .background {
            let shape = RoundedRectangle(cornerRadius: Brand.radius, style: .continuous)
            ZStack { shape.fill(Brand.surface2); shape.fill(isError ? Brand.dangerSoft : Brand.brandSoft) }
        }
        .overlay(RoundedRectangle(cornerRadius: Brand.radius, style: .continuous)
            .strokeBorder(isError ? Brand.danger.opacity(0.4) : Brand.brandLine))
        .shadow(color: .black.opacity(0.5), radius: 16, y: 6)
        .accessibilityAddTraits(isError ? [] : .updatesFrequently)
    }
}

/// NoHack の印（暗い角丸の箱 + 緑の線）。
struct BrandMark: View {
    var size: CGFloat = 88

    var body: some View {
        SmallMark(size: size)
            .shadow(color: Brand.glow, radius: 24)
    }
}

// MARK: 初回

struct SetupView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        GeometryReader { area in
        ScrollView {
            VStack(spacing: 0) {
                Spacer(minLength: 24)
                VaultRing(size: 104)
                Text("鍵は、あなたの端末だけに。").font(.title2.bold()).foregroundStyle(Brand.text)
                    .multilineTextAlignment(.center).padding(.top, 16)
                Text("パスワードもパスキーも Face ID で守ります。\n運営元にも、AI にも預けません。")
                    .font(.subheadline).foregroundStyle(Brand.muted).multilineTextAlignment(.center).lineSpacing(3).padding(.top, 10)
                VStack(alignment: .leading, spacing: 0) {
                    feature("faceid", "覚えるパスワードはありません", "Face ID か、端末のパスコードで開きます。")
                    divider
                    feature("lock.shield", "鍵はこの iPhone の中だけ", "専用のチップで守り、外には出しません。")
                    divider
                    feature("arrow.triangle.2.circlepath", "機種変更にも備える", "復旧に使うデータを iCloud に預けます。")
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .vaultCard()
                .padding(.top, 28)
                Spacer(minLength: 24)
                Spacer(minLength: 0)
            }
            .padding(.horizontal, 20)
            // 画面に収まるときは上下の中ほどに置き、文字を大きくしているときはスクロールできるようにする。
            .frame(minHeight: area.size.height)
        }
        .scrollBounceBehavior(.basedOnSize)
        }
        .safeAreaInset(edge: .bottom) {
            Button { Task { await model.create() } } label: {
                if model.busy { Label { Text("準備しています…") } icon: { ProgressView().tint(Brand.onBrand) } } else { Text("始める") }
            }
            .buttonStyle(PrimaryButtonStyle()).disabled(model.busy)
            .padding(.horizontal, 20).padding(.top, 12).padding(.bottom, 12)
            .background { BottomFade() }
        }
    }

    private var divider: some View { Rectangle().fill(Color.white.opacity(0.06)).frame(height: 1).padding(.leading, 66) }

    private func feature(_ icon: String, _ title: LocalizedStringKey, _ text: LocalizedStringKey) -> some View {
        HStack(alignment: .top, spacing: 14) {
            IconBox(systemName: icon, size: 36)
            VStack(alignment: .leading, spacing: 3) {
                Text(title).font(.subheadline.weight(.semibold)).foregroundStyle(Brand.text)
                Text(text).font(.footnote).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
            }
            Spacer(minLength: 0)
        }
        .padding(16)
        .accessibilityElement(children: .combine)
    }
}

/// 復旧キットを保存する画面。保存は後回しにできる（一覧の上で知らせ続ける）。
struct SharesView: View {
    @EnvironmentObject var model: AppModel
    let info: RecoveryInfo
    /// 共有シートに渡している、復旧キットのファイル。
    @State private var sharing: KitFile?
    @State private var showShares = false

    private var places: String {
        var names: [String] = []
        for name in info.storedIn where !names.contains(name) { names.append(name) }
        return names.formatted(.list(type: .and))
    }

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("復旧キットを保存してください").font(.title2.bold()).foregroundStyle(Brand.text).padding(.top, 24)
                VStack(alignment: .leading, spacing: 8) {
                    if !info.storedIn.isEmpty {
                        Text("復旧に使うデータの一部は、\(places)に保存しました。残りが、この復旧キットです。")
                    }
                    Text("端末を失ったときに、Vault を開き直すためのものです。ファイルに保存するか、印刷して、他人に見られない場所に保管してください。")
                }
                .font(.subheadline).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
                DisclosureGroup(isExpanded: $showShares) {
                    VStack(alignment: .leading, spacing: 12) {
                        ForEach(Array(info.manual.enumerated()), id: \.offset) { index, share in
                            VStack(alignment: .leading, spacing: 8) {
                                SectionLabel(text: "断片 \(index + 1) / \(info.manual.count)")
                                Text(share).font(.system(.subheadline, design: .monospaced).weight(.medium)).foregroundStyle(Brand.text)
                                    .lineSpacing(3).textSelection(.enabled)
                                Button { model.copy(share, label: String(localized: "復旧断片"), clearAfter: 60) } label: {
                                    Label("コピー", systemImage: "doc.on.doc")
                                }
                                .buttonStyle(SecondaryButtonStyle())
                            }
                            .padding(16).frame(maxWidth: .infinity, alignment: .leading)
                            .vaultCard(radius: Brand.radius)
                        }
                        Button { model.finishRecovery(saved: true) } label: { Text("控えました") }
                            .buttonStyle(SecondaryButtonStyle())
                    }
                    .padding(.top, 12)
                } label: {
                    Text("画面に表示して書き写す").font(.subheadline.weight(.medium)).foregroundStyle(Brand.brandText)
                        .frame(minHeight: 44)
                }
                .tint(Brand.brandText)
            }
            .padding(.horizontal, 20).padding(.bottom, 16)
        }
        .safeAreaInset(edge: .bottom) {
            VStack(spacing: 6) {
                Button { sharing = KitFile.write(model.recoveryKit(info)) } label: {
                    Label("復旧キットを保存", systemImage: "square.and.arrow.up")
                }
                .buttonStyle(PrimaryButtonStyle())
                Button("あとで") { model.finishRecovery(saved: false) }
                    .buttonStyle(QuietButtonStyle())
            }
            .padding(.horizontal, 20).padding(.top, 12).padding(.bottom, 12)
            .background { BottomFade() }
        }
        .sheet(item: $sharing, onDismiss: { KitFile.clear() }) { file in
            KitShareSheet(file: file) { saved in
                sharing = nil
                KitFile.clear()
                if saved { model.finishRecovery(saved: true) }
            }
            .ignoresSafeArea()
        }
        .onDisappear { KitFile.clear() }
    }
}

/// 共有シートに渡すための、復旧キットの一時ファイル。アプリのキャッシュの中にだけ置き、渡し終えたら消す。
struct KitFile: Identifiable {
    let id = UUID()
    let url: URL
    let text: String

    private static var base: URL {
        FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)[0].appendingPathComponent("recovery-kit", isDirectory: true)
    }

    /// 一時ファイルを消す。
    static func clear() {
        try? FileManager.default.removeItem(at: base)
    }

    static func write(_ text: String) -> KitFile? {
        guard !text.isEmpty else { return nil }
        let manager = FileManager.default
        // 前に残ったものがあれば片付ける（途中でアプリが終わったときの残り）。
        clear()
        let dir = base.appendingPathComponent(UUID().uuidString, isDirectory: true)
        let url = dir.appendingPathComponent("NoHack-recovery-kit.txt")
        do {
            try manager.createDirectory(at: dir, withIntermediateDirectories: true)
            try Data(text.utf8).write(to: url, options: [.atomic, .completeFileProtection])
        } catch {
            clear()
            return nil
        }
        return KitFile(url: url, text: text)
    }
}

/// OS の共有シート（「ファイル」に保存・AirDrop・プリントなど）。`done` に、渡し終えたかを返す。
private struct KitShareSheet: UIViewControllerRepresentable {
    let file: KitFile
    let done: (Bool) -> Void

    func makeUIViewController(context: Context) -> UIActivityViewController {
        // 文章の印刷用の形も渡す（「プリント」を選べるようにする）。ほかの渡し先はファイルを使う。
        let printer = UISimpleTextPrintFormatter(text: file.text)
        let sheet = UIActivityViewController(activityItems: [file.url, printer], applicationActivities: nil)
        // クリップボードには、消える期限を付けられないので出さない（断片ごとの「コピー」は期限つき）。
        sheet.excludedActivityTypes = [.copyToPasteboard]
        sheet.completionWithItemsHandler = { _, completed, _, _ in done(completed) }
        return sheet
    }

    func updateUIViewController(_ controller: UIActivityViewController, context: Context) {}
}

// MARK: 解錠・復旧

struct LockedView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        VStack(spacing: 0) {
            Spacer()
            VaultRing(size: 112)
            Text("ロックされています").font(.title2.bold()).foregroundStyle(Brand.text).padding(.top, 18)
            Text("Face ID か、端末のパスコードで開きます。").font(.subheadline).foregroundStyle(Brand.muted)
                .multilineTextAlignment(.center).padding(.top, 8)
            Spacer()
            Spacer()
            Button {
                Task { await model.unlock() }
            } label: {
                Label(model.busy ? "本人確認を待っています…" : "ロックを解除", systemImage: "faceid")
            }
            .buttonStyle(PrimaryButtonStyle()).disabled(model.busy)
            Button("解除できないときは、復旧キットで復旧") { model.go(.recover) }
                .buttonStyle(QuietButtonStyle()).padding(.top, 6)
        }
        .padding(.horizontal, 20).padding(.bottom, 4)
    }
}

struct RecoverView: View {
    @EnvironmentObject var model: AppModel
    @State private var first = ""
    @State private var second = ""

    private var ready: Bool { !first.trimmingCharacters(in: .whitespaces).isEmpty && !model.busy }

    var body: some View {
        NavigationStack {
            Form {
                Group {
                    Section {
                        TextField("1 個目（nhr1-…）", text: $first, axis: .vertical).lineLimit(1...4)
                            .font(.system(.body, design: .monospaced))
                            .autocorrectionDisabled().textInputAutocapitalization(.never)
                        TextField("2 個目（なくてもよい）", text: $second, axis: .vertical).lineLimit(1...3)
                            .font(.system(.body, design: .monospaced))
                            .autocorrectionDisabled().textInputAutocapitalization(.never)
                    } header: {
                        FormHeader(text: "復旧断片")
                    } footer: {
                        Text("復旧キットの中身をそのまま貼り付けられます。2 個目は、この端末か iCloud に残っていれば不要です。").foregroundStyle(Brand.faint)
                    }
                    Section {
                        VStack(alignment: .leading, spacing: 10) {
                            point("key.fill", "Vault を開き直し、この iPhone の新しい鍵に結び付けます。")
                            point("arrow.triangle.2.circlepath", "完了すると古い復旧キットは使えなくなり、新しい復旧キットを発行します。")
                        }
                        .padding(.vertical, 4)
                    } header: {
                        FormHeader(text: "復旧すると")
                    }
                }
                .vaultRows()
                Section {
                    Button { Task { await model.recover([first, second]) } } label: { Text(model.busy ? "復旧しています…" : "復旧する") }
                        .buttonStyle(PrimaryButtonStyle()).disabled(!ready)
                        .listRowBackground(Color.clear).listRowInsets(EdgeInsets())
                }
            }
            .vaultList()
            .navigationTitle("復旧")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("戻る") { model.go(.locked) }.foregroundStyle(Brand.brandText) } }
        }
    }

    private func point(_ icon: String, _ text: LocalizedStringKey) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 10) {
            Image(systemName: icon).font(.footnote.weight(.semibold)).foregroundStyle(Brand.brandText).frame(width: 20)
                .accessibilityHidden(true)
            Text(text).font(.subheadline).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
        }
    }
}

