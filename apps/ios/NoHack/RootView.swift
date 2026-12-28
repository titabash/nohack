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
            case .locked: LockedView()
            case .recover:
                #if DEBUG
                RecoverView(notFound: Preview.name == "recover-notfound")
                #else
                RecoverView()
                #endif
            case .list: ListView()
            }
        }
        // ほかのアプリから直接受け取るものがあるのに、まだ Vault を作っていない・解錠していないとき。
        // 右上の承認ボタンの下に置き、画面の中身はその分だけ下げる。
        .safeAreaInset(edge: .top, spacing: 0) { TransferWaitingBanner() }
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
        // ほかのアプリから直接受け取るものがあるのに、まだ Vault を作っていない・解錠していないとき。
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
    @State private var joining = false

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
            VStack(spacing: 6) {
                Button { Task { await model.create() } } label: {
                    if model.busy { Label { Text("準備しています…") } icon: { ProgressView().tint(Brand.onBrand) } } else { Text("始める") }
                }
                .buttonStyle(PrimaryButtonStyle())
                Button("使っている端末とつなぐ") { model.error = nil; joining = true }.buttonStyle(QuietButtonStyle())
            }
            .disabled(model.busy)
            .padding(.horizontal, 20).padding(.top, 12).padding(.bottom, 12)
            .background { BottomFade() }
        }
        .sheet(isPresented: $joining) { JoinDeviceView() }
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
            Button("解除できないときは、復旧") { model.go(.recover) }
                .buttonStyle(QuietButtonStyle()).padding(.top, 6)
        }
        .padding(.horizontal, 20).padding(.bottom, 4)
    }
}

/// Vault の復旧。復旧に使うデータは、この iPhone と iCloud キーチェーンから自動で集める。入力するものはない。
struct RecoverView: View {
    @EnvironmentObject var model: AppModel
    /// 自動の復旧を試して、見つからなかった。
    @State var notFound = false
    @State private var showKit = false
    @State private var kit = ""

    var body: some View {
        NavigationStack {
            Form {
                Group {
                    Section {
                        VStack(alignment: .leading, spacing: 10) {
                            point("icloud.fill", "復旧に使うデータは、この iPhone と iCloud キーチェーンに預けてあります。入力するものはありません。")
                            point("key.fill", "Vault を開き直し、この iPhone の新しい鍵に結び付けます。")
                            point("arrow.triangle.2.circlepath", "完了すると、復旧に使うデータは新しく作り直して預け直します。")
                        }
                        .padding(.vertical, 4)
                    } header: {
                        FormHeader(text: "iCloud から自動で復旧します")
                    }
                    if notFound {
                        Section {
                            VStack(alignment: .leading, spacing: 10) {
                                point("person.crop.circle", "Vault を作ったときと同じ Apple Account でサインインしていますか。")
                                point("key.icloud", "「設定 → 自分の名前 → iCloud → パスワード」（iCloud キーチェーン）はオンですか。")
                                point("clock", "オンにした直後は、届くまで数分かかることがあります。少し待ってから、もう一度お試しください。")
                            }
                            .padding(.vertical, 4)
                        } header: {
                            FormHeader(text: "見つからないときは")
                        }
                        // 以前の版で復旧キットを保存した人だけが使う。ふだんは閉じておく。
                        Section {
                            DisclosureGroup(isExpanded: $showKit) {
                                TextField("復旧キットの文章を貼り付け", text: $kit, axis: .vertical).lineLimit(2...6)
                                    .font(.system(.footnote, design: .monospaced))
                                    .autocorrectionDisabled().textInputAutocapitalization(.never)
                                Button { Task { await model.recover(kit: kit) } } label: { Text("復旧キットで復旧") }
                                    .buttonStyle(SecondaryButtonStyle())
                                    .disabled(model.busy || kit.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
                            } label: {
                                Text("以前の版の復旧キットを持っている").font(.subheadline).foregroundStyle(Brand.muted)
                            }
                            .tint(Brand.brandText)
                        }
                    }
                }
                .vaultRows()
                Section {
                    Button {
                        Task { if await model.recover() == false { notFound = true } }
                    } label: { Text(model.busy ? "復旧しています…" : (notFound ? "もう一度確かめる" : "復旧する")) }
                        .buttonStyle(PrimaryButtonStyle()).disabled(model.busy)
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
