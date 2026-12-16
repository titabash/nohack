import SwiftUI

struct RootView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var approval: ApprovalModel
    @EnvironmentObject var shared: SharedModel

    var body: some View {
        Group {
            switch model.screen {
            case .loading: ProgressView().controlSize(.large)
            case .setup: SetupView()
            case .shares(let info): SharesView(info: info)
            case .locked: LockedView()
            case .recover: RecoverView()
            case .list: ListView()
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .tint(Brand.accent)
        .overlay(alignment: .bottom) {
            VStack(spacing: 8) {
                if let message = model.error {
                    Toast(text: message, isError: true) { model.error = nil }
                }
                if let message = model.notice {
                    Toast(text: message, isError: false, onClose: nil)
                }
            }
            .padding(.horizontal, 16)
            .padding(.bottom, 8)
            .animation(.easeOut(duration: 0.15), value: model.notice)
        }
        // Mac の承認。一覧ではツールバーのボタンから、解錠の画面では右上のボタンから開く。
        .overlay(alignment: .topTrailing) {
            // Vault をまだ作っていなくても、承認する端末としては使える。
            if model.screen == .locked || model.screen == .setup {
                ApprovalButton().padding(16)
            }
        }
        .sheet(isPresented: $approval.sheet) { ApprovalSheet() }
        // 承認の要求が届いたら、自動で承認の画面を開く。
        .onChange(of: approval.pending.count) { count in
            if count > 0 { approval.sheet = true }
        }
        .onChange(of: shared.requests.count) { count in
            if count > 0 { approval.sheet = true }
        }
        // パソコンから構成の提案が届いたときも、確認の画面を開く。
        .onChange(of: shared.stage) { stage in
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
                .foregroundStyle(isError ? Color.red : Brand.accent)
            Text(text).font(.footnote).frame(maxWidth: .infinity, alignment: .leading)
            if let onClose {
                Button(action: onClose) { Image(systemName: "xmark").font(.footnote.weight(.semibold)) }
                    .foregroundStyle(.secondary).accessibilityLabel("閉じる")
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 12)
        .foregroundStyle(isError ? Color.primary : Color(uiColor: .systemBackground))
        .background(isError ? Color(uiColor: .secondarySystemBackground) : Color.primary, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
        .overlay { if isError { RoundedRectangle(cornerRadius: 14, style: .continuous).strokeBorder(Color.red.opacity(0.5)) } }
        .shadow(color: .black.opacity(0.18), radius: 12, y: 4)
        .accessibilityAddTraits(isError ? [] : .updatesFrequently)
    }
}

/// NoHack の印（輪の中の鍵穴）。
struct BrandMark: View {
    var size: CGFloat = 88

    var body: some View {
        Image("Mark").resizable().scaledToFit()
            .frame(width: size, height: size)
            .background(Brand.ink, in: RoundedRectangle(cornerRadius: size * 0.23, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: size * 0.23, style: .continuous).strokeBorder(Color.white.opacity(0.08)))
            .shadow(color: .black.opacity(0.2), radius: 14, y: 6)
            .accessibilityHidden(true)
    }
}

// MARK: 初回

struct SetupView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        VStack(spacing: 0) {
            Spacer(minLength: 24)
            BrandMark()
            Text("鍵は、あなたの端末だけに。").font(.title2.bold()).padding(.top, 28)
            Text("パスワードもパスキーも Face ID で守ります。\n運営元にも、AI にも預けません。")
                .font(.subheadline).foregroundStyle(.secondary).multilineTextAlignment(.center).lineSpacing(3).padding(.top, 10)
            Spacer(minLength: 24)
            VStack(alignment: .leading, spacing: 18) {
                feature("faceid", "専用のパスワードはありません", "Face ID か、端末のパスコードで解除します。")
                feature("cpu", "鍵はこの iPhone の中だけ", "Secure Enclave で守り、外には出しません。")
                feature("key.icloud", "機種変更にも備える", "復旧断片を iCloud キーチェーンに預けます。")
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            Spacer(minLength: 24)
            Button { Task { await model.create() } } label: { Text(model.busy ? "準備しています…" : "始める") }
                .buttonStyle(PrimaryButtonStyle()).disabled(model.busy)
        }
        .padding(.horizontal, 24).padding(.bottom, 16)
    }

    private func feature(_ icon: String, _ title: String, _ text: String) -> some View {
        HStack(alignment: .top, spacing: 14) {
            Image(systemName: icon).font(.system(size: 20, weight: .medium)).foregroundStyle(Brand.accent)
                .frame(width: 32, height: 32)
            VStack(alignment: .leading, spacing: 2) {
                Text(title).font(.subheadline.weight(.semibold))
                Text(text).font(.footnote).foregroundStyle(.secondary)
            }
        }
    }
}

struct SharesView: View {
    @EnvironmentObject var model: AppModel
    let info: RecoveryInfo
    @State private var confirmed = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                Text("復旧断片を控えてください").font(.title2.bold()).padding(.top, 8)
                Text("端末を失ったときは、この断片で復旧します。別々の場所に保管してください。")
                    .font(.subheadline).foregroundStyle(.secondary)
                Label("この画面を閉じると、二度と表示できません。", systemImage: "exclamationmark.triangle.fill")
                    .font(.footnote.weight(.medium)).foregroundStyle(.orange)
                    .padding(12).frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color.orange.opacity(0.12), in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                ForEach(Array(info.manual.enumerated()), id: \.offset) { index, share in
                    VStack(alignment: .leading, spacing: 8) {
                        Text("断片 \(index + 1) / \(info.manual.count)").font(.footnote.weight(.semibold)).foregroundStyle(.secondary)
                        Text(share).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
                    }
                    .padding(14).frame(maxWidth: .infinity, alignment: .leading)
                    .background(Color(uiColor: .secondarySystemBackground), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
                }
            }
            .padding(.horizontal, 20)
        }
        .safeAreaInset(edge: .bottom) {
            VStack(spacing: 14) {
                Toggle("全て控えて、別々の場所に保管します", isOn: $confirmed).font(.subheadline).tint(Brand.accent)
                Button {
                    model.go(.list)
                    Task { await model.reload() }
                } label: { Text("続ける") }
                    .buttonStyle(PrimaryButtonStyle()).disabled(!confirmed)
            }
            .padding(.horizontal, 20).padding(.top, 12).padding(.bottom, 12)
            .background(.bar)
        }
    }
}

// MARK: 解錠・復旧

struct LockedView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        VStack(spacing: 0) {
            Spacer()
            IconBadge(systemName: "lock.fill")
            Text("ロックされています").font(.title2.bold()).padding(.top, 22)
            Text("Face ID、または端末のパスコードで解除します。").font(.subheadline).foregroundStyle(.secondary)
                .multilineTextAlignment(.center).padding(.top, 8)
            Spacer()
            Button {
                Task { await model.unlock() }
            } label: {
                Label(model.busy ? "本人確認を待っています…" : "ロックを解除", systemImage: "faceid")
            }
            .buttonStyle(PrimaryButtonStyle()).disabled(model.busy)
            Button("解除できないときは復旧断片で復旧") { model.go(.recover) }
                .font(.footnote).foregroundStyle(.secondary).padding(.top, 16)
        }
        .padding(.horizontal, 24).padding(.bottom, 16)
    }
}

struct RecoverView: View {
    @EnvironmentObject var model: AppModel
    @State private var first = ""
    @State private var second = ""

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Text("復旧断片で Vault を開き直し、この iPhone の新しい鍵に結び付けます。完了すると古い断片は使えなくなり、新しい断片が発行されます。")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                Section("復旧断片") {
                    TextField("1 個目（nhr1-…）", text: $first).autocorrectionDisabled().textInputAutocapitalization(.never)
                    TextField("2 個目（この端末や iCloud に残っていれば不要）", text: $second)
                        .autocorrectionDisabled().textInputAutocapitalization(.never)
                }
                Section {
                    Button("復旧する") { Task { await model.recover([first, second]) } }.disabled(model.busy)
                }
            }
            .navigationTitle("復旧")
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("戻る") { model.go(.locked) } } }
        }
    }
}
