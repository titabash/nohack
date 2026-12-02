import SwiftUI

struct RootView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        Group {
            switch model.screen {
            case .loading: ProgressView()
            case .setup: SetupView()
            case .shares(let info): SharesView(info: info)
            case .locked: LockedView()
            case .recover: RecoverView()
            case .list: ListView()
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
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
        // 起動したとき、施錠されていれば本人確認を始める。
        .task { model.becameActive() }
    }
}

struct Toast: View {
    let text: String
    let isError: Bool
    let onClose: (() -> Void)?

    var body: some View {
        HStack(alignment: .top, spacing: 8) {
            Text(text).font(.footnote).frame(maxWidth: .infinity, alignment: .leading)
            if let onClose {
                Button(action: onClose) { Image(systemName: "xmark") }
                    .accessibilityLabel("閉じる")
            }
        }
        .padding(12)
        .foregroundStyle(isError ? Color.primary : Color(uiColor: .systemBackground))
        .background(isError ? Color.red.opacity(0.18) : Color.primary, in: RoundedRectangle(cornerRadius: 10))
        .accessibilityAddTraits(isError ? [] : .updatesFrequently)
    }
}

// MARK: 初回

struct SetupView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 16) {
                HStack(spacing: 12) {
                    Text("N").font(.title2.bold()).foregroundStyle(.white)
                        .frame(width: 44, height: 44).background(Color.accentColor, in: RoundedRectangle(cornerRadius: 12))
                    Text("NoHack へようこそ").font(.title2.bold())
                }
                Text("運営元にも預けずに守ります。ロック解除は Face ID（使えないときは端末のパスコード）で、アプリ専用のパスワードはありません。")
                    .foregroundStyle(.secondary)
                GroupBox {
                    VStack(alignment: .leading, spacing: 8) {
                        Text("この iPhone で使う").font(.headline)
                        Text("この iPhone の Secure Enclave で守ります。復旧断片は iCloud キーチェーンに預けます。")
                            .font(.subheadline).foregroundStyle(.secondary)
                        Button {
                            Task { await model.create() }
                        } label: {
                            Text("始める").frame(maxWidth: .infinity)
                        }
                        .buttonStyle(.borderedProminent).controlSize(.large).disabled(model.busy)
                    }
                }
            }
            .padding(20)
        }
    }
}

struct SharesView: View {
    @EnvironmentObject var model: AppModel
    let info: RecoveryInfo
    @State private var confirmed = false

    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 14) {
                Text("復旧断片を控えてください").font(.title3.bold())
                Text("端末を失ったときは、ここに出ている断片で復旧します。別々の場所に保管してください。この画面を閉じると二度と表示できません。")
                    .foregroundStyle(.secondary)
                ForEach(Array(info.manual.enumerated()), id: \.offset) { index, share in
                    VStack(alignment: .leading, spacing: 6) {
                        Text("断片 \(index + 1) / \(info.manual.count)").font(.footnote.weight(.semibold)).foregroundStyle(.secondary)
                        Text(share).font(.system(.footnote, design: .monospaced)).textSelection(.enabled)
                            .padding(10).frame(maxWidth: .infinity, alignment: .leading)
                            .background(Color(uiColor: .secondarySystemBackground), in: RoundedRectangle(cornerRadius: 8))
                    }
                }
                Toggle("全て控えて、別々の場所に保管します", isOn: $confirmed)
                Button {
                    model.go(.list)
                    Task { await model.reload() }
                } label: { Text("続ける").frame(maxWidth: .infinity) }
                    .buttonStyle(.borderedProminent).controlSize(.large).disabled(!confirmed)
            }
            .padding(20)
        }
    }
}

// MARK: 解錠・復旧

struct LockedView: View {
    @EnvironmentObject var model: AppModel

    var body: some View {
        VStack(spacing: 14) {
            Image(systemName: "lock.fill").font(.system(size: 44)).foregroundStyle(.secondary)
            Text("NoHack はロック中です").font(.title3.bold())
            Text("Face ID、または端末のパスコードで解除します。").font(.subheadline).foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            Button {
                Task { await model.unlock() }
            } label: {
                Text(model.busy ? "本人確認を待っています…" : "ロックを解除").frame(maxWidth: 280)
            }
            .buttonStyle(.borderedProminent).controlSize(.large).disabled(model.busy)
            Button("解除できないときは、復旧断片で復旧する") { model.go(.recover) }.font(.footnote)
        }
        .padding(24)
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
