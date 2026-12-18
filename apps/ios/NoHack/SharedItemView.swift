import SwiftUI

// MARK: コピー

extension SharedModel {
    /// 共有の項目のパスワードを開いてコピーする。失敗したら、コアの知らせを返す（取り消したときは nil）。
    func copyPassword(_ id: String, model: AppModel) async -> String? {
        switch await secret(id) {
        case .success(let secret): model.copy(secret.password, label: String(localized: "パスワード")); return nil
        case .failure(let failure): return failure.message
        }
    }

    /// 共有の項目の確認コードをコピーする（コピーのしかたは、この iPhone の項目と同じ）。
    func copyCode(_ id: String, model: AppModel) async -> String? {
        switch await totpCode(id) {
        case .success(let code): model.copy(code: code); return nil
        case .failure(let failure): return failure.message
        }
    }
}

extension AppModel {
    /// 確認コードをコピーする。残りわずかのコードは、貼る前に切れやすいので、残り時間を知らせる。
    func copy(code: TotpCode) {
        copy(code.code, label: code.secondsLeft <= 5 ? String(localized: "確認コード（あと \(code.secondsLeft) 秒）") : String(localized: "確認コード"), clearAfter: 30)
    }
}

// MARK: 一覧の区画

/// 一覧の中の「パソコンと共有」の区画。施錠中は、解除する 1 行だけを出す。
struct SharedListSection: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var shared: SharedModel
    let items: [Item]
    let searching: Bool
    let open: (Item) -> Void

    var body: some View {
        Section {
            if shared.unlocked {
                ForEach(items, id: \.id) { item in
                    Row(item: item, shared: true) { open(item) }
                        .listRowInsets(EdgeInsets(top: 2, leading: 12, bottom: 2, trailing: 8))
                        .listRowBackground(Color.clear).listRowSeparator(.hidden)
                }
                if !searching {
                    actionRow(icon: "plus", title: "共有の項目を追加", detail: "パソコンでも使えるようになります。") {
                        model.startDraft(nil, shared: true)
                    }
                    .accessibilityHint("パソコンと共有する項目を追加します")
                }
            } else {
                actionRow(icon: "faceid", title: shared.busy ? "本人確認を待っています…" : "ロックを解除して表示",
                          detail: "パソコンと共有している項目を、Face ID で開きます。") {
                    shared.unlock()
                }
                .disabled(shared.busy)
                if let message = shared.message {
                    NoticeRow(text: message)
                        .listRowInsets(EdgeInsets(top: 4, leading: 20, bottom: 4, trailing: 20))
                        .listRowBackground(Color.clear).listRowSeparator(.hidden)
                }
            }
        } header: {
            SectionLabel(text: "パソコンと共有", count: shared.unlocked ? items.count : nil)
                .padding(.leading, 4).padding(.top, 14)
        }
        .listSectionSeparator(.hidden)
    }

    /// 項目の行と同じ形の、操作の 1 行（左にアイコンの箱、右に説明）。
    private func actionRow(icon: String, title: LocalizedStringKey, detail: LocalizedStringKey, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 13) {
                IconBox(systemName: icon, size: 40)
                VStack(alignment: .leading, spacing: 3) {
                    Text(title).font(.body.weight(.semibold)).foregroundStyle(Brand.brandText)
                    Text(detail).font(.footnote).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
                }
                Spacer(minLength: 4)
            }
            .padding(.vertical, 7).padding(.leading, 8)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .listRowInsets(EdgeInsets(top: 2, leading: 12, bottom: 2, trailing: 8))
        .listRowBackground(Color.clear).listRowSeparator(.hidden)
    }
}

// MARK: 詳細

/// パソコンと共有している項目の詳細。秘密は、ボタンを押したときにだけパソコンの協力を得て開く。
struct SharedItemView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var shared: SharedModel
    @Environment(\.dismiss) private var dismiss
    @Environment(\.openURL) private var openURL
    let id: String

    /// 開いている操作（ボタンに進み具合を出す）。
    private enum Action { case password, code, delete }
    @State private var action: Action?
    /// 表示中の確認コードと、切れる時刻。
    @State private var code: (code: String, until: Date, period: UInt64)?
    @State private var problem: String?
    @State private var confirmDelete = false
    /// 閉じるまでの間に一覧から消えても、中身を出し続けるための控え。
    @State private var last: Item?

    private var item: Item? { shared.items.first { $0.id == id } ?? last }
    private var working: Bool { action != nil || shared.working.contains(id) }

    var body: some View {
        Group {
            if let item {
                ScrollView {
                    VStack(alignment: .leading, spacing: 22) {
                        header(item)
                        if let problem { NoticeRow(text: problem) }
                        login(item)
                        if item.hasTotp { totp(item) }
                        if let url = link(item.url) { site(item.url, url) }
                        Button(role: .destructive) { confirmDelete = true } label: {
                            if action == .delete { ProgressView().tint(Brand.danger) } else { Label("この項目を削除", systemImage: "trash") }
                        }
                        .buttonStyle(SecondaryButtonStyle(danger: true))
                        .disabled(working)
                        .padding(.top, 4)
                    }
                    .padding(.horizontal, 20).padding(.top, 8).padding(.bottom, 24)
                }
            }
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .vaultBackground()
        .navigationTitle("")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar(.visible, for: .navigationBar)
        .vaultNavigationBar()
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Button("編集") { if let item { model.startDraft(item, shared: true) } }
                    .foregroundStyle(Brand.brandText).disabled(item == nil || working)
            }
        }
        .confirmationDialog("この項目を削除しますか？", isPresented: $confirmDelete, titleVisibility: .visible) {
            Button("削除", role: .destructive) { Task { await delete() } }
        } message: { Text("パソコンからも削除されます。") }
        .onAppear { last = shared.items.first { $0.id == id } ?? last }
        // パソコンで消された・施錠された（裏に回った）ときは、一覧へ戻る。
        .onChange(of: shared.items.map(\.id)) { _, _ in
            if let fresh = shared.items.first(where: { $0.id == id }) { last = fresh } else if last != nil { dismiss() }
        }
        .onChange(of: shared.unlocked) { _, unlocked in if !unlocked { dismiss() } }
        #if DEBUG
        .task {
            if Preview.name == "shared-item" { code = ("492039", Date().addingTimeInterval(18), 30) }
            if Preview.name == "shared-item-error" { problem = String(localized: "パソコンに接続できません。同じネットワークにあるか確かめてください。") }
        }
        #endif
    }

    // MARK: 区画

    private func header(_ item: Item) -> some View {
        HStack(spacing: 14) {
            ItemMark(item: item, size: 56)
            VStack(alignment: .leading, spacing: 6) {
                Text(item.title).font(.title3.bold()).foregroundStyle(Brand.text)
                    .fixedSize(horizontal: false, vertical: true)
                    .accessibilityAddTraits(.isHeader)
                Label("パソコンと共有", systemImage: "laptopcomputer")
                    .font(.caption.weight(.semibold)).foregroundStyle(Brand.brandText)
                    .labelStyle(ButtonLabelStyle())
            }
            Spacer(minLength: 0)
        }
        .padding(.top, 4)
    }

    private func login(_ item: Item) -> some View {
        VaultSection(header: "ログイン情報") {
            DetailRow(label: "ユーザー名") {
                Text(item.username.isEmpty ? String(localized: "ユーザー名なし") : item.username)
                    .foregroundStyle(item.username.isEmpty ? Brand.faint : Brand.text)
                    .textSelection(.enabled)
            } trailing: {
                DetailButton(systemName: "doc.on.doc", label: "ユーザー名をコピー") {
                    model.copy(item.username, label: String(localized: "ユーザー名"), clearAfter: 60)
                }
                .disabled(item.username.isEmpty)
            }
            divider
            DetailRow(label: "パスワード") {
                Text(verbatim: "••••••••••").foregroundStyle(Brand.muted).accessibilityLabel("非表示")
            } trailing: {
                DetailButton(systemName: "key", label: "パスワードをコピー", busy: action == .password) {
                    Task { await run(.password) { await shared.copyPassword(id, model: model) } }
                }
                .disabled(working)
            }
        }
    }

    private func totp(_ item: Item) -> some View {
        VaultSection(header: "確認コード（2FA）", footer: "コードをタップするとコピーします。30 秒後に消去します。") {
            TimelineView(.periodic(from: .now, by: 1)) { context in
                if let code, code.until > context.date {
                    let left = Int(code.until.timeIntervalSince(context.date).rounded(.up))
                    let low = left <= 5
                    Button {
                        model.copy(code.code, label: low ? String(localized: "確認コード（あと \(UInt64(left)) 秒）") : String(localized: "確認コード"), clearAfter: 30)
                    } label: {
                        HStack(spacing: 14) {
                            Text(spaced(code.code))
                                .font(.system(size: 34, weight: .semibold, design: .monospaced))
                                .foregroundStyle(low ? Brand.danger : Brand.brandText)
                                .lineLimit(1).minimumScaleFactor(0.6)
                            Spacer(minLength: 0)
                            ZStack {
                                Circle().stroke(Brand.surface3, lineWidth: 4)
                                Circle().trim(from: 0, to: Double(left) / Double(max(code.period, 1)))
                                    .stroke(low ? Brand.danger : Brand.brand, style: StrokeStyle(lineWidth: 4, lineCap: .round))
                                    .rotationEffect(.degrees(-90))
                                    .animation(.linear(duration: 1), value: left)
                                Text(left, format: .number).font(.caption.monospacedDigit()).foregroundStyle(Brand.muted)
                            }
                            .frame(width: 34, height: 34)
                        }
                        .padding(16)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .accessibilityLabel("確認コード \(code.code)、残り \(UInt64(left)) 秒。タップでコピー")
                } else {
                    Button {
                        Task { await run(.code) { await showCode() } }
                    } label: {
                        HStack(spacing: 12) {
                            IconBox(systemName: "number", size: 34)
                            Text(action == .code ? "パソコンの返事を待っています…" : "確認コードを表示")
                                .font(.body.weight(.semibold)).foregroundStyle(Brand.brandText)
                            Spacer(minLength: 0)
                            if action == .code { ProgressView().tint(Brand.brandText) }
                        }
                        .padding(16)
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .disabled(working)
                }
            }
        }
    }

    private func site(_ text: String, _ url: URL) -> some View {
        VaultSection(header: "サイト") {
            DetailRow(label: nil) {
                DomainText(origin: text).fixedSize(horizontal: false, vertical: true)
            } trailing: {
                DetailButton(systemName: "arrow.up.right.square", label: "サイトを開く") { openURL(url) }
            }
        }
    }

    private var divider: some View { Rectangle().fill(Color.white.opacity(0.06)).frame(height: 1).padding(.leading, 16) }

    // MARK: 操作

    /// 操作を 1 つずつ実行する（パソコンの返事を待つ間、ほかのボタンは押せない）。
    /// 失敗は画面の下の知らせではなく、この画面にコアの知らせのまま出す。
    private func run(_ kind: Action, _ work: () async -> String?) async {
        guard action == nil else { return }
        action = kind
        problem = nil
        problem = await work()
        action = nil
    }

    private func showCode() async -> String? {
        switch await shared.totpCode(id) {
        case .success(let value):
            code = (value.code, Date().addingTimeInterval(TimeInterval(value.secondsLeft)), value.period)
            return nil
        case .failure(let failure): return failure.message
        }
    }

    private func delete() async {
        await run(.delete) {
            switch await shared.delete(id) {
            case .success: dismiss(); return nil
            case .failure(let failure): return failure.message
            }
        }
    }

    /// 開けるリンク（http・https）。スキームがなければ https とみなす。
    private func link(_ text: String) -> URL? {
        let trimmed = text.trimmingCharacters(in: .whitespaces)
        guard !trimmed.isEmpty else { return nil }
        let full = trimmed.contains("://") ? trimmed : "https://" + trimmed
        guard let url = URL(string: full), ["http", "https"].contains(url.scheme?.lowercased() ?? ""), url.host != nil else { return nil }
        return url
    }

    private func spaced(_ s: String) -> String {
        let h = s.count / 2
        return String(s.prefix(h)) + " " + String(s.dropFirst(h))
    }
}

/// 詳細の 1 行（小さな見出しと中身、右にボタン）。
private struct DetailRow<Content: View, Trailing: View>: View {
    let label: LocalizedStringKey?
    @ViewBuilder var content: Content
    @ViewBuilder var trailing: Trailing

    var body: some View {
        HStack(spacing: 8) {
            VStack(alignment: .leading, spacing: 3) {
                if let label { Text(label).font(.caption.weight(.semibold)).foregroundStyle(Brand.faint) }
                content.font(.body).lineLimit(3).truncationMode(.middle)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            trailing
        }
        .padding(.leading, 16).padding(.trailing, 8).padding(.vertical, 10)
    }
}

/// 詳細の行の右のボタン（44pt）。`busy` の間は、回る印を出す。
private struct DetailButton: View {
    let systemName: String
    let label: LocalizedStringKey
    var busy = false
    let action: () -> Void

    var body: some View {
        Button(action: action) {
            Group {
                if busy { ProgressView().tint(Brand.brandText) } else { Image(systemName: systemName).font(.system(size: 16, weight: .semibold)) }
            }
            .frame(width: 44, height: 44).contentShape(Rectangle())
        }
        .buttonStyle(.borderless).foregroundStyle(Brand.brandText)
        .accessibilityLabel(label)
    }
}
