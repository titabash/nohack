import SwiftUI

struct ListView: View {
    @EnvironmentObject var model: AppModel
    @State private var query = ""
    @State private var editing: EditTarget?

    struct EditTarget: Identifiable {
        let id = UUID()
        let item: Item?
    }

    private var filtered: [Item] {
        let q = query.lowercased()
        guard !q.isEmpty else { return model.items }
        return model.items.filter {
            $0.title.lowercased().contains(q) || $0.username.lowercased().contains(q) || $0.url.lowercased().contains(q)
        }
    }

    var body: some View {
        NavigationStack {
            Group {
                if model.items.isEmpty {
                    VStack(spacing: 10) {
                        Image(systemName: "key.fill").font(.largeTitle).foregroundStyle(.secondary)
                        Text("まだ項目がありません").font(.headline)
                        Text("ログイン情報を追加すると、ここに並びます。").font(.subheadline).foregroundStyle(.secondary)
                        Button("最初の項目を追加") { editing = EditTarget(item: nil) }.buttonStyle(.borderedProminent)
                    }
                } else {
                    List(filtered, id: \.id) { item in
                        Row(item: item) { editing = EditTarget(item: item) }
                    }
                    .listStyle(.plain)
                    .overlay { if filtered.isEmpty { Text("一致する項目がありません").foregroundStyle(.secondary) } }
                }
            }
            .navigationTitle("NoHack")
            .searchable(text: $query, prompt: "検索")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button { model.lockNow(manual: true) } label: { Image(systemName: "lock") }.accessibilityLabel("今すぐロック")
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button { editing = EditTarget(item: nil) } label: { Image(systemName: "plus") }.accessibilityLabel("項目を追加")
                }
            }
            .sheet(item: $editing) { target in EditView(item: target.item) }
            .refreshable { await model.reload() }
        }
    }
}

struct Row: View {
    @EnvironmentObject var model: AppModel
    let item: Item
    let open: () -> Void

    private var letter: String { item.title.first.map { String($0).uppercased() } ?? "?" }
    private var color: Color {
        let palette: [Color] = [.blue, .green, .orange, .purple, .pink, .gray]
        let hash = item.title.unicodeScalars.reduce(UInt32(0)) { $0 &* 31 &+ $1.value }
        return palette[Int(hash % 6)]
    }

    var body: some View {
        HStack(spacing: 12) {
            Text(letter).font(.headline).foregroundStyle(.white)
                .frame(width: 38, height: 38).background(color, in: RoundedRectangle(cornerRadius: 9))
            VStack(alignment: .leading, spacing: 2) {
                Text(item.title).font(.body.weight(.semibold)).lineLimit(1)
                Text(item.username.isEmpty ? "ユーザー名なし" : item.username)
                    .font(.footnote).foregroundStyle(.secondary).lineLimit(1)
            }
            Spacer(minLength: 0)
            Button {
                Task { await model.copyPassword(item.id) }
            } label: { Image(systemName: "key.fill") }
                .buttonStyle(.bordered).accessibilityLabel("パスワードをコピー")
        }
        .contentShape(Rectangle())
        .onTapGesture(perform: open)
        .contextMenu {
            Button("ユーザー名をコピー") { model.copy(item.username, label: "ユーザー名", clearAfter: 60) }
                .disabled(item.username.isEmpty)
            Button("パスワードをコピー") { Task { await model.copyPassword(item.id) } }
        }
    }
}

struct EditView: View {
    @EnvironmentObject var model: AppModel
    @Environment(\.dismiss) private var dismiss
    let item: Item?

    @State private var title = ""
    @State private var username = ""
    @State private var url = ""
    @State private var password = ""
    @State private var notes = ""
    @State private var showPassword = false
    @State private var confirmDelete = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("題名", text: $title)
                    TextField("ユーザー名", text: $username).textInputAutocapitalization(.never).autocorrectionDisabled()
                    TextField("URL", text: $url).keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                }
                Section("パスワード") {
                    HStack {
                        Group {
                            if showPassword { TextField("パスワード", text: $password) } else { SecureField("パスワード", text: $password) }
                        }
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        Button { showPassword.toggle() } label: { Image(systemName: showPassword ? "eye.slash" : "eye") }
                            .buttonStyle(.borderless).accessibilityLabel(showPassword ? "隠す" : "表示")
                    }
                    Button("パスワードを生成") { password = model.generate(); showPassword = true }
                }
                Section("メモ") { TextEditor(text: $notes).frame(minHeight: 80) }
                if item != nil {
                    Section {
                        Button("削除", role: .destructive) { confirmDelete = true }
                    }
                }
            }
            .navigationTitle(item == nil ? "項目を追加" : "項目を編集")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("キャンセル") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("保存") {
                        Task {
                            let form = ItemForm(title: title, username: username, url: url, password: password, notes: notes)
                            if await model.save(id: item?.id, form: form) { dismiss() }
                        }
                    }
                    .disabled(model.busy || title.isEmpty)
                }
            }
            .confirmationDialog("この項目を削除しますか？", isPresented: $confirmDelete, titleVisibility: .visible) {
                Button("削除", role: .destructive) {
                    guard let item else { return }
                    Task { if await model.delete(item.id) { dismiss() } }
                }
            }
            .task {
                guard let item else { return }
                title = item.title; username = item.username; url = item.url
                // 既存の項目は、編集画面を開いたときにだけ秘密を読み込む。
                if let secret = await model.secret(item.id) { password = secret.password; notes = secret.notes }
            }
        }
        .interactiveDismissDisabled()
    }
}
