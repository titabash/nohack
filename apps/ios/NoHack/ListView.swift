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
                HStack(spacing: 4) {
                    if item.hasPasskey {
                        Image(systemName: "person.badge.key.fill").imageScale(.small).accessibilityLabel("パスキーあり")
                    }
                    Text(item.username.isEmpty ? "ユーザー名なし" : item.username).lineLimit(1)
                }
                .font(.footnote).foregroundStyle(.secondary)
            }
            Spacer(minLength: 0)
            if item.hasTotp {
                Button {
                    Task { await model.copyCode(item.id) }
                } label: { Image(systemName: "number").font(.system(size: 15, weight: .bold)).frame(width: 22, height: 22) }
                    .buttonStyle(.bordered).buttonBorderShape(.circle).accessibilityLabel("確認コードをコピー")
            }
            Button {
                Task { await model.copyPassword(item.id) }
            } label: { Image(systemName: "key.fill").font(.system(size: 15, weight: .bold)).frame(width: 22, height: 22) }
                .buttonStyle(.bordered).buttonBorderShape(.circle).accessibilityLabel("パスワードをコピー")
        }
        .contentShape(Rectangle())
        .onTapGesture(perform: open)
        .contextMenu {
            Button("ユーザー名をコピー") { model.copy(item.username, label: "ユーザー名", clearAfter: 60) }
                .disabled(item.username.isEmpty)
            Button("パスワードをコピー") { Task { await model.copyPassword(item.id) } }
            if item.hasTotp { Button("確認コードをコピー") { Task { await model.copyCode(item.id) } } }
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
    @State private var totp = ""
    @State private var scanning = false
    @State private var typingSecret = false
    @State private var passkeys: [PasskeyInfo] = []
    @State private var removing: PasskeyInfo?
    @State private var showPassword = false
    @State private var confirmDelete = false

    /// 読み取った（貼り付けた）秘密鍵を取り込み、空欄なら題名とユーザー名も補う。
    private func adopt(_ text: String) {
        totp = text
        let label = OtpAuthLabel(text)
        if title.isEmpty { title = label.issuer }
        if username.isEmpty { username = label.account }
    }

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
                TotpSection(totp: $totp, scanning: $scanning, typing: $typingSecret, adopt: adopt)
                if let item, !passkeys.isEmpty {
                    Section {
                        ForEach(passkeys, id: \.credentialId) { info in
                            HStack {
                                Label(info.userName.isEmpty ? info.rpId : "\(info.rpId)（\(info.userName)）", systemImage: "person.badge.key.fill")
                                Spacer()
                                Button(role: .destructive) { removing = info } label: { Image(systemName: "trash") }
                                    .buttonStyle(.borderless).accessibilityLabel("このパスキーを削除")
                            }
                        }
                    } header: { Text("パスキー") } footer: {
                        Text("サイトでパスキーを削除しても、ここには残ります。不要になったものはここで削除してください。")
                    }
                    .confirmationDialog("このパスキーを削除しますか？", isPresented: Binding(get: { removing != nil }, set: { if !$0 { removing = nil } }), titleVisibility: .visible) {
                        Button("削除", role: .destructive) {
                            guard let info = removing else { return }
                            Task {
                                if await model.removePasskey(itemId: item.id, credentialId: info.credentialId) {
                                    passkeys = await model.passkeys(of: item.id)
                                }
                            }
                        }
                    } message: { Text("削除すると、このパスキーでのログインはできなくなります。") }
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
                            let form = ItemForm(title: title, username: username, url: url, password: password, notes: notes, totp: totp)
                            if await model.save(id: item?.id, form: form) { dismiss() }
                        }
                    }
                    .disabled(model.busy || title.isEmpty)
                }
            }
            .fullScreenCover(isPresented: $scanning) {
                QRScannerView(onScan: { adopt($0); scanning = false }, cancel: { scanning = false })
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
                passkeys = item.hasPasskey ? await model.passkeys(of: item.id) : []
                if let secret = await model.secret(item.id) { password = secret.password; notes = secret.notes; totp = secret.totp }
            }
        }
        .interactiveDismissDisabled()
    }
}


// MARK: 確認コード（2FA）

/// 編集画面の 2FA の区画。
/// 未設定なら「QR を読む」を主役に、設定済みなら動くコードを見せる。
struct TotpSection: View {
    @Binding var totp: String
    @Binding var scanning: Bool
    @Binding var typing: Bool
    let adopt: (String) -> Void
    @State private var problem: String?

    var body: some View {
        Section {
            if totp.isEmpty {
                Button { scanning = true } label: {
                    Label("QR コードを読み取る", systemImage: "qrcode.viewfinder").font(.body.weight(.semibold))
                }
                HStack {
                    Label("コピーした秘密鍵を貼り付ける", systemImage: "doc.on.clipboard")
                    Spacer()
                    PasteButton(payloadType: String.self) { strings in
                        guard let text = strings.first?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty else { return }
                        accept(text)
                    }
                    .labelStyle(.iconOnly).buttonBorderShape(.capsule)
                }
                Button { typing.toggle() } label: { Label("秘密鍵を入力する", systemImage: "keyboard") }
                if typing {
                    TextField("例: JBSWY3DPEHPK3PXP", text: $totp)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        .font(.system(.body, design: .monospaced))
                }
            } else {
                TotpCard(secret: totp)
                Button { scanning = true } label: { Label("QR を読み取り直す", systemImage: "qrcode.viewfinder") }
                Button("2FA を外す", role: .destructive) { totp = ""; typing = false }
            }
            if let problem { Text(problem).font(.footnote).foregroundStyle(.red) }
        } header: {
            Text("確認コード（2FA）")
        } footer: {
            if totp.isEmpty {
                Text("サイトの 2 段階認証の設定に出る QR コードを読み取ります。QR を読めないときは、「セットアップキー」をコピーして貼り付けてください。")
            } else {
                Text("コードをタップするとコピーします（30 秒後にクリップボードから消します）。")
            }
        }
    }

    private func accept(_ text: String) {
        if (try? totpPreview(secret: text)) != nil { problem = nil; adopt(text) }
        else { problem = "これは 2FA の秘密鍵ではないようです。サイトの「セットアップキー」をコピーしてください。" }
    }
}

/// 動く確認コード。残り時間を輪で見せ、最後の 5 秒は赤にする。
struct TotpCard: View {
    @EnvironmentObject var model: AppModel
    let secret: String

    var body: some View {
        TimelineView(.periodic(from: .now, by: 1)) { _ in
            if let code = try? totpPreview(secret: secret) {
                let low = code.secondsLeft <= 5
                Button { model.copy(code.code, label: "確認コード", clearAfter: 30) } label: {
                    HStack(spacing: 14) {
                        Text(spaced(code.code))
                            .font(.system(size: 34, weight: .semibold, design: .monospaced))
                            .foregroundStyle(low ? Color.red : Color.primary)
                            .contentTransition(.numericText())
                        Spacer(minLength: 0)
                        ZStack {
                            Circle().stroke(.quaternary, lineWidth: 4)
                            Circle().trim(from: 0, to: Double(code.secondsLeft) / Double(code.period))
                                .stroke(low ? Color.red : Color.accentColor, style: StrokeStyle(lineWidth: 4, lineCap: .round))
                                .rotationEffect(.degrees(-90))
                                .animation(.linear(duration: 1), value: code.secondsLeft)
                            Text("\(code.secondsLeft)").font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                        }
                        .frame(width: 34, height: 34)
                    }
                    .padding(.vertical, 4)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("確認コード \(code.code)、残り \(code.secondsLeft) 秒。タップでコピー")
            } else {
                Label("この秘密鍵ではコードを作れません", systemImage: "exclamationmark.triangle").foregroundStyle(.red)
            }
        }
    }

    private func spaced(_ s: String) -> String {
        let h = s.count / 2
        return String(s.prefix(h)) + " " + String(s.dropFirst(h))
    }
}

/// otpauth://totp/発行元:アカウント?issuer=… から、題名とユーザー名の候補を取り出す。
struct OtpAuthLabel {
    var issuer = ""
    var account = ""

    init(_ text: String) {
        guard let url = URLComponents(string: text), url.scheme?.lowercased() == "otpauth" else { return }
        let label = url.path.removingPercentEncoding?.trimmingCharacters(in: CharacterSet(charactersIn: "/")) ?? ""
        let queryIssuer = url.queryItems?.first { $0.name.lowercased() == "issuer" }?.value ?? ""
        if let colon = label.firstIndex(of: ":") {
            issuer = queryIssuer.isEmpty ? String(label[..<colon]) : queryIssuer
            account = String(label[label.index(after: colon)...]).trimmingCharacters(in: .whitespaces)
        } else {
            issuer = queryIssuer
            account = label
        }
    }
}
