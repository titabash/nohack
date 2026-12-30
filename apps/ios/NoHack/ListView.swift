import SwiftUI

struct ListView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var approval: ApprovalModel
    @EnvironmentObject var shared: SharedModel
    @EnvironmentObject var inbox: TransferInbox
    @State private var query = ""
    @FocusState private var searching: Bool
    /// 開いている共有の項目（詳細の画面）。
    @State private var openShared: String?
    /// ほかのパスワードマネージャーからの移行の画面。
    @State private var importing = false
    /// 端末間の同期の画面。
    @State private var syncing = false

    private func matching(_ items: [Item]) -> [Item] {
        let q = query.lowercased()
        guard !q.isEmpty else { return items }
        return items.filter {
            $0.title.lowercased().contains(q) || $0.username.lowercased().contains(q) || $0.url.lowercased().contains(q)
        }
    }

    private var filtered: [Item] { matching(model.items) }
    private var sharedFiltered: [Item] { matching(shared.items) }
    /// パソコンと共有している項目の区画を出すか（パソコンと鍵を分けて持っているとき）。
    private var showShared: Bool { shared.stage == .ready }
    /// 検索して、どちらの区画にも一致する項目がない。
    private var noMatch: Bool {
        !query.isEmpty && filtered.isEmpty && (!showShared || (shared.unlocked && sharedFiltered.isEmpty))
    }

    var body: some View {
        NavigationStack {
            Group {
                if model.items.isEmpty && !showShared {
                    VStack(spacing: 0) {
                        header.padding(.horizontal, 20).padding(.top, 8)
                        if model.recoveryPending { recoveryBanner.padding(.horizontal, 20).padding(.top, 14) }
                        if syncTrouble { syncRow.padding(.horizontal, 20).padding(.top, 14) }
                        Spacer()
                        VStack(spacing: 0) {
                            VaultRing(size: 88, systemName: "key.fill")
                            Text("まだ項目がありません").font(.title3.bold()).foregroundStyle(Brand.text).padding(.top, 12)
                            Text("ログイン情報を追加すると、ここに並びます。").font(.subheadline).foregroundStyle(Brand.muted)
                                .multilineTextAlignment(.center).padding(.top, 8)
                            Button { model.startDraft(nil) } label: { Label("最初の項目を追加", systemImage: "plus") }
                                .buttonStyle(PrimaryButtonStyle()).frame(maxWidth: 300).padding(.top, 24)
                            Button { importing = true } label: { Text("ほかのパスワードマネージャーから移行") }
                                .buttonStyle(SecondaryButtonStyle()).frame(maxWidth: 300).padding(.top, 10)
                            Button { syncing = true } label: { Text("端末間の同期") }
                                .buttonStyle(QuietButtonStyle()).padding(.top, 6)
                        }
                        .padding(.horizontal, 32)
                        Spacer()
                        Spacer()
                    }
                } else {
                    List {
                        Section {
                            VStack(alignment: .leading, spacing: 14) {
                                header
                                if model.recoveryPending { recoveryBanner }
                                if syncTrouble { syncRow }
                                searchField
                                chips
                            }
                            .listRowInsets(EdgeInsets(top: 8, leading: 20, bottom: 4, trailing: 20))
                            .listRowBackground(Color.clear).listRowSeparator(.hidden)
                        }
                        .listSectionSeparator(.hidden)
                        Section {
                            ForEach(filtered, id: \.id) { item in
                                Row(item: item) { model.startDraft(item) }
                                    .listRowInsets(EdgeInsets(top: 2, leading: 12, bottom: 2, trailing: 8))
                                    .listRowBackground(Color.clear).listRowSeparator(.hidden)
                            }
                        } header: {
                            if !filtered.isEmpty {
                                SectionLabel(text: showShared ? "この iPhone" : (query.isEmpty ? "すべての項目" : "検索結果"), count: filtered.count)
                                    .padding(.leading, 4).padding(.top, 10)
                            }
                        }
                        .listSectionSeparator(.hidden)
                        if showShared && !(shared.unlocked && !query.isEmpty && sharedFiltered.isEmpty) {
                            SharedListSection(items: sharedFiltered, searching: !query.isEmpty) { openShared = $0.id }
                        }
                        if query.isEmpty {
                            Section {
                                VStack(spacing: 10) {
                                    if !syncTrouble { syncRow }
                                    importRow
                                }
                                    .listRowInsets(EdgeInsets(top: 18, leading: 20, bottom: 24, trailing: 20))
                                    .listRowBackground(Color.clear).listRowSeparator(.hidden)
                            }
                            .listSectionSeparator(.hidden)
                        }
                    }
                    .listStyle(.plain)
                    .environment(\.defaultMinListHeaderHeight, 1)
                    .scrollContentBackground(.hidden)
                    .scrollDismissesKeyboard(.immediately)
                    .overlay {
                        if noMatch {
                            VStack(spacing: 6) {
                                Image(systemName: "magnifyingglass").font(.title2).foregroundStyle(Brand.faint)
                                Text("一致する項目がありません").font(.subheadline.weight(.medium)).foregroundStyle(Brand.text).padding(.top, 6)
                                Text("別の言葉で探してみてください。").font(.footnote).foregroundStyle(Brand.muted)
                            }
                            .accessibilityElement(children: .combine)
                            .padding(.top, 120)
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .vaultBackground()
            .navigationTitle("NoHack")
            .toolbar(.hidden, for: .navigationBar)
            // 書きかけは AppModel が持つ（裏に回って施錠されても残り、解錠するとここへ戻る）。
            // 閉じるのは、編集画面が `endDraft()` を呼んだときだけ。
            .sheet(item: Binding(get: { model.draft }, set: { _ in })) { draft in EditView(draft: draft) }
            .navigationDestination(item: $openShared) { id in SharedItemView(id: id) }
            .sheet(isPresented: $importing) { importSheet }
            .sheet(isPresented: $syncing) { DeviceSyncView() }
            // ほかのアプリから直接受け取るものが届いたら（解錠の前に届いたものも）、移行の画面で引き取る。
            .onChange(of: inbox.pending) { _, pending in if pending != nil { importing = true } }
            .onAppear { if inbox.pending != nil { importing = true } }
            .refreshable { await model.reload(); await shared.reloadIfChanged() }
            #if DEBUG
            .task {
                if Preview.name == "shared-item" || Preview.name == "shared-item-error" { openShared = Preview.sharedItems[0].id }
                if Preview.name == "shared-edit" { model.startDraft(Preview.sharedItems[0], shared: true) }
                if Preview.name == "edit" { model.startDraft(Preview.items[0]) }
                if Preview.name == "edit-new" || Preview.name == "scanner" { model.startDraft(nil) }
                if Preview.name?.hasPrefix("import") == true { importing = true }
                if Preview.name?.hasPrefix("sync") == true { syncing = true }
            }
            #endif
        }
    }

    /// 移行の画面。見た目の確認では、見本の段階から始める。
    @ViewBuilder
    private var importSheet: some View {
        #if DEBUG
        if let name = Preview.name, name.hasPrefix("import") {
            ImportView(step: Preview.importStep, destination: Preview.importDestination, expanded: name == "import-steps" ? "apple" : nil,
                       choice: Preview.importChoice, incoming: Preview.importIncoming, direct: Preview.importDirectDone)
        } else {
            ImportView()
        }
        #else
        ImportView()
        #endif
    }

    /// 復旧に使うデータを預け切れていないときの知らせ。押すと、預け先がそろったかを確かめ直す。
    /// 利用者が保存するものはない。
    private var recoveryBanner: some View {
        Button { Task { await model.retryRecovery() } } label: {
            HStack(spacing: 12) {
                IconBox(systemName: "exclamationmark.triangle.fill", tint: Brand.warn, background: Brand.warnSoft, size: 32)
                VStack(alignment: .leading, spacing: 2) {
                    Text("復旧の備えがまだです").font(.subheadline.weight(.semibold)).foregroundStyle(Brand.warn)
                    Text("iCloud キーチェーンをオンにしてください。タップすると、確かめ直します。").font(.footnote).foregroundStyle(Brand.muted)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(Brand.faint)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, 14).padding(.vertical, 12)
            .background(Brand.warnSoft, in: RoundedRectangle(cornerRadius: Brand.radius, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Brand.radius, style: .continuous).strokeBorder(Brand.warn.opacity(0.25)))
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain).disabled(model.busy)
        .accessibilityHint("確かめ直す")
    }

    /// 外された・端末の一覧が変わった・同期が止まったとき。一覧のいちばん上で知らせる。
    private var syncTrouble: Bool {
        model.sync.state == "removed" || !model.sync.notices.isEmpty || model.sync.peers.contains(where: \.split)
    }

    /// 端末間の同期の入り口。ふだんは一覧の下、異変があるときは上に出す。
    private var syncRow: some View {
        let trouble = syncTrouble
        return Button { model.error = nil; syncing = true } label: {
            HStack(spacing: 12) {
                IconBox(systemName: trouble ? "exclamationmark.triangle.fill" : "laptopcomputer.and.iphone", tint: trouble ? Brand.warn : Brand.muted,
                        background: trouble ? Brand.warnSoft : Brand.surface3, size: 32)
                VStack(alignment: .leading, spacing: 2) {
                    Text("端末間の同期").font(.subheadline.weight(.semibold)).foregroundStyle(Brand.text)
                    Group {
                        if model.sync.state != "removed" && !model.sync.notices.isEmpty { Text("端末の一覧が変わりました。確かめてください。") }
                        else if trouble { Text("同期が止まっています。") }
                        else if model.sync.peers.isEmpty { Text("ほかの端末でも、同じ項目を開けるようにします。") }
                        else { Text("\(model.sync.peers.count) 台と同期しています。") }
                    }
                    .font(.footnote).foregroundStyle(trouble ? Brand.warn : Brand.muted)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(Brand.faint)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, 14).padding(.vertical, 12)
            .vaultCard(radius: Brand.radius)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    /// 一覧のいちばん下の、移行の入り口。
    private var importRow: some View {
        Button { importing = true } label: {
            HStack(spacing: 12) {
                IconBox(systemName: "square.and.arrow.down", tint: Brand.muted, background: Brand.surface3, size: 32)
                VStack(alignment: .leading, spacing: 2) {
                    Text("ほかのパスワードマネージャーから移行").font(.subheadline.weight(.semibold)).foregroundStyle(Brand.text)
                    Text("書き出したファイルを、この iPhone の中で読み込みます。").font(.footnote).foregroundStyle(Brand.muted)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(Brand.faint)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, 14).padding(.vertical, 12)
            .vaultCard(radius: Brand.radius)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    /// 印と「NoHack」、右にロック・承認・追加のボタン。
    private var header: some View {
        HStack(spacing: 10) {
            SmallMark(size: 30)
            Text("NoHack").font(.title2.bold()).foregroundStyle(Brand.text).lineLimit(1).minimumScaleFactor(0.7)
                .dynamicTypeSize(...DynamicTypeSize.xxxLarge)
                .accessibilityAddTraits(.isHeader)
            Spacer(minLength: 8)
            Button { model.lockNow(manual: true) } label: { Image(systemName: "lock") }
                .buttonStyle(IconButtonStyle()).accessibilityLabel("今すぐロック")
            ApprovalButton()
            Button { model.startDraft(nil) } label: { Image(systemName: "plus") }
                .buttonStyle(IconButtonStyle(filled: true)).accessibilityLabel("項目を追加")
        }
    }

    private var searchField: some View {
        HStack(spacing: 9) {
            Image(systemName: "magnifyingglass").font(.body.weight(.medium)).foregroundStyle(Brand.faint).accessibilityHidden(true)
            TextField("", text: $query, prompt: Text("検索").foregroundColor(Brand.faint))
                .font(.body).foregroundStyle(Brand.text)
                .textInputAutocapitalization(.never).autocorrectionDisabled()
                .submitLabel(.search)
                .focused($searching)
            if !query.isEmpty {
                Button { query = "" } label: {
                    Image(systemName: "xmark.circle.fill").foregroundStyle(Brand.faint).frame(width: 44, height: 44).contentShape(Rectangle())
                }
                .buttonStyle(.borderless).accessibilityLabel("検索語を消す")
                .padding(.trailing, -12)
            }
        }
        .padding(.horizontal, 14)
        .frame(minHeight: 46)
        .background(Color(red: 0.063, green: 0.078, blue: 0.082), in: RoundedRectangle(cornerRadius: Brand.radius, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: Brand.radius, style: .continuous).strokeBorder(searching ? Brand.brandLine : Brand.line))
        .contentShape(Rectangle())
        .onTapGesture { searching = true }
    }

    /// いまの守りの状態（本当に成り立っているものだけ）。
    private var chips: some View {
        ScrollView(.horizontal, showsIndicators: false) {
            HStack(spacing: 8) {
                StatusChip(systemName: "faceid", text: "Face ID で保護")
                if approval.state == .paired { StatusChip(systemName: "laptopcomputer", text: "パソコンと接続中") }
                if shared.stage == .ready { StatusChip(systemName: "key.horizontal", text: "鍵を分けて保管") }
            }
        }
        .scrollBounceBehavior(.basedOnSize, axes: .horizontal)
    }
}

struct Row: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var sharedModel: SharedModel
    let item: Item
    /// パソコンと共有している項目か（秘密はパソコンの協力を得て開く）。
    var shared = false
    let open: () -> Void
    @Environment(\.dynamicTypeSize) private var typeSize

    @ViewBuilder
    private var tags: some View {
        if item.hasPasskey { ItemTag(text: String(localized: "PASSKEY", comment: "Small all-caps badge on a list row")).accessibilityLabel("パスキーあり") }
        if item.hasTotp { ItemTag(text: "2FA").accessibilityLabel("確認コードあり") }
    }

    var body: some View {
        HStack(spacing: 13) {
            ItemMark(item: item, size: 40)
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: 6) {
                    Text(item.title).font(.body.weight(.semibold)).foregroundStyle(Brand.text).lineLimit(1)
                    if !typeSize.isAccessibilitySize { tags }
                }
                Text(item.username.isEmpty ? String(localized: "ユーザー名なし") : item.username).lineLimit(1).truncationMode(.middle)
                    .font(.footnote).foregroundStyle(Color(red: 0.455, green: 0.514, blue: 0.541))
                if typeSize.isAccessibilitySize, item.hasPasskey || item.hasTotp {
                    HStack(spacing: 6) { tags }
                }
            }
            Spacer(minLength: 4)
            if working {
                // 共有の項目は、パソコンの返事を待つ間（数秒かかることがある）、進み具合を出す。
                ProgressView().tint(Brand.brandText).frame(width: 44, height: 44)
                    .accessibilityLabel("パソコンの返事を待っています")
            } else {
                if item.hasTotp {
                    Button(action: copyCode) {
                        Image(systemName: "number").font(.system(size: 16, weight: .semibold)).frame(width: 44, height: 44).contentShape(Rectangle())
                    }
                    .buttonStyle(.borderless).foregroundStyle(Brand.muted).accessibilityLabel("確認コードをコピー")
                }
                Button(action: copyPassword) {
                    Image(systemName: "key").font(.system(size: 16, weight: .semibold)).frame(width: 44, height: 44).contentShape(Rectangle())
                }
                .buttonStyle(.borderless).foregroundStyle(Brand.muted).accessibilityLabel("パスワードをコピー")
            }
        }
        .padding(.vertical, 7).padding(.leading, 8)
        .contentShape(Rectangle())
        .onTapGesture(perform: open)
        .contextMenu {
            Button("ユーザー名をコピー") { model.copy(item.username, label: String(localized: "ユーザー名"), clearAfter: 60) }
                .disabled(item.username.isEmpty)
            Button("パスワードをコピー", action: copyPassword).disabled(working)
            if item.hasTotp { Button("確認コードをコピー", action: copyCode).disabled(working) }
        }
    }

    private var working: Bool { shared && sharedModel.working.contains(item.id) }

    private func copyPassword() {
        Task {
            if shared {
                if let message = await sharedModel.copyPassword(item.id, model: model) { model.error = message }
            } else {
                await model.copyPassword(item.id)
            }
        }
    }

    private func copyCode() {
        Task {
            if shared {
                if let message = await sharedModel.copyCode(item.id, model: model) { model.error = message }
            } else {
                await model.copyCode(item.id)
            }
        }
    }
}

struct EditView: View {
    @EnvironmentObject var model: AppModel
    @EnvironmentObject var shared: SharedModel
    @ObservedObject var draft: Draft

    private var item: Item? { draft.item }
    @State private var scanning = false
    @State private var typingSecret = false
    @State private var passkeys: [PasskeyInfo] = []
    @State private var removing: PasskeyInfo?
    @State private var showPassword = false
    @State private var confirmDelete = false
    /// 共有の項目を保存・削除している（パソコンに知らせるまで待つ）。
    @State private var saving = false
    @Environment(\.dynamicTypeSize) private var typeSize

    private var busy: Bool { draft.shared ? saving : model.busy }

    /// 読み取った（貼り付けた）秘密鍵を取り込み、空欄なら題名とユーザー名も補う。
    private func adopt(_ text: String) {
        draft.totp = text
        let label = OtpAuthLabel(text)
        if draft.title.isEmpty { draft.title = label.issuer }
        if draft.username.isEmpty { draft.username = label.account }
    }

    var body: some View {
        NavigationStack {
            Form {
                Group {
                if draft.loadFailed {
                    Section {
                        Text("この項目のパスワードを読み込めませんでした。読み込めると、保存できます。").font(.footnote).foregroundStyle(Brand.danger)
                        if let problem = draft.problem { Text(problem).font(.footnote).foregroundStyle(Brand.muted) }
                        Button("もう一度読み込む") { Task { await load() } }
                            .foregroundStyle(Brand.brandText).disabled(busy || (item.map { shared.working.contains($0.id) } ?? false))
                    }
                } else if let problem = draft.problem {
                    Section { Text(problem).font(.footnote).foregroundStyle(Brand.danger) }
                }
                if draft.shared && !draft.loaded && !draft.loadFailed {
                    Section { WaitingRow(text: "パソコンから読み込んでいます") }
                }
                Section {
                    field("題名") { TextField("例: GitHub", text: $draft.title) }
                    field("ユーザー名") {
                        TextField("メールアドレスなど", text: $draft.username).textInputAutocapitalization(.never).autocorrectionDisabled()
                    }
                    field("URL") {
                        TextField("https://", text: $draft.url).keyboardType(.URL).textInputAutocapitalization(.never).autocorrectionDisabled()
                    }
                } footer: {
                    if draft.shared { Text("パソコンと共有する項目です。保存すると、パソコンにもすぐ反映されます。").foregroundStyle(Brand.faint) }
                }
                Section {
                    HStack(spacing: 4) {
                        Group {
                            if showPassword { TextField("パスワード", text: $draft.password).font(.system(.body, design: .monospaced)) }
                            else { SecureField("パスワード", text: $draft.password) }
                        }
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        Button { showPassword.toggle() } label: {
                            Image(systemName: showPassword ? "eye.slash" : "eye").frame(width: 44, height: 44).contentShape(Rectangle())
                        }
                        .buttonStyle(.borderless).foregroundStyle(Brand.muted).accessibilityLabel(showPassword ? "隠す" : "表示")
                        .padding(.vertical, -10).padding(.trailing, -8)
                    }
                    Button { draft.password = model.generate(); showPassword = true } label: { Label("パスワードを生成", systemImage: "wand.and.stars") }
                        .foregroundStyle(Brand.brandText)
                } header: { FormHeader(text: "パスワード") }
                TotpSection(totp: $draft.totp, scanning: $scanning, typing: $typingSecret, adopt: adopt)
                if let item, !draft.shared, !passkeys.isEmpty {
                    Section {
                        ForEach(passkeys, id: \.credentialId) { info in
                            HStack {
                                Label {
                                    Text(info.userName.isEmpty ? info.rpId : String(localized: "\(info.rpId)（\(info.userName)）"))
                                } icon: { Image(systemName: "person.badge.key.fill").foregroundStyle(Brand.brandText) }
                                    .lineLimit(1).truncationMode(.middle)
                                Spacer()
                                Button(role: .destructive) { removing = info } label: {
                                    Image(systemName: "trash").frame(width: 44, height: 44).contentShape(Rectangle())
                                }
                                .buttonStyle(.borderless).foregroundStyle(Brand.danger).accessibilityLabel("このパスキーを削除")
                                .padding(.vertical, -10).padding(.trailing, -8)
                            }
                        }
                    } header: { FormHeader(text: "パスキー") } footer: {
                        Text("サイトで削除しても、ここには残ります。不要なものはここで削除してください。").foregroundStyle(Brand.faint)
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
                Section { TextEditor(text: $draft.notes).frame(minHeight: 80).scrollContentBackground(.hidden) } header: { FormHeader(text: "メモ") }
                if let item, !draft.shared { PastValuesSection(itemId: item.id) }
                if item != nil {
                    Section {
                        Button("この項目を削除", role: .destructive) { confirmDelete = true }.frame(maxWidth: .infinity)
                            .foregroundStyle(Brand.danger)
                    }
                }
                }
                .vaultRows()
                .foregroundStyle(Brand.text)
            }
            .vaultList()
            .navigationTitle(draft.shared ? (item == nil ? "共有の項目を追加" : "共有の項目を編集") : (item == nil ? "項目を追加" : "項目を編集"))
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("キャンセル") { model.endDraft() }.foregroundStyle(Brand.muted) }
                ToolbarItem(placement: .confirmationAction) {
                    Button {
                        Task {
                            let form = ItemForm(title: draft.title, username: draft.username, url: draft.url, password: draft.password, notes: draft.notes, totp: draft.totp)
                            if draft.shared {
                                await finish { await shared.save(id: item?.id, form: form) }
                            } else if await model.save(id: item?.id, form: form) {
                                model.endDraft()
                            }
                        }
                    } label: {
                        if saving { ProgressView().tint(Brand.brandText) } else { Text("保存") }
                    }
                    .fontWeight(.semibold)
                    .foregroundStyle(draft.title.isEmpty || !draft.loaded ? Brand.faint : Brand.brandText)
                    // 既存の項目は、秘密を読み込めるまで保存させない（空のパスワード・メモ・2FA で上書きしないため）。
                    .disabled(busy || draft.title.isEmpty || !draft.loaded)
                }
            }
            .fullScreenCover(isPresented: $scanning) {
                QRScannerView(onScan: { adopt($0); scanning = false }, cancel: { scanning = false })
            }
            .confirmationDialog("この項目を削除しますか？", isPresented: $confirmDelete, titleVisibility: .visible) {
                Button("削除", role: .destructive) {
                    guard let item else { return }
                    if draft.shared {
                        Task { await finish { await shared.delete(item.id) } }
                    } else {
                        Task { if await model.delete(item.id) { model.endDraft() } }
                    }
                }
            }
            .task {
                #if DEBUG
                if Preview.name == "scanner" { scanning = true; return }
                if Preview.active, let item {
                    draft.password = "sample-password"; draft.totp = Preview.totpSecret; draft.loaded = true
                    passkeys = [PasskeyInfo(itemId: item.id, credentialId: Data([1]), rpId: "github.com", userName: "octo-dev", userHandle: Data())]
                    return
                }
                #endif
                // 既存の項目は、編集画面を開いたときにだけ秘密を読み込む（書きかけに戻ったときは、読み直さない）。
                await load()
            }
        }
        .interactiveDismissDisabled()
    }

    /// 既存の項目の秘密（とパスキー）を読み込む。共有の項目は、パソコンの協力を得て開く。
    private func load() async {
        guard draft.shared else { passkeys = await model.loadDraft(); return }
        guard let item, !draft.loaded else { return }
        draft.loadFailed = false
        draft.problem = nil
        switch await shared.secret(item.id) {
        case .success(let secret):
            draft.password = secret.password
            draft.notes = secret.notes
            draft.totp = secret.totp
            draft.loaded = true
        case .failure(let failure):
            draft.loadFailed = true
            draft.problem = failure.message
        }
    }

    /// 共有の項目の保存・削除。うまくいけば閉じ、失敗したらコアの知らせをこの画面に出す。
    private func finish(_ work: () async -> Result<Void, SharedModel.Failure>) async {
        saving = true
        draft.problem = nil
        let result = await work()
        saving = false
        switch result {
        case .success: model.endDraft()
        case .failure(let failure): draft.problem = failure.message
        }
    }

    /// 入力欄の 1 行。左に見出しを置き、入力した後でも何の欄か分かるようにする。
    private func field<Content: View>(_ label: LocalizedStringKey, @ViewBuilder content: () -> Content) -> some View {
        Group {
            if typeSize.isAccessibilitySize {
                // 文字を大きくしているときは、見出しを上に置く（横に並べると見出しが縦に折れる）。
                VStack(alignment: .leading, spacing: 4) {
                    Text(label).font(.subheadline).foregroundStyle(Brand.faint)
                    content()
                }
            } else {
                HStack(spacing: 12) {
                    Text(label).font(.subheadline).foregroundStyle(Brand.faint).frame(width: 84, alignment: .leading)
                    content()
                }
            }
        }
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
                .foregroundStyle(Brand.brandText)
                HStack {
                    Label { Text("セットアップキーを貼り付ける") } icon: { Image(systemName: "doc.on.clipboard").foregroundStyle(Brand.brandText) }
                    Spacer()
                    PasteButton(payloadType: String.self) { strings in
                        guard let text = strings.first?.trimmingCharacters(in: .whitespacesAndNewlines), !text.isEmpty else { return }
                        accept(text)
                    }
                    .labelStyle(.iconOnly).buttonBorderShape(.capsule).tint(Brand.brand)
                }
                Button { typing.toggle() } label: { Label("セットアップキーを入力する", systemImage: "keyboard") }
                    .foregroundStyle(Brand.brandText)
                if typing {
                    TextField("例: JBSWY3DPEHPK3PXP", text: $totp)
                        .textInputAutocapitalization(.never).autocorrectionDisabled()
                        .font(.system(.body, design: .monospaced))
                }
            } else {
                TotpCard(secret: totp)
                Button { scanning = true } label: { Label("QR を読み取り直す", systemImage: "qrcode.viewfinder") }
                    .foregroundStyle(Brand.brandText)
                Button("2FA を外す", role: .destructive) { totp = ""; typing = false }
                    .foregroundStyle(Brand.danger)
            }
            if let problem { Text(problem).font(.footnote).foregroundStyle(Brand.danger) }
        } header: {
            FormHeader(text: "確認コード（2FA）")
        } footer: {
            Group {
                if totp.isEmpty {
                    Text("サイトの 2 段階認証の QR コードを読み取ります。読めないときは「セットアップキー」を使います。")
                } else {
                    Text("コードをタップするとコピーします。30 秒後に消去します。")
                }
            }
            .foregroundStyle(Brand.faint)
        }
    }

    private func accept(_ text: String) {
        if (try? totpPreview(secret: text)) != nil { problem = nil; adopt(text) }
        else { problem = String(localized: "2FA のセットアップキーではないようです。サイトの「セットアップキー」をコピーしてください。") }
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
                Button { model.copy(code.code, label: String(localized: "確認コード"), clearAfter: 30) } label: {
                    HStack(spacing: 14) {
                        Text(spaced(code.code))
                            .font(.system(size: 34, weight: .semibold, design: .monospaced))
                            .foregroundStyle(low ? Brand.danger : Brand.brandText)
                            .contentTransition(.numericText())
                        Spacer(minLength: 0)
                        ZStack {
                            Circle().stroke(Brand.surface3, lineWidth: 4)
                            Circle().trim(from: 0, to: Double(code.secondsLeft) / Double(code.period))
                                .stroke(low ? Brand.danger : Brand.brand, style: StrokeStyle(lineWidth: 4, lineCap: .round))
                                .rotationEffect(.degrees(-90))
                                .animation(.linear(duration: 1), value: code.secondsLeft)
                            Text(code.secondsLeft, format: .number).font(.caption.monospacedDigit()).foregroundStyle(Brand.muted)
                        }
                        .frame(width: 34, height: 34)
                    }
                    .padding(.vertical, 4)
                }
                .buttonStyle(.plain)
                .accessibilityLabel("確認コード \(code.code)、残り \(code.secondsLeft) 秒。タップでコピー")
            } else {
                Label("このキーではコードを作れません", systemImage: "exclamationmark.triangle").foregroundStyle(Brand.danger)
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

/// 編集画面の「以前の値」。2 台で別々に変えて、採用されなかったパスワードなどもここから取り出せる。
private struct PastValuesSection: View {
    @EnvironmentObject var model: AppModel
    let itemId: String
    @State private var values: [PastValue]?
    @State private var shown: Set<Int> = []

    var body: some View {
        Section {
            if let values {
                if values.isEmpty { Text("以前の値はありません。").font(.footnote).foregroundStyle(Brand.muted) }
                ForEach(Array(values.enumerated()), id: \.offset) { index, past in
                    VStack(alignment: .leading, spacing: 4) {
                        Text(verbatim: "\(label(past.field)) · \(Date(timeIntervalSince1970: TimeInterval(past.at)).formatted(date: .abbreviated, time: .shortened))")
                            .font(.footnote).foregroundStyle(Brand.muted)
                        HStack {
                            Text(verbatim: shown.contains(index) ? past.value : "••••••••").font(.system(.body, design: .monospaced))
                                .frame(maxWidth: .infinity, alignment: .leading)
                            Button(shown.contains(index) ? "隠す" : "表示") { shown.formSymmetricDifference([index]) }
                                .buttonStyle(.borderless).foregroundStyle(Brand.brandText)
                            Button("コピー") { model.copy(past.value, label: label(past.field)) }
                                .buttonStyle(.borderless).foregroundStyle(Brand.brandText)
                        }
                    }
                }
            } else {
                Button("以前の値を見る") { Task { values = await model.itemHistory(itemId) } }.foregroundStyle(Brand.brandText).disabled(model.busy)
            }
        } header: { FormHeader(text: "以前の値") }
    }

    private func label(_ field: String) -> String {
        switch field {
        case "password": String(localized: "パスワード")
        case "totp": String(localized: "2 段階認証のセットアップキー")
        case "notes": String(localized: "メモ")
        default: String(localized: "ユーザー名")
        }
    }
}
