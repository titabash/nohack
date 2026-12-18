import SwiftUI
import UniformTypeIdentifiers

/// ほかのパスワードマネージャーからの移行。書き出したファイルを選び、中身を確かめてから取り込む。
///
/// ファイルはこの iPhone の中だけで読む（アプリの中に写しも作らない）。読んだ中身は Rust のコアが
/// メモリーにだけ持ち、取り込むか取りやめる（`importCancel()`）まで残る。
struct ImportView: View {
    enum Step: Equatable {
        case pick
        case reading
        case preview(ImportPreview)
        case done(UInt32)
    }

    /// 取り込み先。
    enum Destination: Hashable {
        /// この iPhone の Vault。
        case phone
        /// パソコンと共有の Vault。
        case shared
    }

    @EnvironmentObject var model: AppModel
    @EnvironmentObject var shared: SharedModel
    @Environment(\.dismiss) private var dismiss
    @State private var step: Step
    @State private var destination: Destination = .phone
    @State private var includeDuplicates = false
    @State private var choosing = false
    /// 手順を開いている移行元。
    @State private var expanded: String?
    @State private var problem: String?
    @State private var committing = false
    /// 画面を閉じたか。読んでいる途中で閉じたら、読み終えた中身をすぐ捨てる（参照なので、閉じたあとも確かめられる）。
    @State private var session = Session()
    private final class Session { var closed = false }
    @Environment(\.dynamicTypeSize) private var typeSize

    init(step: Step = .pick, destination: Destination = .phone, expanded: String? = nil) {
        _step = State(initialValue: step)
        _destination = State(initialValue: destination)
        _expanded = State(initialValue: expanded)
    }

    /// 取り込み先を選べるか（パソコンと鍵を分けて持っているとき）。
    private var canChooseDestination: Bool { shared.stage == .ready }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    switch step {
                    case .pick, .reading: pickContent
                    case .preview(let preview): previewContent(preview)
                    case .done(let count): doneContent(count)
                    }
                }
                .padding(.horizontal, 20).padding(.top, 4).padding(.bottom, 24)
            }
            .scrollBounceBehavior(.basedOnSize)
            .vaultBackground()
            .safeAreaInset(edge: .bottom) { bottomBar }
            .navigationTitle(navigationTitle)
            .navigationBarTitleDisplayMode(.inline)
            .toolbarBackground(.hidden, for: .navigationBar)
            .toolbar {
                if !isDone {
                    ToolbarItem(placement: .cancellationAction) {
                        Button("キャンセル") { close() }.foregroundStyle(Brand.muted).disabled(committing)
                    }
                }
            }
            .fileImporter(isPresented: $choosing, allowedContentTypes: Self.types, allowsMultipleSelection: false) { result in
                switch result {
                case .success(let urls): if let url = urls.first { read(url) }
                case .failure: problem = String(localized: "ファイルを読めませんでした。")
                }
            }
        }
        .presentationBackground(Brand.bg)
        .interactiveDismissDisabled(committing)
        // どの閉じ方でも、確かめ待ちを捨てる（取り込んだあとは、もう残っていない）。
        .onDisappear { session.closed = true; importCancel() }
    }

    private var isDone: Bool { if case .done = step { return true } else { return false } }

    /// 選べるファイルの種類。1PUX（1Password）は種類が登録されていないので、データ全般も選べるようにする。
    private static let types: [UTType] = [.commaSeparatedText, .json, .zip, .plainText, .data]

    private var navigationTitle: LocalizedStringKey {
        switch step {
        // 画面の中に大きな見出しがあるので、上の帯には出さない。
        case .pick, .reading: return ""
        case .preview: return "取り込む前の確認"
        case .done: return ""
        }
    }

    // MARK: ファイルを選ぶ

    @ViewBuilder
    private var pickContent: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("ほかのパスワードマネージャーから移行").font(.title2.bold()).foregroundStyle(Brand.text)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityAddTraits(.isHeader)
            Text("いま使っている製品で書き出したファイルを選んでください。形式は自動で見分けます。")
                .font(.subheadline).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
        }
        HStack(alignment: .top, spacing: 12) {
            IconBox(systemName: "lock.shield", size: 30)
            Text("ファイルはこの iPhone の中だけで読みます。どこにも送りません。")
                .font(.subheadline).foregroundStyle(Brand.text).fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(14)
        .vaultCard(radius: Brand.radius)
        .accessibilityElement(children: .combine)

        if let problem { NoticeRow(text: problem) }

        if canChooseDestination { destinationSection }

        VaultSection(header: "書き出し方", footer: "書き出したファイルは、iCloud Drive など「ファイル」アプリから見える場所に保存してください。") {
            _VariadicView.Tree(DividedLayout()) {
                ForEach(ImportSource.all) { source in sourceRow(source) }
            }
        }
    }

    private var destinationSection: some View {
        VaultSection(header: "取り込み先", footer: shared.unlocked ? nil : "パソコンと共有の Vault は、ロックを解除すると選べます。") {
            _VariadicView.Tree(DividedLayout()) {
                destinationRow(.phone, icon: "iphone", title: "この iPhone", detail: "\(model.items.count) 件", enabled: true)
                destinationRow(.shared, icon: "laptopcomputer.and.iphone", title: "パソコンと共有",
                               detail: shared.unlocked ? "\(shared.itemCount) 件" : nil, enabled: shared.unlocked)
            }
        }
    }

    private func destinationRow(_ value: Destination, icon: String, title: LocalizedStringKey, detail: LocalizedStringKey?, enabled: Bool) -> some View {
        let on = destination == value
        return Button { destination = value } label: {
            HStack(spacing: 12) {
                IconBox(systemName: icon, tint: on ? Brand.brandText : Brand.muted, background: on ? Brand.brandSoft : Brand.surface3)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.body.weight(.semibold)).foregroundStyle(Brand.text)
                    if let detail { Text(detail).font(.footnote).foregroundStyle(Brand.muted) }
                }
                Spacer(minLength: 8)
                Image(systemName: on ? "checkmark.circle.fill" : "circle")
                    .font(.title3).foregroundStyle(on ? Brand.brandText : Brand.ghost)
                    .accessibilityHidden(true)
            }
            .padding(.horizontal, 16).padding(.vertical, 12)
            .frame(minHeight: 56)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(!enabled || step == .reading)
        .opacity(enabled ? 1 : 0.45)
        .accessibilityAddTraits(on ? .isSelected : [])
    }

    private func sourceRow(_ source: ImportSource) -> some View {
        let open = expanded == source.id
        return VStack(alignment: .leading, spacing: 0) {
            Button {
                withAnimation(.snappy(duration: 0.2)) { expanded = open ? nil : source.id }
            } label: {
                HStack(spacing: 12) {
                    ItemMark(title: source.name, brand: BrandLookup.icon(for: source.site), size: 32)
                    Text(source.name).font(.body.weight(.semibold)).foregroundStyle(Brand.text)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Image(systemName: "chevron.down").font(.footnote.weight(.semibold)).foregroundStyle(Brand.faint)
                        .rotationEffect(.degrees(open ? 180 : 0))
                        .accessibilityHidden(true)
                }
                .padding(.horizontal, 16).padding(.vertical, 10)
                .frame(minHeight: 54)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityHint(open ? Text("書き出し方を閉じる") : Text("書き出し方を見る"))
            if open {
                Text(source.steps)
                    .font(.subheadline).foregroundStyle(Brand.muted)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .padding(.leading, typeSize.isAccessibilitySize ? 16 : 60).padding(.trailing, 16).padding(.bottom, 14)
            }
        }
    }

    // MARK: 取り込む前の確認

    @ViewBuilder
    private func previewContent(_ p: ImportPreview) -> some View {
        let newCount = p.total - p.duplicates
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .top, spacing: 12) {
                IconBox(systemName: "checkmark", size: 30)
                Text("\(p.source) から \(p.total) 件を読みました").font(.headline).foregroundStyle(Brand.text)
                    .fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .accessibilityAddTraits(.isHeader)
            }
            stats(new: newCount, existing: p.duplicates, totp: p.withTotp)
            if canChooseDestination {
                Label {
                    Text(destination == .shared ? LocalizedStringKey("取り込み先: パソコンと共有") : LocalizedStringKey("取り込み先: この iPhone"))
                } icon: {
                    Image(systemName: destination == .shared ? "laptopcomputer.and.iphone" : "iphone").foregroundStyle(Brand.brandText)
                }
                .font(.footnote).foregroundStyle(Brand.muted)
            }
            if p.skipped > 0 {
                note("カード・住所など、ログイン情報とメモ以外の \(p.skipped) 件は取り込みません。")
            }
            if p.merged > 0 {
                note("ファイルの中で重なっていた \(p.merged) 件は 1 つにまとめました。")
            }
        }
        .padding(16)
        .vaultCard()

        if let problem { NoticeRow(text: problem) }

        if p.duplicates > 0 {
            Toggle(isOn: $includeDuplicates) {
                Text("すでにある項目（サイトとユーザー名が同じ）も、別の項目として取り込む")
                    .font(.subheadline).foregroundStyle(Brand.text).fixedSize(horizontal: false, vertical: true)
            }
            .tint(Brand.brand)
            .padding(.horizontal, 16).padding(.vertical, 12)
            .vaultCard(radius: Brand.radius)
            .disabled(committing)
        }

        VStack(alignment: .leading, spacing: 10) {
            SectionLabel(text: "読んだ項目", count: Int(p.total)).padding(.horizontal, 4)
            LazyVStack(spacing: 0) {
                ForEach(Array(p.samples.enumerated()), id: \.offset) { index, sample in
                    if index > 0 { Rectangle().fill(Color.white.opacity(0.06)).frame(height: 1).padding(.leading, 64) }
                    sampleRow(sample)
                }
                let more = Int(p.total) - p.samples.count
                if more > 0 {
                    Rectangle().fill(Color.white.opacity(0.06)).frame(height: 1)
                    Text("ほか \(UInt32(more)) 件").font(.footnote).foregroundStyle(Brand.muted)
                        .frame(maxWidth: .infinity).padding(.vertical, 14)
                }
            }
            .vaultCard()
        }
    }

    private func stats(new: UInt32, existing: UInt32, totp: UInt32) -> some View {
        let items: [(UInt32, LocalizedStringKey)] = [(new, "新しい項目"), (existing, "すでにある"), (totp, "2FA つき")]
        return HStack(spacing: 8) {
            ForEach(items.indices, id: \.self) { i in
                VStack(spacing: 2) {
                    Text(items[i].0, format: .number).font(.title2.bold().monospacedDigit())
                        .foregroundStyle(i == 0 ? Brand.brandText : Brand.text)
                    Text(items[i].1).font(.caption).foregroundStyle(Brand.muted).multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity).padding(.vertical, 10)
                .background(Brand.surface2, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .accessibilityElement(children: .combine)
            }
        }
    }

    private func note(_ text: LocalizedStringKey) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: "info.circle").font(.footnote).foregroundStyle(Brand.faint).accessibilityHidden(true)
            Text(text).font(.footnote).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
        }
    }

    private func sampleRow(_ sample: ImportSample) -> some View {
        let dim = sample.duplicate && !includeDuplicates
        let sub: String = switch (sample.username.isEmpty, sample.host.isEmpty) {
        case (false, false): "\(sample.username) · \(sample.host)"
        case (false, true): sample.username
        case (true, false): sample.host
        case (true, true): String(localized: "メモの項目")
        }
        return HStack(spacing: 12) {
            ItemMark(title: sample.title, brand: BrandLookup.icon(for: sample.host), size: 36)
            VStack(alignment: .leading, spacing: 2) {
                Text(verbatim: sample.title.isEmpty ? sample.host : sample.title)
                    .font(.subheadline.weight(.semibold)).foregroundStyle(Brand.text).lineLimit(1)
                Text(verbatim: sub).font(.footnote).foregroundStyle(Brand.muted).lineLimit(1).truncationMode(.middle)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            if sample.duplicate {
                Text("すでにある").font(.caption2.weight(.bold)).foregroundStyle(Brand.muted)
                    .padding(.horizontal, 8).padding(.vertical, 4)
                    .background(Brand.surface3, in: Capsule())
                    .fixedSize()
            }
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
        .opacity(dim ? 0.45 : 1)
        .accessibilityElement(children: .combine)
    }

    // MARK: 取り込んだ

    @ViewBuilder
    private func doneContent(_ count: UInt32) -> some View {
        VStack(spacing: 0) {
            VaultRing(size: 88, systemName: "checkmark")
            Text("\(count) 件を取り込みました").font(.title2.bold()).foregroundStyle(Brand.text)
                .multilineTextAlignment(.center).padding(.top, 12)
                .accessibilityAddTraits(.isHeader)
            Text(destination == .shared ? LocalizedStringKey("パソコンと共有の Vault に入りました。") : LocalizedStringKey("この iPhone の Vault に入りました。"))
                .font(.subheadline).foregroundStyle(Brand.muted).multilineTextAlignment(.center).padding(.top, 6)
        }
        .frame(maxWidth: .infinity)
        VStack(alignment: .leading, spacing: 10) {
            Label("書き出したファイルを削除してください", systemImage: "exclamationmark.triangle.fill")
                .font(.subheadline.weight(.semibold)).foregroundStyle(Brand.warn)
            Text("書き出したファイルには、パスワードがそのまま入っています。「ファイル」アプリで削除し、「最近削除した項目」からも消してください。")
                .font(.subheadline).foregroundStyle(Brand.text).fixedSize(horizontal: false, vertical: true)
            Text("前のパスワードマネージャーのデータは、NoHack で使えることを確かめてから消すと安心です。")
                .font(.subheadline).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
        }
        .padding(16)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Brand.warnSoft, in: RoundedRectangle(cornerRadius: Brand.radius, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: Brand.radius, style: .continuous).strokeBorder(Brand.warn.opacity(0.25)))
    }

    // MARK: 下のボタン

    @ViewBuilder
    private var bottomBar: some View {
        VStack(spacing: 4) {
            switch step {
            case .pick, .reading:
                let reading = step == .reading
                Button { problem = nil; choosing = true } label: {
                    if reading {
                        Label { Text("読んでいます…") } icon: { ProgressView().tint(Brand.onBrand) }
                    } else {
                        Label("ファイルを選ぶ", systemImage: "doc.badge.plus")
                    }
                }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(reading)
                // 文字を大きくしているときは、中身に場所を譲る（選べる形式は、選ぶ画面で分かる）。
                if !typeSize.isAccessibilitySize {
                    Text("CSV・JSON・1PUX・zip").font(.caption).foregroundStyle(Brand.faint).padding(.top, 6)
                }
            case .preview(let p):
                let count = includeDuplicates ? p.total : p.total - p.duplicates
                Button { commit() } label: {
                    if committing {
                        Label { Text("取り込んでいます…") } icon: { ProgressView().tint(Brand.onBrand) }
                    } else {
                        Text("\(count) 件を取り込む")
                    }
                }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(count == 0 || committing)
                Button("ファイルを選び直す") { importCancel(); problem = nil; step = .pick }
                    .buttonStyle(QuietButtonStyle())
                    .disabled(committing)
            case .done:
                Button("一覧へ") { dismiss() }.buttonStyle(PrimaryButtonStyle())
            }
        }
        .padding(.horizontal, 20).padding(.top, 12).padding(.bottom, 8)
        .background { BottomFade() }
    }

    // MARK: 処理

    private func close() {
        importCancel()
        dismiss()
    }

    /// 選んだファイルを読み、取り込む前の確認を作る。ファイルは開いた場所から直接読み、写しは作らない。
    private func read(_ url: URL) {
        problem = nil
        step = .reading
        includeDuplicates = false
        let existing = destination == .shared ? shared.items : model.items
        Task {
            let result = await Task.detached(priority: .userInitiated) { () -> Result<ImportPreview, Error> in
                Result { try Self.preview(url, existing: existing) }
            }.value
            // 読んでいる間に閉じられていたら、確かめ待ちを捨てる。
            guard !session.closed, step == .reading else { importCancel(); return }
            switch result {
            case .success(let preview):
                step = .preview(preview)
            case .failure(let error):
                step = .pick
                if case .Failed(let message)? = error as? MobileError { problem = message }
                else if let error = error as? ReadFailure { problem = error.message }
                else { problem = String(localized: "ファイルを読めませんでした。") }
            }
        }
    }

    private struct ReadFailure: Error { let message: String }

    /// 画面のスレッドの外で呼ぶ。読んだ中身は、コアに渡したら 0 で塗りつぶす。
    nonisolated private static func preview(_ url: URL, existing: [Item]) throws -> ImportPreview {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        var data = Data()
        var readError: Error?
        var coordinationError: NSError?
        // iCloud Drive などのファイルは、まだ端末に無いことがある。読む前に取り寄せてもらう（写しは作らない）。
        NSFileCoordinator().coordinate(readingItemAt: url, options: [.withoutChanges], error: &coordinationError) { at in
            do {
                let size = (try at.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
                // コアの上限（64 MB）を超えるものは、メモリーに読み込む前に断る。
                if size > 64 * 1024 * 1024 {
                    throw ReadFailure(message: String(localized: "ファイルが大きすぎます。書き出したファイルをそのまま選んでください。"))
                }
                data = try Data(contentsOf: at, options: [.uncached])
            } catch {
                readError = error
            }
        }
        if let readError { throw readError }
        if coordinationError != nil { throw ReadFailure(message: String(localized: "ファイルを読めませんでした。")) }
        defer { data.resetBytes(in: 0..<data.count) }
        return try importPreview(data: data, existing: existing)
    }

    private func commit() {
        guard case .preview = step, !committing else { return }
        committing = true
        problem = nil
        let include = includeDuplicates
        let target = destination
        Task {
            let result = target == .shared
                ? await shared.importCommit(includeDuplicates: include)
                : await model.importCommit(includeDuplicates: include)
            committing = false
            switch result {
            case .success(let count):
                UINotificationFeedbackGenerator().notificationOccurred(.success)
                step = .done(count)
            case .failure(let failure):
                // 確かめ待ちはコアが手放していることがあるので、選び直してもらう。
                if let message = failure.message { problem = message }
            }
        }
    }
}

/// 移行元の製品と、書き出しの手順（パソコンの NoHack と同じ文に、iPhone での置き場所を添える）。
struct ImportSource: Identifiable {
    let id: String
    let name: String
    let site: String
    let steps: String

    static var all: [ImportSource] {
        [
            ImportSource(id: "1password", name: "1Password", site: "https://1password.com",
                         steps: String(localized: "パソコンの 1Password のアプリで「ファイル」→「書き出す」を開き、アカウントを選んで「1PUX」で書き出します。iPhone のアプリからは書き出せません。")),
            ImportSource(id: "bitwarden", name: "Bitwarden", site: "https://bitwarden.com",
                         steps: String(localized: "Bitwarden のアプリで「設定」→「保管庫」→「保管庫のエクスポート」を開き、形式に「.json」（暗号化なし）を選んで「ファイル」に保存します。パソコンや Web 版では「ツール」→「保管庫のエクスポート」です。")),
            ImportSource(id: "chrome", name: "Chrome / Edge / Brave", site: "https://google.com",
                         steps: String(localized: "iPhone の Chrome では、メニューの「パスワード マネージャー」→「設定」→「パスワードをエクスポート」で「ファイル」に保存できます。パソコンの Chrome は「設定」→「自動入力とパスワード」→「Google パスワード マネージャー」→「設定」→「パスワードをエクスポート」、Edge は「設定」→「パスワード」の「…」→「パスワードのエクスポート」です。")),
            ImportSource(id: "apple", name: String(localized: "Apple のパスワード / Safari"), site: "https://apple.com",
                         steps: String(localized: "Mac の「パスワード」アプリで「ファイル」→「すべてのパスワードをファイルに書き出す」を選び、iCloud Drive などに保存します。iPhone の「パスワード」アプリからの移行には、まだ対応していません。")),
            ImportSource(id: "firefox", name: "Firefox", site: "https://firefox.com",
                         steps: String(localized: "パソコンの Firefox でアドレスバーに about:logins と入れ、右上の「…」→「パスワードをエクスポート」を選びます。")),
            ImportSource(id: "lastpass", name: "LastPass", site: "https://lastpass.com",
                         steps: String(localized: "Web の LastPass の保管庫で「詳細オプション」→「エクスポート」を選び、CSV を保存します。")),
            ImportSource(id: "dashlane", name: "Dashlane", site: "https://dashlane.com",
                         steps: String(localized: "Web の Dashlane の「設定」→「データのエクスポート」で CSV を書き出します（zip のまま選べます）。")),
            ImportSource(id: "proton", name: "Proton Pass", site: "https://proton.me",
                         steps: String(localized: "Proton Pass の「設定」→「エクスポート」で、暗号化しない形式（CSV または JSON）を選びます。")),
            ImportSource(id: "keepassxc", name: "KeePassXC", site: "https://keepassxc.org",
                         steps: String(localized: "パソコンの KeePassXC で「データベース」→「エクスポート」→「CSV ファイル」を選びます。")),
            ImportSource(id: "other", name: String(localized: "そのほか（CSV）"), site: "",
                         steps: String(localized: "多くの製品は CSV で書き出せます。1 行目に「name」「url」「username」「password」などの見出しがあれば読めます。")),
        ]
    }
}
