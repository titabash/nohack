import SwiftUI
import UniformTypeIdentifiers

/// ほかのパスワードマネージャーからの移行。書き出したファイルを選ぶか、前のアプリから直接受け取り
/// （iOS 26 以降）、中身と今の項目との違いを確かめてから取り込む。
///
/// ファイルはこの iPhone の中だけで読む（アプリの中に写しも作らない）。直接受け取った中身も、メモリーの
/// 中だけで扱う。読んだ中身は Rust のコアがメモリーにだけ持ち、取り込むか取りやめる（`importCancel()`）まで残る。
struct ImportView: View {
    enum Step: Equatable {
        case pick
        case reading
        /// 前のアプリから直接受け取る（受け取り先を選んでから受け取る）。
        case receive
        case receiving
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
    @EnvironmentObject var inbox: TransferInbox
    @Environment(\.dismiss) private var dismiss
    @State private var step: Step
    @State private var destination: Destination = .phone
    /// パスワードが違う項目（共有の Vault では、同じサイト・ユーザー名の項目）の扱い。
    @State private var choice: ImportChoice
    @State private var choosing = false
    /// 手順を開いている移行元。
    @State private var expanded: String?
    @State private var problem: String?
    @State private var committing = false
    /// 直接受け取るもの（受け取り先を選んでいる間だけ持つ。受け取ったら手放す）。
    @State private var incoming: TransferInbox.Incoming?
    /// 直接受け取ったものを取り込んでいる（終わりの画面の案内を変える）。
    @State private var direct = false
    /// 画面を閉じたか。読んでいる途中で閉じたら、読み終えた中身をすぐ捨てる（参照なので、閉じたあとも確かめられる）。
    @State private var session = Session()
    private final class Session { var closed = false }
    @Environment(\.dynamicTypeSize) private var typeSize

    init(step: Step = .pick, destination: Destination = .phone, expanded: String? = nil, choice: ImportChoice = .keepBoth,
         incoming: TransferInbox.Incoming? = nil, direct: Bool = false) {
        _step = State(initialValue: step)
        _destination = State(initialValue: destination)
        _expanded = State(initialValue: expanded)
        _choice = State(initialValue: choice)
        _incoming = State(initialValue: incoming)
        if case .preview(let p) = step { _direct = State(initialValue: p.direct) } else { _direct = State(initialValue: direct) }
    }

    /// 取り込み先を選べるか（パソコンと鍵を分けて持っているとき）。
    private var canChooseDestination: Bool { shared.stage == .ready }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading, spacing: 20) {
                    switch step {
                    case .pick, .reading: pickContent
                    case .receive, .receiving: receiveContent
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
        .interactiveDismissDisabled(committing || step == .receiving)
        // 前のアプリから直接受け取るものが届いたら、引き取る（開いている間に届いたときも）。
        .task { takeIncoming() }
        .onChange(of: inbox.pending) { _, _ in takeIncoming() }
        // どの閉じ方でも、確かめ待ちを捨てる（取り込んだあとは、もう残っていない）。
        .onDisappear { session.closed = true; importCancel() }
    }

    private var isDone: Bool { if case .done = step { return true } else { return false } }

    /// 選べるファイルの種類。1PUX（1Password）は種類が登録されていないので、データ全般も選べるようにする。
    private static let types: [UTType] = [.commaSeparatedText, .json, .zip, .plainText, .data]

    private var navigationTitle: LocalizedStringKey {
        switch step {
        // 画面の中に大きな見出しがあるので、上の帯には出さない。
        case .pick, .reading, .receive, .receiving: return ""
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
        .disabled(!enabled || step == .reading || step == .receiving)
        .opacity(enabled ? 1 : 0.45)
        .accessibilityAddTraits(on ? .isSelected : [])
    }

    /// iOS 26 以降なら、前のアプリから直接受け取れる製品に案内を添える。
    private var directAvailable: Bool {
        if #available(iOS 26.0, *) { return true } else { return false }
    }

    private func sourceRow(_ source: ImportSource) -> some View {
        let open = expanded == source.id
        let direct = directAvailable ? source.direct : nil
        return VStack(alignment: .leading, spacing: 0) {
            Button {
                withAnimation(.snappy(duration: 0.2)) { expanded = open ? nil : source.id }
            } label: {
                HStack(spacing: 12) {
                    ItemMark(title: source.name, brand: BrandLookup.icon(for: source.site), size: 32)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(source.name).font(.body.weight(.semibold)).foregroundStyle(Brand.text)
                        if direct != nil {
                            Text("直接移せます").font(.caption.weight(.semibold)).foregroundStyle(Brand.brandText)
                        }
                    }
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
                VStack(alignment: .leading, spacing: 10) {
                    if let direct {
                        HStack(alignment: .firstTextBaseline, spacing: 8) {
                            Image(systemName: "arrow.right.circle.fill").font(.footnote).foregroundStyle(Brand.brandText)
                                .accessibilityHidden(true)
                            Text(direct).font(.subheadline).foregroundStyle(Brand.text)
                                .fixedSize(horizontal: false, vertical: true)
                        }
                        .padding(12)
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .background(Brand.brandSoft, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                        .accessibilityElement(children: .combine)
                    }
                    Text(source.steps)
                        .font(.subheadline).foregroundStyle(Brand.muted)
                        .fixedSize(horizontal: false, vertical: true)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(.leading, typeSize.isAccessibilitySize ? 16 : 60).padding(.trailing, 16).padding(.bottom, 14)
            }
        }
    }

    // MARK: 直接受け取る

    @ViewBuilder
    private var receiveContent: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("ほかのアプリから受け取ります").font(.title2.bold()).foregroundStyle(Brand.text)
                .fixedSize(horizontal: false, vertical: true)
                .accessibilityAddTraits(.isHeader)
            Text("パスワード・パスキー・2FA・メモを、ファイルを使わずに受け取ります。取り込む前に、中身を確かめられます。")
                .font(.subheadline).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
        }
        HStack(alignment: .top, spacing: 12) {
            IconBox(systemName: "lock.shield", size: 30)
            Text("受け取った中身は、この iPhone の中だけで扱います。どこにも送らず、ファイルにも残しません。")
                .font(.subheadline).foregroundStyle(Brand.text).fixedSize(horizontal: false, vertical: true)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(14)
        .vaultCard(radius: Brand.radius)
        .accessibilityElement(children: .combine)

        if let problem { NoticeRow(text: problem) }

        if incoming != nil && canChooseDestination && shared.unlocked {
            destinationSection
            if destination == .shared {
                note("パソコンと共有の Vault には、パスキーを保存できません。パスキーも移すときは「この iPhone」を選んでください。")
                    .padding(.horizontal, 4)
            }
        }
    }

    // MARK: 取り込む前の確認

    @ViewBuilder
    private func previewContent(_ p: ImportPreview) -> some View {
        VStack(alignment: .leading, spacing: 16) {
            HStack(alignment: .top, spacing: 12) {
                IconBox(systemName: p.direct ? "arrow.down" : "checkmark", size: 30)
                VStack(alignment: .leading, spacing: 2) {
                    Text(p.direct ? "\(p.source) から直接受け取りました" : "\(p.source) から \(p.total) 件を読みました")
                        .font(.headline).foregroundStyle(Brand.text)
                        .fixedSize(horizontal: false, vertical: true)
                        .accessibilityAddTraits(.isHeader)
                    if p.direct {
                        Text("\(p.total) 件。ファイルは使っていません。").font(.footnote).foregroundStyle(Brand.muted)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            stats(p)
            if (p.passkeys > 0 && !p.passkeysUnsupported) || p.withTotp > 0 {
                HStack(spacing: 16) {
                    if p.passkeys > 0 && !p.passkeysUnsupported {
                        Label { Text("パスキー \(p.passkeys) 件") } icon: { Image(systemName: "person.badge.key.fill").foregroundStyle(Brand.brandText) }
                    }
                    if p.withTotp > 0 {
                        Label { Text("2FA つき \(p.withTotp) 件") } icon: { Image(systemName: "clock.badge.checkmark").foregroundStyle(Brand.brandText) }
                    }
                }
                .font(.footnote).foregroundStyle(Brand.muted)
            }
            if canChooseDestination {
                Label {
                    Text(destination == .shared ? LocalizedStringKey("取り込み先: パソコンと共有") : LocalizedStringKey("取り込み先: この iPhone"))
                } icon: {
                    Image(systemName: destination == .shared ? "laptopcomputer.and.iphone" : "iphone").foregroundStyle(Brand.brandText)
                }
                .font(.footnote).foregroundStyle(Brand.muted)
            }
            if p.update > 0 {
                note("すでにある項目には、2FA・メモ・パスキーなど足りない情報だけを足します。今の値は変えません。")
            }
            if p.skipped > 0 {
                note("カード・住所など、ログイン情報とメモ以外の \(p.skipped) 件は取り込みません。")
            }
            if p.merged > 0 {
                note(p.direct ? "受け取った中で重なっていた \(p.merged) 件は 1 つにまとめました。" : "ファイルの中で重なっていた \(p.merged) 件は 1 つにまとめました。")
            }
        }
        .padding(16)
        .vaultCard()

        if p.passkeysUnsupported { passkeyWarning(p) }

        if let problem { NoticeRow(text: problem) }

        if p.conflict > 0 { conflictSection(p) }

        VStack(alignment: .leading, spacing: 10) {
            SectionLabel(text: p.direct ? "受け取った項目" : "読んだ項目", count: Int(p.total)).padding(.horizontal, 4)
            LazyVStack(spacing: 0) {
                ForEach(Array(p.samples.enumerated()), id: \.offset) { index, sample in
                    if index > 0 { Rectangle().fill(Color.white.opacity(0.06)).frame(height: 1).padding(.leading, 64) }
                    sampleRow(sample, passkeysUnsupported: p.passkeysUnsupported)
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

    /// 違いの数。0 のものは出さない（何もなければ「新しい項目 0」だけ）。
    private func stats(_ p: ImportPreview) -> some View {
        var tiles: [(UInt32, LocalizedStringKey, Color)] = []
        if p.newItems > 0 { tiles.append((p.newItems, "新しい項目", Brand.brandText)) }
        if p.update > 0 { tiles.append((p.update, "足りない情報を足す", Brand.text)) }
        if p.same > 0 { tiles.append((p.same, "変わらない", Brand.muted)) }
        if p.conflict > 0 { tiles.append((p.conflict, destination == .shared ? "同じサイト・ユーザー名" : "パスワードが違う", Brand.warn)) }
        if tiles.isEmpty { tiles.append((0, "新しい項目", Brand.brandText)) }
        // 4 つなら 2 列 × 2 段、それ以外は 3 列まで。
        let columns = tiles.count == 4 ? 2 : min(tiles.count, 3)
        return LazyVGrid(columns: Array(repeating: GridItem(.flexible(), spacing: 8), count: columns), spacing: 8) {
            ForEach(tiles.indices, id: \.self) { i in
                VStack(spacing: 2) {
                    Text(tiles[i].0, format: .number).font(.title2.bold().monospacedDigit())
                        .foregroundStyle(tiles[i].2)
                    Text(tiles[i].1).font(.caption).foregroundStyle(Brand.muted).multilineTextAlignment(.center)
                        .fixedSize(horizontal: false, vertical: true)
                }
                .padding(.vertical, 10).padding(.horizontal, 4)
                // 数字の高さをそろえる（見出しが 2 行になる札があっても）。
                .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .top)
                .background(Brand.surface2, in: RoundedRectangle(cornerRadius: 12, style: .continuous))
                .accessibilityElement(children: .combine)
            }
        }
    }

    /// 共有の Vault を選んだのに、パスキーが入っているとき。
    private func passkeyWarning(_ p: ImportPreview) -> some View {
        VStack(alignment: .leading, spacing: 6) {
            Label("パスキーは取り込めません", systemImage: "exclamationmark.triangle.fill")
                .font(.subheadline.weight(.semibold)).foregroundStyle(Brand.warn)
            Text(p.direct
                 ? "パソコンと共有の Vault には、パスキーを保存できません。パスキーも移すには、前のアプリでもう一度書き出し、取り込み先に「この iPhone」を選んでください。"
                 : "パソコンと共有の Vault には、パスキーを保存できません。パスキーも取り込むには、「ファイルを選び直す」から取り込み先に「この iPhone」を選んでください。")
                .font(.footnote).foregroundStyle(Brand.text).fixedSize(horizontal: false, vertical: true)
        }
        .padding(14)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Brand.warnSoft, in: RoundedRectangle(cornerRadius: Brand.radius, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: Brand.radius, style: .continuous).strokeBorder(Brand.warn.opacity(0.25)))
    }

    /// パスワードが違う項目（共有の Vault では、同じサイト・ユーザー名の項目）の扱いを選ぶ。
    private func conflictSection(_ p: ImportPreview) -> some View {
        let isShared = destination == .shared
        return VaultSection(header: isShared ? "同じサイト・ユーザー名の項目（\(p.conflict) 件）" : "パスワードが違う項目（\(p.conflict) 件）",
                            footer: isShared ? "パソコンと共有の Vault では、パスワードまでは比べられません。" : nil) {
            _VariadicView.Tree(DividedLayout()) {
                choiceRow(.keepBoth, title: "両方残す", detail: "取り込んだものを、別の項目として足します。")
                choiceRow(.useImported, title: "取り込んだ方にする", detail: "今の項目を取り込んだ内容にします。今のパスワードは、その項目のメモに残します。")
                choiceRow(.keepCurrent, title: "今のままにする",
                          detail: isShared ? "今の項目は変えません。" : "今の項目は変えません。取り込んだ方にだけあるパスキーは足します。")
            }
        }
    }

    private func choiceRow(_ value: ImportChoice, title: LocalizedStringKey, detail: LocalizedStringKey) -> some View {
        let on = choice == value
        return Button { choice = value } label: {
            HStack(alignment: .top, spacing: 12) {
                Image(systemName: on ? "checkmark.circle.fill" : "circle")
                    .font(.title3).foregroundStyle(on ? Brand.brandText : Brand.ghost)
                    .accessibilityHidden(true)
                VStack(alignment: .leading, spacing: 2) {
                    Text(title).font(.body.weight(.semibold)).foregroundStyle(Brand.text)
                    Text(detail).font(.footnote).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(.horizontal, 16).padding(.vertical, 12)
            .frame(minHeight: 56)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .disabled(committing)
        .accessibilityElement(children: .combine)
        .accessibilityAddTraits(on ? [.isButton, .isSelected] : .isButton)
    }

    private func note(_ text: LocalizedStringKey) -> some View {
        HStack(alignment: .firstTextBaseline, spacing: 8) {
            Image(systemName: "info.circle").font(.footnote).foregroundStyle(Brand.faint).accessibilityHidden(true)
            Text(text).font(.footnote).foregroundStyle(Brand.muted).fixedSize(horizontal: false, vertical: true)
        }
    }

    private func sampleRow(_ sample: ImportSample, passkeysUnsupported: Bool) -> some View {
        // 変わらないもの・今のままにするものは薄くする。
        let dim = sample.status == .same || (sample.status == .conflict && choice == .keepCurrent && !(sample.passkey && !passkeysUnsupported))
        let sub: String = switch (sample.username.isEmpty, sample.host.isEmpty) {
        case (false, false): "\(sample.username) · \(sample.host)"
        case (false, true): sample.username
        case (true, false): sample.host
        case (true, true): String(localized: "メモの項目")
        }
        return HStack(spacing: 12) {
            ItemMark(title: sample.title, brand: BrandLookup.icon(for: sample.host), size: 36)
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 6) {
                    Text(verbatim: sample.title.isEmpty ? sample.host : sample.title)
                        .font(.subheadline.weight(.semibold)).foregroundStyle(Brand.text).lineLimit(1)
                    if sample.passkey {
                        Image(systemName: "person.badge.key.fill").font(.caption)
                            .foregroundStyle(passkeysUnsupported ? Brand.ghost : Brand.brandText)
                            .accessibilityLabel(Text("パスキーあり"))
                    }
                }
                Text(verbatim: sub).font(.footnote).foregroundStyle(Brand.muted).lineLimit(1).truncationMode(.middle)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
            statusPill(sample.status)
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
        .opacity(dim ? 0.45 : 1)
        .accessibilityElement(children: .combine)
    }

    @ViewBuilder
    private func statusPill(_ status: ImportStatus) -> some View {
        switch status {
        case .new: EmptyView()
        case .update: pill("情報を足す", tint: Brand.brandText, background: Brand.brandSoft)
        case .same: pill("変わらない", tint: Brand.muted, background: Brand.surface3)
        case .conflict:
            pill(destination == .shared ? "すでにある" : "パスワードが違う", tint: Brand.warn, background: Brand.warnSoft)
        }
    }

    private func pill(_ text: LocalizedStringKey, tint: Color, background: Color) -> some View {
        Text(text).font(.caption2.weight(.bold)).foregroundStyle(tint)
            .padding(.horizontal, 8).padding(.vertical, 4)
            .background(background, in: Capsule())
            .fixedSize()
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
        if direct {
            // 直接受け取ったときは、消すファイルが無い。
            HStack(alignment: .top, spacing: 12) {
                IconBox(systemName: "info", size: 30)
                Text("前のパスワードマネージャーのデータは、NoHack で使えることを確かめてから消すと安心です。")
                    .font(.subheadline).foregroundStyle(Brand.text).fixedSize(horizontal: false, vertical: true)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            .padding(14)
            .vaultCard(radius: Brand.radius)
        } else {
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
    }

    // MARK: 下のボタン

    /// 選んだ扱いで、実際に足す・書き換える数（変わらないものは数えない）。
    private func changeCount(_ p: ImportPreview) -> UInt32 {
        p.newItems + p.update + (choice == .keepCurrent ? 0 : p.conflict)
    }

    /// 取り込めるものがあるか。「今のままにする」でも、パスキーは足すことがある。
    private func canCommit(_ p: ImportPreview) -> Bool {
        changeCount(p) > 0 || (p.conflict > 0 && p.passkeys > 0 && !p.passkeysUnsupported)
    }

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
            case .receive, .receiving:
                if incoming != nil || step == .receiving {
                    Button { receive() } label: {
                        if step == .receiving {
                            Label { Text("受け取っています…") } icon: { ProgressView().tint(Brand.onBrand) }
                        } else {
                            Label("受け取る", systemImage: "arrow.down")
                        }
                    }
                    .buttonStyle(PrimaryButtonStyle())
                    .disabled(step == .receiving)
                } else {
                    // 受け取れなかった。ファイルからの移行に切り替えられる。
                    Button("閉じる") { close() }.buttonStyle(PrimaryButtonStyle())
                    Button("ファイルから移行する") { problem = nil; step = .pick }
                        .buttonStyle(QuietButtonStyle())
                }
            case .preview(let p):
                let count = changeCount(p)
                Button { commit() } label: {
                    if committing {
                        Label { Text("取り込んでいます…") } icon: { ProgressView().tint(Brand.onBrand) }
                    } else if !canCommit(p) {
                        Text("取り込むものはありません")
                    } else if count == 0 {
                        Text("パスキーを足す")
                    } else {
                        Text("取り込む（\(count) 件）")
                    }
                }
                .buttonStyle(PrimaryButtonStyle())
                .disabled(!canCommit(p) || committing)
                if !p.direct {
                    Button("ファイルを選び直す") { importCancel(); problem = nil; choice = .keepBoth; step = .pick }
                        .buttonStyle(QuietButtonStyle())
                        .disabled(committing)
                }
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

    /// 前のアプリから直接受け取るものを引き取る。取り込み先を選べるときは選んでもらい、選べないときはすぐ受け取る。
    private func takeIncoming() {
        guard let next = inbox.pending, !committing, step != .receiving, step != .reading else { return }
        inbox.pending = nil
        importCancel()
        incoming = next
        problem = nil
        choice = .keepBoth
        direct = true
        step = .receive
        // 取り込み先を選べないときは、この iPhone にすぐ受け取る。
        if !(canChooseDestination && shared.unlocked) { destination = .phone; receive() }
    }

    /// 受け取り番号から中身を取り出し、取り込み先と突き合わせる。中身はコアに渡したら 0 で塗りつぶす。
    private func receive() {
        guard let source = incoming, step != .receiving else { return }
        // 受け取り番号は 1 度しか使えない。失敗しても、もう一度は試さない。
        incoming = nil
        problem = nil
        step = .receiving
        Task {
            guard #available(iOS 26.0, *) else { step = .receive; return }
            var data: Data
            do {
                data = try await TransferInbox.fetch(source)
            } catch {
                guard !session.closed else { return }
                step = .receive
                problem = String(localized: "受け取れませんでした。前のアプリでもう一度書き出し、書き出し先に NoHack を選んでください。")
                return
            }
            let result = await makePreview(&data)
            show(result, back: .receive)
        }
    }

    /// 選んだファイルを読み、取り込む前の確認を作る。ファイルは開いた場所から直接読み、写しは作らない。
    private func read(_ url: URL) {
        problem = nil
        step = .reading
        choice = .keepBoth
        direct = false
        Task {
            var loaded = await Task.detached(priority: .userInitiated) { () -> Result<Data, Error> in
                Result { try Self.load(url) }
            }.value
            var data: Data
            switch loaded {
            case .success(let read): data = read
            case .failure(let error):
                guard !session.closed, step == .reading else { return }
                step = .pick
                if let error = error as? ReadFailure { problem = error.message } else { problem = String(localized: "ファイルを読めませんでした。") }
                return
            }
            // 中身への参照を 1 つにする（塗りつぶしが、元の中身に届くように）。
            loaded = .success(Data())
            let result = await makePreview(&data)
            show(result, back: .pick)
        }
    }

    /// 読んだ中身を取り込み先の Vault と突き合わせる。渡し終えたら、中身を 0 で塗りつぶす。
    private func makePreview(_ data: inout Data) async -> Result<ImportPreview, SharedModel.Failure> {
        // ほかに参照を残さない（残すと、塗りつぶしが写しに対して行われ、元の中身が残る）。
        let result = destination == .shared ? await shared.importPreview(data: data) : await model.importPreview(data: data)
        data.resetBytes(in: 0..<data.count)
        return result
    }

    private func show(_ result: Result<ImportPreview, SharedModel.Failure>, back: Step) {
        // 読んでいる間に閉じられていたら、確かめ待ちを捨てる。
        guard !session.closed, step == .reading || step == .receiving else { importCancel(); return }
        switch result {
        case .success(let preview):
            step = .preview(preview)
        case .failure(let failure):
            step = back
            problem = failure.message ?? String(localized: "読めませんでした。")
        }
    }

    private struct ReadFailure: Error { let message: String }

    /// 画面のスレッドの外で呼ぶ。ファイルの中身を読む（写しは作らない）。
    nonisolated private static func load(_ url: URL) throws -> Data {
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
        if let readError { data.resetBytes(in: 0..<data.count); throw readError }
        if coordinationError != nil { throw ReadFailure(message: String(localized: "ファイルを読めませんでした。")) }
        return data
    }

    private func commit() {
        guard case .preview = step, !committing else { return }
        committing = true
        problem = nil
        let conflicts = choice
        let target = destination
        Task {
            let result = target == .shared
                ? await shared.importCommit(conflicts: conflicts)
                : await model.importCommit(conflicts: conflicts)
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
    /// iOS 26 以降で、前のアプリから直接移せるときの案内（ファイルを使わない。パスキーも移る）。
    var direct: String? = nil

    /// 前のアプリの「ほかのアプリに書き出す」から直接移す案内（Apple 以外の製品）。
    private static func directSteps(_ name: String) -> String {
        String(localized: "iOS 26 以降は、iPhone の \(name) のアプリで「別のアプリに書き出す」を選び、書き出し先に NoHack を選ぶと、パスキーも含めて直接移せます。ファイルは使いません。")
    }

    static var all: [ImportSource] {
        [
            // iPhone でいちばん多い移行元。iOS 26 以降は直接移せる。
            ImportSource(id: "apple", name: String(localized: "Apple のパスワード / Safari"), site: "https://apple.com",
                         steps: String(localized: "Mac の「パスワード」アプリで「ファイル」→「すべてのパスワードをファイルに書き出す」を選び、iCloud Drive などに保存します。"),
                         direct: String(localized: "iOS 26 以降は、iPhone の「パスワード」アプリで右上の「…」→「データを別のアプリに書き出す」を選び、書き出し先に NoHack を選ぶと、パスキーも含めて直接移せます。ファイルは使いません。")),
            ImportSource(id: "1password", name: "1Password", site: "https://1password.com",
                         steps: String(localized: "パソコンの 1Password のアプリで「ファイル」→「書き出す」を開き、アカウントを選んで「1PUX」で書き出します。"),
                         direct: directSteps("1Password")),
            ImportSource(id: "bitwarden", name: "Bitwarden", site: "https://bitwarden.com",
                         steps: String(localized: "Bitwarden のアプリで「設定」→「保管庫」→「保管庫のエクスポート」を開き、形式に「.json」（暗号化なし）を選んで「ファイル」に保存します。パソコンや Web 版では「ツール」→「保管庫のエクスポート」です。"),
                         direct: directSteps("Bitwarden")),
            ImportSource(id: "chrome", name: "Chrome / Edge / Brave", site: "https://google.com",
                         steps: String(localized: "iPhone の Chrome では、メニューの「パスワード マネージャー」→「設定」→「パスワードをエクスポート」で「ファイル」に保存できます。パソコンの Chrome は「設定」→「自動入力とパスワード」→「Google パスワード マネージャー」→「設定」→「パスワードをエクスポート」、Edge は「設定」→「パスワード」の「…」→「パスワードのエクスポート」です。")),
            ImportSource(id: "firefox", name: "Firefox", site: "https://firefox.com",
                         steps: String(localized: "パソコンの Firefox でアドレスバーに about:logins と入れ、右上の「…」→「パスワードをエクスポート」を選びます。")),
            ImportSource(id: "lastpass", name: "LastPass", site: "https://lastpass.com",
                         steps: String(localized: "Web の LastPass の保管庫で「詳細オプション」→「エクスポート」を選び、CSV を保存します。")),
            ImportSource(id: "dashlane", name: "Dashlane", site: "https://dashlane.com",
                         steps: String(localized: "Web の Dashlane の「設定」→「データのエクスポート」で CSV を書き出します（zip のまま選べます）。"),
                         direct: directSteps("Dashlane")),
            ImportSource(id: "proton", name: "Proton Pass", site: "https://proton.me",
                         steps: String(localized: "Proton Pass の「設定」→「エクスポート」で、暗号化しない形式（CSV または JSON）を選びます。")),
            ImportSource(id: "keepassxc", name: "KeePassXC", site: "https://keepassxc.org",
                         steps: String(localized: "パソコンの KeePassXC で「データベース」→「エクスポート」→「CSV ファイル」を選びます。")),
            ImportSource(id: "other", name: String(localized: "そのほか（CSV）"), site: "",
                         steps: String(localized: "多くの製品は CSV で書き出せます。1 行目に「name」「url」「username」「password」などの見出しがあれば読めます。")),
        ]
    }
}
