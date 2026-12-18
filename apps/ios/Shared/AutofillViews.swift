import SwiftUI

/// 自動入力の拡張が出す画面。アプリ側でも（DEBUG の見た目の確認で）使えるよう、共有の場所に置く。

/// 処理中の画面に出す、いまの状況。
final class AutofillStatus: ObservableObject {
    @Published var text = String(localized: "確認しています…")
}

// MARK: 画面

struct AutofillWorkingView: View {
    @ObservedObject var status: AutofillStatus
    let cancel: () -> Void
    var body: some View {
        VStack(spacing: 0) {
            VaultRing(size: 88)
            HStack(spacing: 10) {
                ProgressView().tint(Brand.brandText)
                Text(status.text).font(.subheadline.weight(.medium)).foregroundStyle(Brand.text).multilineTextAlignment(.center)
            }
            .padding(.top, 12)
                .animation(.easeOut(duration: 0.15), value: status.text)
            Button("キャンセル", action: cancel).buttonStyle(QuietButtonStyle()).padding(.top, 12)
        }
        .padding(.horizontal, 32)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

struct AutofillListView: View {
    let hosts: [String]
    let unlock: () async -> Bool
    let list: () async -> [Item]
    let pick: (String) async -> Void
    var title: LocalizedStringKey? = nil
    let cancel: () -> Void

    @State private var items: [Item] = []
    @State private var unlocked = false
    @State private var asked = false
    @State private var query = ""

    private var matching: [Item] {
        items.filter { item in
            guard let host = VaultLocation.host(of: item.url) else { return false }
            return hosts.contains { VaultLocation.matches(itemHost: host, serviceHost: $0) }
        }
    }

    private func filtered(_ list: [Item]) -> [Item] {
        let q = query.lowercased()
        return q.isEmpty ? list : list.filter { $0.title.lowercased().contains(q) || $0.username.lowercased().contains(q) }
    }

    var body: some View {
        NavigationStack {
            Group {
                if !unlocked {
                    AutofillLockedView { Task { await start() } }
                } else {
                    if items.isEmpty {
                        AutofillEmptyView(icon: "key.fill", title: "項目がありません", text: "NoHack アプリでログイン情報を追加してください。")
                    } else {
                        List {
                            Group {
                                if !matching.isEmpty && query.isEmpty {
                                    Section { ForEach(matching, id: \.id) { row($0) } } header: { FormHeader(text: "このサイトの項目") }
                                }
                                if !filtered(items).isEmpty {
                                    Section {
                                        ForEach(filtered(items), id: \.id) { row($0) }
                                    } header: { FormHeader(text: query.isEmpty ? "すべての項目" : "検索結果") }
                                }
                            }
                            .vaultRows()
                        }
                        .vaultList()
                        .searchable(text: $query, prompt: "検索")
                        .overlay {
                            if filtered(items).isEmpty {
                                Text("一致する項目がありません").font(.subheadline).foregroundStyle(Brand.muted)
                            }
                        }
                    }
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background { VaultBackground() }
            .navigationTitle(title ?? "NoHack")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { CloseButton(bare: true, action: cancel) } }
        }
        .task { if !asked { asked = true; await start() } }
    }

    private func row(_ item: Item) -> some View {
        Button { Task { await pick(item.id) } } label: {
            HStack(spacing: 12) {
                ItemMark(item: item, size: 38)
                VStack(alignment: .leading, spacing: 2) {
                    Text(item.title).font(.body.weight(.semibold)).foregroundStyle(Brand.text).lineLimit(1)
                    Text(item.username.isEmpty ? String(localized: "ユーザー名なし") : item.username).font(.footnote).foregroundStyle(Brand.muted)
                        .lineLimit(1).truncationMode(.middle)
                }
                Spacer(minLength: 0)
                Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(Brand.faint).accessibilityHidden(true)
            }
            .padding(.vertical, 4)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    private func start() async {
        if await unlock() {
            items = await list()
            unlocked = true
        }
    }
}


struct AutofillMessageView: View {
    let title: LocalizedStringKey
    let message: LocalizedStringKey
    let close: () -> Void
    var body: some View {
        VStack(spacing: 0) {
            VaultRing(size: 88, systemName: "lock.slash")
            Text(title).font(.title3.bold()).foregroundStyle(Brand.text).multilineTextAlignment(.center).padding(.top, 12)
            Text(message).font(.subheadline).foregroundStyle(Brand.muted).multilineTextAlignment(.center).padding(.top, 8)
        }
        .padding(.horizontal, 32).padding(.bottom, 60)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .overlay(alignment: .topTrailing) { CloseButton(action: close).padding(.top, 8).padding(.trailing, 12) }
    }
}


/// パスキーを作る前の確認。何のサイトに、どのユーザーで作るかを見せる。
struct PasskeyConfirmView: View {
    let site: String
    let user: String
    let create: () async -> Void
    let cancel: () -> Void
    @State private var working = false

    var body: some View {
        VStack(spacing: 0) {
            Spacer()
            BrandTag(text: "パスキーの作成", systemName: "person.badge.key.fill")
            VaultRing(size: 96).padding(.top, 12)
            Text("\(site) に\nパスキーを作成").font(.title2.bold()).foregroundStyle(Brand.text)
                .multilineTextAlignment(.center).fixedSize(horizontal: false, vertical: true).padding(.top, 12)
            Text("このサイトに、パスワードなしでログインできるようになります。")
                .font(.subheadline).foregroundStyle(Brand.muted).multilineTextAlignment(.center).padding(.top, 8)
            HStack(spacing: 12) {
                ItemMark(title: site, brand: BrandLookup.icon(for: "https://\(site)"), size: 40)
                VStack(alignment: .leading, spacing: 2) {
                    Text(site).font(.system(.headline, design: .monospaced)).foregroundStyle(Brand.text).lineLimit(1).truncationMode(.middle)
                    if !user.isEmpty { Text(user).font(.footnote).foregroundStyle(Brand.muted).lineLimit(1).truncationMode(.middle) }
                }
                Spacer(minLength: 0)
            }
            .padding(16)
            .vaultCard()
            .padding(.top, 22)
            .accessibilityElement(children: .combine)
            Label("暗号化して保存し、あなたの端末だけで使えます。", systemImage: "lock.fill")
                .labelStyle(ButtonLabelStyle())
                .font(.footnote).foregroundStyle(Brand.faint).multilineTextAlignment(.center).padding(.top, 14)
            Spacer()
            Spacer()
            Button {
                working = true
                Task { await create(); working = false }
            } label: { Label(working ? "作成しています…" : "Face ID で作成", systemImage: "faceid") }
                .buttonStyle(PrimaryButtonStyle()).disabled(working)
            Button("キャンセル", action: cancel).buttonStyle(QuietButtonStyle()).padding(.top, 4)
        }
        .padding(.horizontal, 24).padding(.bottom, 4)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}

/// パスキーでログインするときの候補。該当するサイトのパスキーだけを出す。
struct PasskeyListView: View {
    let site: String
    let unlock: () async -> Bool
    let load: () async -> [PasskeyInfo]
    let pick: (PasskeyInfo) -> Void
    let usePassword: () -> Void
    let cancel: () -> Void

    @State private var passkeys: [PasskeyInfo] = []
    @State private var unlocked = false
    @State private var asked = false

    var body: some View {
        NavigationStack {
            Group {
                if !unlocked {
                    AutofillLockedView { Task { await start() } }
                } else {
                    List {
                        Group {
                        if passkeys.isEmpty {
                            Section {
                                AutofillEmptyView(icon: "person.badge.key.fill", title: "パスキーがありません", text: "このサイトのパスキーは、まだありません。", inset: 0)
                                    .padding(.vertical, 24)
                                    .listRowBackground(Color.clear)
                            }
                        } else {
                            Section {
                                ForEach(passkeys, id: \.credentialId) { info in
                                    Button { pick(info) } label: {
                                        HStack(spacing: 12) {
                                            IconBox(systemName: "person.badge.key.fill", size: 38)
                                            Text(info.userName.isEmpty ? String(localized: "ユーザー名なし") : info.userName)
                                                .font(.body.weight(.semibold)).foregroundStyle(Brand.text).lineLimit(1).truncationMode(.middle)
                                            Spacer(minLength: 0)
                                            Image(systemName: "chevron.right").font(.footnote.weight(.semibold)).foregroundStyle(Brand.faint).accessibilityHidden(true)
                                        }
                                        .padding(.vertical, 4)
                                        .contentShape(Rectangle())
                                    }
                                    .buttonStyle(.plain)
                                }
                            } header: { FormHeader(text: "\(site) のパスキー") }
                        }
                        Section {
                            Button { usePassword() } label: { Label("パスワードを使う", systemImage: "key") }
                                .foregroundStyle(Brand.brandText).frame(minHeight: 36)
                        }
                        }
                        .vaultRows()
                    }
                    .vaultList()
                }
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity)
            .background { VaultBackground() }
            .navigationTitle("NoHack")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { CloseButton(bare: true, action: cancel) } }
        }
        .task { if !asked { asked = true; await start() } }
    }

    private func start() async {
        if await unlock() { passkeys = await load(); unlocked = true }
    }
}

/// 拡張の「ロックされています」。一覧とパスキーの候補で共通。
struct AutofillLockedView: View {
    let unlock: () -> Void

    var body: some View {
        VStack(spacing: 0) {
            VaultRing(size: 96)
            Text("ロックされています").font(.title3.bold()).foregroundStyle(Brand.text).padding(.top, 12)
            Text("Face ID か、端末のパスコードで開きます。").font(.subheadline).foregroundStyle(Brand.muted)
                .multilineTextAlignment(.center).padding(.top, 8)
            Button(action: unlock) { Label("ロックを解除", systemImage: "faceid") }
                .buttonStyle(PrimaryButtonStyle()).frame(maxWidth: 260).padding(.top, 24)
        }
        .padding(.horizontal, 32).padding(.bottom, 60)
    }
}

/// 拡張の「何もない」状態。
struct AutofillEmptyView: View {
    let icon: String
    let title: LocalizedStringKey
    let text: LocalizedStringKey
    var inset: CGFloat = 32

    var body: some View {
        VStack(spacing: 0) {
            VaultRing(size: 80, systemName: icon)
            Text(title).font(.title3.bold()).foregroundStyle(Brand.text).multilineTextAlignment(.center).padding(.top, 10)
            Text(text).font(.subheadline).foregroundStyle(Brand.muted).multilineTextAlignment(.center).padding(.top, 6)
        }
        .padding(.horizontal, inset)
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
    }
}
