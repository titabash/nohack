import SwiftUI
import UIKit

/// 見た目の共通部品。「暗い金庫」: 黒に近い面に、NoHack の緑だけを光らせる。
/// 色はほぼ「黒・灰・緑」の 3 つ。赤と黄は危険と注意だけに使う。常に暗い表示。
enum Brand {
    private static func rgb(_ hex: UInt32, _ alpha: Double = 1) -> Color {
        Color(.sRGB,
              red: Double((hex >> 16) & 0xFF) / 255,
              green: Double((hex >> 8) & 0xFF) / 255,
              blue: Double(hex & 0xFF) / 255,
              opacity: alpha)
    }

    // MARK: 面
    /// 画面の地。
    static let bg = rgb(0x07090A)
    /// カード・入力欄・行の選択。
    static let surface = rgb(0x0F1314)
    /// 2 段目の面、拒否ボタン。
    static let surface2 = rgb(0x161B1D)
    /// 小さな札・キー表示。
    static let surface3 = rgb(0x1A2022)
    /// 枠線・区切り（白の 7%）。
    static let line = Color.white.opacity(0.07)

    // MARK: 文字
    static let text = rgb(0xE9EEF0)
    static let muted = rgb(0x8A979C)
    static let faint = rgb(0x7D8A8F)
    /// ドメインの `https://` など、いちばん薄い文字。
    static let ghost = rgb(0x4F5D62)

    // MARK: 緑
    /// 主ボタンの地・光。
    static let brand = rgb(0x2FE0A0)
    /// 緑の文字・アイコン。
    static let brandText = rgb(0x38E2A5)
    /// 緑の札の地。
    static let brandSoft = rgb(0x38E2A5, 0.12)
    /// 緑の札・印の枠。
    static let brandLine = rgb(0x38E2A5, 0.3)
    /// 主ボタンの文字。
    static let onBrand = rgb(0x04140D)
    /// 画面上部のにじみ。
    static let glow = rgb(0x24D695, 0.22)

    // MARK: 危険・注意
    static let danger = rgb(0xFF6B5B)
    static let dangerSoft = rgb(0xFF6B5B, 0.12)
    static let warn = rgb(0xF1C26B)
    static let warnSoft = rgb(0xF1C26B, 0.12)

    // MARK: 以前の名前（呼び出し側の互換）
    static let accent = brandText
    static let ink = surface
    static let action = brand
    static let onAction = onBrand

    // MARK: 形
    /// 入力欄・行の角の丸み。
    static let radius: CGFloat = 14
    /// ボタンの角の丸み。
    static let buttonRadius: CGFloat = 16
    /// カードの角の丸み。
    static let cardRadius: CGFloat = 20
    /// ボタンの高さ。主役も脇役も同じ。
    static let buttonHeight: CGFloat = 56
}

// MARK: 地

/// 画面の地。黒に近い色に、上部の緑の淡いにじみを重ねる。
struct VaultBackground: View {
    var glow = true

    var body: some View {
        Brand.bg
            .overlay(alignment: .top) {
                if glow {
                    GeometryReader { area in
                        RadialGradient(colors: [Brand.glow, Brand.glow.opacity(0)], center: .center,
                                       startRadius: 0, endRadius: area.size.width * 0.75)
                            .frame(width: area.size.width * 1.6, height: 520)
                            .position(x: area.size.width / 2, y: -40)
                    }
                    .allowsHitTesting(false)
                }
            }
            .ignoresSafeArea()
            .accessibilityHidden(true)
    }
}

extension View {
    /// 画面の地（にじみつき）を敷く。
    func vaultBackground(glow: Bool = true) -> some View {
        background { VaultBackground(glow: glow) }
    }

    /// List・Form を「暗い金庫」の見た目にする（地を消して、画面の地を敷く）。
    /// 行の地は、中身に `vaultRows()` を付けて surface にする。
    func vaultList(glow: Bool = false) -> some View {
        self.scrollContentBackground(.hidden)
            .background { VaultBackground(glow: glow) }
    }

    /// List・Form の行（Section や Group にまとめて付けられる）の地と区切り線。
    func vaultRows() -> some View {
        self.listRowBackground(Brand.surface)
            .listRowSeparatorTint(Color.white.opacity(0.08))
    }

    /// ナビゲーションバーを地に溶け込ませる。
    func vaultNavigationBar() -> some View {
        self.toolbarBackground(Brand.bg.opacity(0.92), for: .navigationBar)
    }

    /// カードの面（surface の地 + 白の細線）。
    func vaultCard(radius: CGFloat = Brand.cardRadius) -> some View {
        self.background(
            LinearGradient(colors: [Color(red: 0.071, green: 0.090, blue: 0.098), Color(red: 0.055, green: 0.071, blue: 0.075)],
                           startPoint: .top, endPoint: .bottom),
            in: RoundedRectangle(cornerRadius: radius, style: .continuous)
        )
        .overlay(RoundedRectangle(cornerRadius: radius, style: .continuous).strokeBorder(Brand.line))
    }
}

/// 画面の下に固定したボタンの後ろの地。上の端だけ透けて、スクロールした中身が下に消えていく。
struct BottomFade: View {
    var body: some View {
        VStack(spacing: 0) {
            LinearGradient(colors: [Brand.bg.opacity(0), Brand.bg], startPoint: .top, endPoint: .bottom).frame(height: 28)
            Brand.bg
        }
        .padding(.top, -28)
        .ignoresSafeArea(edges: .bottom)
        .allowsHitTesting(false)
    }
}

// MARK: ボタン

/// 主役のボタン。緑の地に暗い文字、緑の影で光らせる。
struct PrimaryButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var enabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .labelStyle(ButtonLabelStyle())
            .font(.body.weight(.bold))
            // 長い文言（英語・大きな文字）は、少し縮め、それでも入らなければ 2 行にする（… で切らない）。
            .lineLimit(2).minimumScaleFactor(0.85).multilineTextAlignment(.center)
            .padding(.horizontal, 16).padding(.vertical, 6)
            .frame(maxWidth: .infinity, minHeight: Brand.buttonHeight)
            .foregroundStyle(Brand.onBrand)
            .background(Brand.brand, in: RoundedRectangle(cornerRadius: Brand.buttonRadius, style: .continuous))
            .shadow(color: Brand.brand.opacity(enabled ? 0.35 : 0), radius: 15, y: 10)
            .contentShape(RoundedRectangle(cornerRadius: Brand.buttonRadius, style: .continuous))
            .opacity(enabled ? (configuration.isPressed ? 0.82 : 1) : 0.35)
            .scaleEffect(configuration.isPressed ? 0.98 : 1)
            .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

/// 脇役のボタン（拒否など）。2 段目の面に、白の細線。`danger` は文字を赤にする。
struct SecondaryButtonStyle: ButtonStyle {
    var danger = false
    @Environment(\.isEnabled) private var enabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .labelStyle(ButtonLabelStyle())
            .font(.body.weight(.bold))
            // 長い文言（英語・大きな文字）は、少し縮め、それでも入らなければ 2 行にする（… で切らない）。
            .lineLimit(2).minimumScaleFactor(0.85).multilineTextAlignment(.center)
            .padding(.horizontal, 16).padding(.vertical, 6)
            .frame(maxWidth: .infinity, minHeight: Brand.buttonHeight)
            .foregroundStyle(danger ? Brand.danger : Brand.text)
            .background(configuration.isPressed ? Brand.surface3 : Brand.surface2,
                        in: RoundedRectangle(cornerRadius: Brand.buttonRadius, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: Brand.buttonRadius, style: .continuous).strokeBorder(Color.white.opacity(0.08)))
            .contentShape(RoundedRectangle(cornerRadius: Brand.buttonRadius, style: .continuous))
            .opacity(enabled ? 1 : 0.35)
            .scaleEffect(configuration.isPressed ? 0.98 : 1)
            .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

/// ボタンの中の「アイコン + 文字」。標準の Label は間が空きすぎるので、詰めて中央に置く。
struct ButtonLabelStyle: LabelStyle {
    func makeBody(configuration: Configuration) -> some View {
        HStack(spacing: 8) {
            configuration.icon.imageScale(.medium)
            configuration.title
        }
    }
}

/// 文字だけの控えめなボタン（「キャンセル」など）。押せる範囲は 44pt を確保する。
struct QuietButtonStyle: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.medium))
            .foregroundStyle(Brand.muted)
            .multilineTextAlignment(.center)
            .padding(.horizontal, 16)
            .frame(minHeight: 44)
            .contentShape(Rectangle())
            .opacity(configuration.isPressed ? 0.5 : 1)
    }
}

/// 一覧の上などに置く、四角いアイコンのボタン（44pt）。`filled` は緑の地（「＋」など）。
struct IconButtonStyle: ButtonStyle {
    var filled = false

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.system(size: 17, weight: filled ? .bold : .medium))
            .foregroundStyle(filled ? Brand.onBrand : Color(red: 0.72, green: 0.77, blue: 0.78))
            .frame(width: 44, height: 44)
            .background(filled ? Brand.brand : Color(red: 0.071, green: 0.090, blue: 0.098),
                        in: RoundedRectangle(cornerRadius: 12, style: .continuous))
            .overlay { if !filled { RoundedRectangle(cornerRadius: 12, style: .continuous).strokeBorder(Brand.line) } }
            .shadow(color: filled ? Brand.brand.opacity(0.3) : .clear, radius: 8, y: 3)
            .contentShape(RoundedRectangle(cornerRadius: 12, style: .continuous))
            .opacity(configuration.isPressed ? 0.7 : 1)
    }
}

// MARK: 印・札

/// NoHack の印（切れ目のある輪と鍵穴）。拡張でも使えるよう、画像ではなく図形で描く。
struct NoHackMark: View {
    var color: Color = Brand.brandText

    var body: some View {
        GeometryReader { area in
            let s = min(area.size.width, area.size.height)
            ZStack {
                // 輪: 右上に切れ目（およそ -58° 〜 -32°）。
                Circle()
                    .trim(from: 0, to: 334.0 / 360.0)
                    .stroke(color, style: StrokeStyle(lineWidth: s * 0.094, lineCap: .butt))
                    .rotationEffect(.degrees(-32))
                    .frame(width: s * 0.72, height: s * 0.72)
                KeyholeShape().fill(color).frame(width: s, height: s)
            }
            .frame(width: area.size.width, height: area.size.height)
        }
        .aspectRatio(1, contentMode: .fit)
        .accessibilityHidden(true)
    }
}

/// 鍵穴（丸 + 下に広がる台形）。
private struct KeyholeShape: Shape {
    func path(in rect: CGRect) -> Path {
        let w = rect.width, h = rect.height
        var path = Path()
        let r = w * 0.109
        path.addEllipse(in: CGRect(x: rect.minX + w * 0.5 - r, y: rect.minY + h * 0.434 - r, width: r * 2, height: r * 2))
        path.move(to: CGPoint(x: rect.minX + w * 0.43, y: rect.minY + h * 0.48))
        path.addLine(to: CGPoint(x: rect.minX + w * 0.57, y: rect.minY + h * 0.48))
        path.addLine(to: CGPoint(x: rect.minX + w * 0.598, y: rect.minY + h * 0.69))
        path.addLine(to: CGPoint(x: rect.minX + w * 0.402, y: rect.minY + h * 0.69))
        path.closeSubpath()
        return path
    }
}

/// NoHack の印を、緑の光る輪で囲む（承認・解錠などの画面の主役）。
struct VaultRing: View {
    var size: CGFloat = 112
    /// 印の代わりに出すアイコン（空なら NoHack の印）。
    var systemName: String? = nil
    var tint: Color = Brand.brandText

    var body: some View {
        ZStack {
            Circle().fill(tint.opacity(0.035)).frame(width: size + 60, height: size + 60)
            Circle().fill(tint.opacity(0.06)).frame(width: size + 28, height: size + 28)
            Circle()
                .fill(RadialGradient(colors: [Color(red: 0.063, green: 0.125, blue: 0.102), Color(red: 0.043, green: 0.067, blue: 0.063)],
                                     center: .center, startRadius: 0, endRadius: size / 2))
                .frame(width: size, height: size)
                .overlay(Circle().strokeBorder(tint.opacity(0.35)))
                .shadow(color: Brand.glow.opacity(1.4), radius: 30)
            if let systemName {
                Image(systemName: systemName)
                    .font(.system(size: size * 0.36, weight: .medium))
                    .foregroundStyle(tint)
            } else {
                NoHackMark().frame(width: size * 0.44, height: size * 0.44)
            }
        }
        .frame(width: size + 60, height: size + 60)
        .accessibilityHidden(true)
    }
}

/// 小さな印（暗い角丸の箱 + 緑の線）。一覧の題名の横に置く。
struct SmallMark: View {
    var size: CGFloat = 30

    var body: some View {
        NoHackMark()
            .frame(width: size * 0.62, height: size * 0.62)
            .frame(width: size, height: size)
            .background(Color(red: 0.063, green: 0.086, blue: 0.078), in: RoundedRectangle(cornerRadius: size * 0.27, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: size * 0.27, style: .continuous).strokeBorder(Brand.brandLine))
            .accessibilityHidden(true)
    }
}

/// 丸い印。案内の画面の主役のアイコンに使う（暗い地に緑の線）。
struct IconBadge: View {
    let systemName: String
    var tint: Color = Brand.brandText
    var size: CGFloat = 84

    var body: some View {
        Image(systemName: systemName)
            .font(.system(size: size * 0.36, weight: .medium))
            .foregroundStyle(tint)
            .frame(width: size, height: size)
            .background(Brand.surface, in: Circle())
            .overlay(Circle().strokeBorder(tint.opacity(0.3)))
            .shadow(color: tint.opacity(0.18), radius: 20)
            .accessibilityHidden(true)
    }
}

/// 小さなアイコンの箱（承認のカードの行・設定の行など）。
struct IconBox: View {
    let systemName: String
    var tint: Color = Brand.brandText
    var background: Color = Brand.brandSoft
    var size: CGFloat = 30

    var body: some View {
        Image(systemName: systemName)
            .font(.system(size: size * 0.5, weight: .semibold))
            .foregroundStyle(tint)
            .frame(width: size, height: size)
            .background(background, in: RoundedRectangle(cornerRadius: size * 0.3, style: .continuous))
            .accessibilityHidden(true)
    }
}

/// 丸い札（「AI エージェントからの依頼」など）。緑の字に淡い緑の地。
struct BrandTag: View {
    let text: LocalizedStringKey
    var systemName: String? = nil

    var body: some View {
        HStack(spacing: 7) {
            if let systemName { Image(systemName: systemName).font(.footnote.weight(.semibold)).accessibilityHidden(true) }
            Text(text).font(.footnote.weight(.semibold)).lineLimit(2).multilineTextAlignment(.center)
        }
        .foregroundStyle(Brand.brandText)
        .padding(.leading, 10).padding(.trailing, 12).padding(.vertical, 6)
        .background(Brand.brandSoft, in: Capsule())
        .overlay(Capsule().strokeBorder(Brand.brandText.opacity(0.25)))
        .accessibilityElement(children: .combine)
    }
}

/// 英大文字の小さな札（PASSKEY・2FA など）。
struct ItemTag: View {
    let text: String

    var body: some View {
        Text(text)
            .font(.system(size: 10.5, weight: .bold)).tracking(0.4)
            .foregroundStyle(Brand.brandText)
            .padding(.horizontal, 6).padding(.vertical, 3)
            .background(Brand.brandSoft, in: RoundedRectangle(cornerRadius: 6, style: .continuous))
            .fixedSize()
    }
}

/// 状態の小さな札（surface の地、緑のアイコン）。
struct StatusChip: View {
    let systemName: String
    let text: LocalizedStringKey

    var body: some View {
        HStack(spacing: 6) {
            Image(systemName: systemName).font(.caption.weight(.semibold)).foregroundStyle(Brand.brandText).accessibilityHidden(true)
            Text(text).font(.caption.weight(.semibold)).foregroundStyle(Color(red: 0.647, green: 0.698, blue: 0.714)).lineLimit(1)
        }
        .padding(.horizontal, 11).padding(.vertical, 7)
        .background(Brand.surface, in: RoundedRectangle(cornerRadius: 10, style: .continuous))
        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(Color.white.opacity(0.06)))
        .accessibilityElement(children: .combine)
    }
}

/// 区切りの見出し（小さく、薄く、字間を空ける）。
struct SectionLabel: View {
    let text: LocalizedStringKey
    var count: Int? = nil

    var body: some View {
        HStack(spacing: 8) {
            Text(text)
            if let count { Text(count, format: .number).monospacedDigit() }
        }
        .font(.caption.weight(.semibold)).tracking(1)
        .foregroundStyle(Brand.faint)
        .accessibilityElement(children: .combine)
    }
}

/// Form の区画の見出し（小さく、薄く、字間を空ける）。
struct FormHeader: View {
    let text: LocalizedStringKey
    var body: some View {
        Text(text).font(.caption.weight(.semibold)).tracking(1).foregroundStyle(Brand.faint).textCase(nil)
    }
}

/// ドメインを等幅の字で。`https://` を薄く、ホスト名を明るく出す。
struct DomainText: View {
    let origin: String
    var font: Font = .system(.subheadline, design: .monospaced).weight(.semibold)

    /// (https://, サブドメイン, 登録ドメイン, パス)。登録ドメイン（`example.co.jp`）だけを明るく出し、どこが本体か一目でわかるようにする。
    private var parts: (String, String, String, String) {
        let text = origin.trimmingCharacters(in: .whitespaces)
        var scheme = "", rest = text
        if let range = text.range(of: "://") {
            scheme = String(text[..<range.upperBound]); rest = String(text[range.upperBound...])
        }
        let end = rest.firstIndex(where: { "/?#".contains($0) }) ?? rest.endIndex
        let host = String(rest[..<end]), path = String(rest[end...])
        let site = siteName(url: text)
        guard !site.isEmpty, host.lowercased().hasSuffix(site), host.count > site.count else { return (scheme, "", host, path) }
        let cut = host.index(host.endIndex, offsetBy: -site.count)
        return (scheme, String(host[..<cut]), String(host[cut...]), path)
    }

    var body: some View {
        let (scheme, sub, site, path) = parts
        // 登録ドメインは途中で折らない（`.co` と `.jp` が別の行に分かれないように）。
        let solid = site.replacingOccurrences(of: "-", with: "\u{2011}").replacingOccurrences(of: ".", with: "\u{2060}.\u{2060}")
        (Text(verbatim: scheme).foregroundColor(Brand.ghost) + Text(verbatim: sub).foregroundColor(Brand.muted)
            + Text(verbatim: sub.isEmpty ? "" : "\u{200B}") + Text(verbatim: solid).foregroundColor(Brand.text) + Text(verbatim: path).foregroundColor(Brand.ghost))
            .font(font)
            .accessibilityLabel(origin)
    }
}

/// 題名の頭文字の四角。色相ごとに暗い地 + 明るい字。色は題名から決まる。
struct LetterAvatar: View {
    let title: String
    var size: CGFloat = 38

    private var letter: String { title.first.map { String($0).uppercased() } ?? "?" }

    /// (地, 字)
    private static let palette: [(UInt32, UInt32)] = [
        (0x1D2A4A, 0x9DB9FF), // 青
        (0x12302A, 0x6FE6BE), // 緑
        (0x3A2614, 0xFFB877), // 橙
        (0x2E1F45, 0xC9A8FF), // 紫
        (0x40192A, 0xFF9DBE), // 桃
        (0x23292C, 0xC2CDD1), // 灰
    ]

    private var colors: (Color, Color) {
        let hash = title.unicodeScalars.reduce(UInt32(0)) { $0 &* 31 &+ $1.value }
        let pair = Self.palette[Int(hash % UInt32(Self.palette.count))]
        func c(_ hex: UInt32) -> Color {
            Color(.sRGB, red: Double((hex >> 16) & 0xFF) / 255, green: Double((hex >> 8) & 0xFF) / 255, blue: Double(hex & 0xFF) / 255, opacity: 1)
        }
        return (c(pair.0), c(pair.1))
    }

    var body: some View {
        Text(letter).font(.system(size: size * 0.43, weight: .bold)).foregroundStyle(colors.1)
            .frame(width: size, height: size)
            .background(colors.0, in: RoundedRectangle(cornerRadius: size * 0.28, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: size * 0.28, style: .continuous).strokeBorder(Color.white.opacity(0.05)))
            .accessibilityHidden(true)
    }
}

/// 2 つのビューを、幅の比で横に並べる（拒否 : 承認 = 1 : 1.6）。
struct RatioHStack: Layout {
    var ratio: CGFloat = 1.6
    var spacing: CGFloat = 10

    func sizeThatFits(proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) -> CGSize {
        let width = proposal.width ?? 320
        let widths = split(width)
        let height = zip(subviews, widths).map { $0.sizeThatFits(ProposedViewSize(width: $1, height: nil)).height }.max() ?? 0
        return CGSize(width: width, height: height)
    }

    func placeSubviews(in bounds: CGRect, proposal: ProposedViewSize, subviews: Subviews, cache: inout ()) {
        let widths = split(bounds.width)
        var x = bounds.minX
        for (view, w) in zip(subviews, widths) {
            view.place(at: CGPoint(x: x, y: bounds.minY), proposal: ProposedViewSize(width: w, height: bounds.height))
            x += w + spacing
        }
    }

    private func split(_ width: CGFloat) -> [CGFloat] {
        let usable = max(0, width - spacing)
        let first = usable / (1 + ratio)
        return [first, usable - first]
    }
}
