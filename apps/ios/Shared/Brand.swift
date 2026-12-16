import SwiftUI
import UIKit

/// 見た目の共通部品。墨色（操作）とエメラルド（守られている状態）の 2 色で組む。
enum Brand {
    static let accent = Color(uiColor: UIColor { traits in
        traits.userInterfaceStyle == .dark
            ? UIColor(red: 0.184, green: 0.827, blue: 0.608, alpha: 1)
            : UIColor(red: 0.055, green: 0.624, blue: 0.431, alpha: 1)
    })
    static let ink = Color(red: 0.07, green: 0.082, blue: 0.106)
}

/// 主役のボタン。墨色の地に、背景色の文字。
struct PrimaryButtonStyle: ButtonStyle {
    @Environment(\.isEnabled) private var enabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.body.weight(.semibold))
            .frame(maxWidth: .infinity, minHeight: 52)
            .foregroundStyle(Color(uiColor: .systemBackground))
            .background(Color.primary, in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .opacity(enabled ? (configuration.isPressed ? 0.75 : 1) : 0.35)
            .animation(.easeOut(duration: 0.12), value: configuration.isPressed)
    }
}

/// 脇役のボタン。`danger` は拒否・削除などに使う。
struct SecondaryButtonStyle: ButtonStyle {
    var danger = false
    @Environment(\.isEnabled) private var enabled

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.body.weight(.semibold))
            .frame(maxWidth: .infinity, minHeight: 52)
            .foregroundStyle(danger ? Color.red : Color.primary)
            .background(Color(uiColor: .tertiarySystemFill), in: RoundedRectangle(cornerRadius: 14, style: .continuous))
            .opacity(enabled ? (configuration.isPressed ? 0.6 : 1) : 0.35)
    }
}

/// 丸い印。ロック・鍵など、画面の主役のアイコンに使う。
struct IconBadge: View {
    let systemName: String
    var tint: Color = .primary
    var size: CGFloat = 84

    var body: some View {
        Image(systemName: systemName)
            .font(.system(size: size * 0.38, weight: .medium))
            .foregroundStyle(tint)
            .frame(width: size, height: size)
            .background(Color(uiColor: .secondarySystemBackground), in: Circle())
            .overlay(Circle().strokeBorder(Color.primary.opacity(0.06)))
            .accessibilityHidden(true)
    }
}

/// 題名の頭文字の四角。色は題名から決まる。
struct LetterAvatar: View {
    let title: String
    var size: CGFloat = 38

    private var letter: String { title.first.map { String($0).uppercased() } ?? "?" }
    private var color: Color {
        let palette: [Color] = [.blue, Brand.accent, .orange, .purple, .pink, .gray]
        let hash = title.unicodeScalars.reduce(UInt32(0)) { $0 &* 31 &+ $1.value }
        return palette[Int(hash % 6)]
    }

    var body: some View {
        Text(letter).font(.system(size: size * 0.42, weight: .bold)).foregroundStyle(color)
            .frame(width: size, height: size)
            .background(color.opacity(0.16), in: RoundedRectangle(cornerRadius: size * 0.27, style: .continuous))
            .accessibilityHidden(true)
    }
}
