import SwiftUI
import UIKit

// MARK: 項目の印

/// 項目の印。サービスのロゴ → サイトのアイコン → 頭文字の箱、の順に使う。
/// 大きさと角の丸みは、どれも頭文字の箱（`LetterAvatar`）と同じ。
struct ItemMark: View {
    let title: String
    var brand: BrandIcon? = nil
    /// サイトから取ったアイコン（Rust のコアで確かめて作り直した PNG）。空なら使わない。
    var icon: Data = Data()
    var size: CGFloat = 38

    var body: some View {
        if let brand, let shape = BrandShape(brand.path) {
            shape
                .fill(Color(hex: brand.fg) ?? Brand.text)
                // デスクトップと同じ比率（32 の箱に、24 の図を 0.75 倍で置く）。
                .frame(width: size * 0.5625, height: size * 0.5625)
                .frame(width: size, height: size)
                .background(Color(hex: brand.bg) ?? Brand.surface3,
                            in: RoundedRectangle(cornerRadius: size * 0.28, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: size * 0.28, style: .continuous).strokeBorder(Color.white.opacity(0.05)))
                .accessibilityHidden(true)
        } else if let image = SiteIconImages.image(icon) {
            Image(uiImage: image)
                .resizable()
                .interpolation(.high)
                .aspectRatio(contentMode: .fit)
                .frame(width: size * 0.69, height: size * 0.69)
                .clipShape(RoundedRectangle(cornerRadius: size * 0.12, style: .continuous))
                .frame(width: size, height: size)
                .background(Brand.surface3, in: RoundedRectangle(cornerRadius: size * 0.28, style: .continuous))
                .overlay(RoundedRectangle(cornerRadius: size * 0.28, style: .continuous).strokeBorder(Color.white.opacity(0.05)))
                .accessibilityHidden(true)
        } else {
            LetterAvatar(title: title, size: size)
        }
    }
}

extension ItemMark {
    /// 一覧の項目から。
    init(item: Item, size: CGFloat = 38) {
        self.init(title: item.title, brand: item.brand, icon: item.icon, size: size)
    }
}

/// サイトのアイコンの画像。表示のたびに読み直さないよう、覚えておく。
/// 中身は Rust のコアが確かめて作り直した PNG だけ（外から取ってきたままのものは渡さない）。
enum SiteIconImages {
    private static let cache = NSCache<NSData, UIImage>()

    static func image(_ data: Data) -> UIImage? {
        guard !data.isEmpty else { return nil }
        let key = data as NSData
        if let hit = cache.object(forKey: key) { return hit }
        guard let image = UIImage(data: data) else { return nil }
        cache.setObject(image, forKey: key)
        return image
    }
}

/// URL から引いたサービスのロゴ。同じ URL を何度も引かないよう、覚えておく（通信はしない）。
enum BrandLookup {
    private static let lock = NSLock()
    private static var cache: [String: BrandIcon?] = [:]

    static func icon(for url: String) -> BrandIcon? {
        guard !url.isEmpty else { return nil }
        lock.lock(); defer { lock.unlock() }
        if let hit = cache[url] { return hit }
        let found = brandIcon(url: url)
        cache[url] = found
        return found
    }
}

extension Color {
    /// "#RRGGBB" から。読めなければ nil。
    init?(hex: String) {
        var text = hex
        if text.hasPrefix("#") { text.removeFirst() }
        guard text.count == 6, let value = UInt32(text, radix: 16) else { return nil }
        self.init(.sRGB,
                  red: Double((value >> 16) & 0xFF) / 255,
                  green: Double((value >> 8) & 0xFF) / 255,
                  blue: Double(value & 0xFF) / 255,
                  opacity: 1)
    }
}

// MARK: ロゴの図形

/// Simple Icons のロゴ（24×24 の SVG の path）を、与えられた枠いっぱいに描く図形。
struct BrandShape: Shape {
    private let path: Path

    /// 読めない path なら nil（頭文字の箱に戻す）。
    init?(_ d: String) {
        guard let parsed = SVGPathCache.path(d) else { return nil }
        path = parsed
    }

    func path(in rect: CGRect) -> Path {
        let scale = min(rect.width, rect.height) / 24
        let dx = rect.minX + (rect.width - 24 * scale) / 2
        let dy = rect.minY + (rect.height - 24 * scale) / 2
        return path.applying(CGAffineTransform(a: scale, b: 0, c: 0, d: scale, tx: dx, ty: dy))
    }
}

/// 読んだ path を覚えておく（一覧を描き直すたびに読み直さない）。
enum SVGPathCache {
    private static let lock = NSLock()
    private static var cache: [String: Path?] = [:]

    static func path(_ d: String) -> Path? {
        lock.lock(); defer { lock.unlock() }
        if let hit = cache[d] { return hit }
        let parsed = SVGPath.parse(d)
        cache[d] = parsed
        return parsed
    }
}

/// SVG の path の `d` を、SwiftUI の Path にする。
/// 使える命令: M m L l H h V v C c S s Q q T t A a Z z（同じ命令の繰り返しの省略、
/// 「1.5.5」「-.3」「1e-3」のような詰めた数の書き方、円弧の旗の詰め書き「011」も読む）。
/// 読めない字があれば nil を返す（途中まで描いた変な形を出さない）。
enum SVGPath {
    static func parse(_ d: String) -> Path? {
        var scanner = Scanner(Array(d.utf8))
        var path = Path()
        var current = CGPoint.zero
        var start = CGPoint.zero
        /// 直前の曲線の制御点（S・T の鏡映しに使う）。
        var lastCubic: CGPoint?
        var lastQuad: CGPoint?
        var command: UInt8?
        var drew = false

        while true {
            scanner.skipSeparators()
            if scanner.atEnd { break }
            if let letter = scanner.readCommand() {
                command = letter
            } else if command == nil || command == UInt8(ascii: "z") || command == UInt8(ascii: "Z") {
                // 最初の数の前に命令がない、または Z のあとに数が続く。
                return nil
            }
            guard let cmd = command else { return nil }
            let relative = cmd >= UInt8(ascii: "a")
            let base = relative ? current : .zero
            func pt(_ x: CGFloat, _ y: CGFloat) -> CGPoint { CGPoint(x: base.x + x, y: base.y + y) }
            var nextCubic: CGPoint?
            var nextQuad: CGPoint?

            switch cmd | 0x20 { // 小文字にそろえる
            case UInt8(ascii: "m"):
                guard let x = scanner.number(), let y = scanner.number() else { return nil }
                current = pt(x, y); start = current
                path.move(to: current)
                // M のあとの座標の組は L として扱う。
                command = relative ? UInt8(ascii: "l") : UInt8(ascii: "L")
            case UInt8(ascii: "l"):
                guard let x = scanner.number(), let y = scanner.number() else { return nil }
                current = pt(x, y); path.addLine(to: current); drew = true
            case UInt8(ascii: "h"):
                guard let x = scanner.number() else { return nil }
                current = CGPoint(x: (relative ? current.x : 0) + x, y: current.y); path.addLine(to: current); drew = true
            case UInt8(ascii: "v"):
                guard let y = scanner.number() else { return nil }
                current = CGPoint(x: current.x, y: (relative ? current.y : 0) + y); path.addLine(to: current); drew = true
            case UInt8(ascii: "c"):
                guard let x1 = scanner.number(), let y1 = scanner.number(), let x2 = scanner.number(), let y2 = scanner.number(),
                      let x = scanner.number(), let y = scanner.number() else { return nil }
                let c2 = pt(x2, y2)
                current = pt(x, y)
                path.addCurve(to: current, control1: pt(x1, y1), control2: c2); drew = true
                nextCubic = c2
            case UInt8(ascii: "s"):
                guard let x2 = scanner.number(), let y2 = scanner.number(), let x = scanner.number(), let y = scanner.number() else { return nil }
                let c1 = lastCubic.map { CGPoint(x: 2 * current.x - $0.x, y: 2 * current.y - $0.y) } ?? current
                let c2 = pt(x2, y2)
                current = pt(x, y)
                path.addCurve(to: current, control1: c1, control2: c2); drew = true
                nextCubic = c2
            case UInt8(ascii: "q"):
                guard let x1 = scanner.number(), let y1 = scanner.number(), let x = scanner.number(), let y = scanner.number() else { return nil }
                let c = pt(x1, y1)
                current = pt(x, y)
                path.addQuadCurve(to: current, control: c); drew = true
                nextQuad = c
            case UInt8(ascii: "t"):
                guard let x = scanner.number(), let y = scanner.number() else { return nil }
                let c = lastQuad.map { CGPoint(x: 2 * current.x - $0.x, y: 2 * current.y - $0.y) } ?? current
                current = pt(x, y)
                path.addQuadCurve(to: current, control: c); drew = true
                nextQuad = c
            case UInt8(ascii: "a"):
                guard let rx = scanner.number(), let ry = scanner.number(), let rotation = scanner.number(),
                      let large = scanner.flag(), let sweep = scanner.flag(),
                      let x = scanner.number(), let y = scanner.number() else { return nil }
                let end = pt(x, y)
                addArc(&path, from: current, to: end, rx: rx, ry: ry, rotation: rotation, large: large, sweep: sweep)
                current = end; drew = true
            case UInt8(ascii: "z"):
                path.closeSubpath()
                current = start
            default:
                return nil
            }
            lastCubic = nextCubic
            lastQuad = nextQuad
        }
        return drew ? path : nil
    }

    /// SVG の円弧（端点で表したもの）を、3 次ベジェ曲線で描く（SVG 仕様 F.6.5 の換算）。
    private static func addArc(_ path: inout Path, from p0: CGPoint, to p1: CGPoint,
                               rx rxIn: CGFloat, ry ryIn: CGFloat, rotation: CGFloat, large: Bool, sweep: Bool) {
        if p0 == p1 { return }
        var rx = abs(rxIn), ry = abs(ryIn)
        if rx == 0 || ry == 0 { path.addLine(to: p1); return }
        let phi = rotation * .pi / 180
        let cosPhi = cos(phi), sinPhi = sin(phi)
        let dx = (p0.x - p1.x) / 2, dy = (p0.y - p1.y) / 2
        let x1p = cosPhi * dx + sinPhi * dy
        let y1p = -sinPhi * dx + cosPhi * dy
        // 半径が足りなければ広げる。
        let lambda = (x1p * x1p) / (rx * rx) + (y1p * y1p) / (ry * ry)
        if lambda > 1 { let s = lambda.squareRoot(); rx *= s; ry *= s }
        let num = rx * rx * ry * ry - rx * rx * y1p * y1p - ry * ry * x1p * x1p
        let den = rx * rx * y1p * y1p + ry * ry * x1p * x1p
        var coef = den == 0 ? 0 : (max(0, num) / den).squareRoot()
        if large == sweep { coef = -coef }
        let cxp = coef * rx * y1p / ry
        let cyp = -coef * ry * x1p / rx
        let cx = cosPhi * cxp - sinPhi * cyp + (p0.x + p1.x) / 2
        let cy = sinPhi * cxp + cosPhi * cyp + (p0.y + p1.y) / 2

        func angle(_ ux: CGFloat, _ uy: CGFloat, _ vx: CGFloat, _ vy: CGFloat) -> CGFloat {
            let a = atan2(ux * vy - uy * vx, ux * vx + uy * vy)
            return a
        }
        let theta1 = angle(1, 0, (x1p - cxp) / rx, (y1p - cyp) / ry)
        var delta = angle((x1p - cxp) / rx, (y1p - cyp) / ry, (-x1p - cxp) / rx, (-y1p - cyp) / ry)
        if !sweep && delta > 0 { delta -= 2 * .pi }
        if sweep && delta < 0 { delta += 2 * .pi }

        // 90° 以下ずつに分けて、それぞれを 3 次ベジェで近似する。
        let segments = max(1, Int((abs(delta) / (.pi / 2)).rounded(.up)))
        let step = delta / CGFloat(segments)
        let k = 4 / 3 * tan(step / 4)
        func point(_ t: CGFloat) -> CGPoint {
            let x = rx * cos(t), y = ry * sin(t)
            return CGPoint(x: cx + cosPhi * x - sinPhi * y, y: cy + sinPhi * x + cosPhi * y)
        }
        func derivative(_ t: CGFloat) -> CGPoint {
            let x = -rx * sin(t), y = ry * cos(t)
            return CGPoint(x: cosPhi * x - sinPhi * y, y: sinPhi * x + cosPhi * y)
        }
        var t = theta1
        for i in 0..<segments {
            let t2 = t + step
            let a = point(t), b = i == segments - 1 ? p1 : point(t2)
            let da = derivative(t), db = derivative(t2)
            path.addCurve(to: b,
                          control1: CGPoint(x: a.x + k * da.x, y: a.y + k * da.y),
                          control2: CGPoint(x: b.x - k * db.x, y: b.y - k * db.y))
            t = t2
        }
    }

    /// `d` の字を前から読む。
    private struct Scanner {
        let bytes: [UInt8]
        var index = 0

        init(_ bytes: [UInt8]) { self.bytes = bytes }

        var atEnd: Bool { index >= bytes.count }

        private static func isSpace(_ c: UInt8) -> Bool { c == 0x20 || c == 0x09 || c == 0x0A || c == 0x0D || c == 0x0C }
        private static func isDigit(_ c: UInt8) -> Bool { c >= 0x30 && c <= 0x39 }

        mutating func skipSeparators() {
            while index < bytes.count, Self.isSpace(bytes[index]) || bytes[index] == UInt8(ascii: ",") { index += 1 }
        }

        /// 命令の字なら読んで返す。
        mutating func readCommand() -> UInt8? {
            guard index < bytes.count else { return nil }
            let c = bytes[index]
            if "MmLlHhVvCcSsQqTtAaZz".utf8.contains(c) { index += 1; return c }
            return nil
        }

        /// 数を 1 つ読む。「1.5.5」は 1.5 と .5、「1-2」は 1 と -2 に分かれる。
        mutating func number() -> CGFloat? {
            skipSeparators()
            let begin = index
            if index < bytes.count, bytes[index] == UInt8(ascii: "+") || bytes[index] == UInt8(ascii: "-") { index += 1 }
            var digits = 0
            while index < bytes.count, Self.isDigit(bytes[index]) { index += 1; digits += 1 }
            if index < bytes.count, bytes[index] == UInt8(ascii: ".") {
                index += 1
                while index < bytes.count, Self.isDigit(bytes[index]) { index += 1; digits += 1 }
            }
            guard digits > 0 else { index = begin; return nil }
            // 指数（e のあとに数字が続くときだけ）。
            if index < bytes.count, bytes[index] == UInt8(ascii: "e") || bytes[index] == UInt8(ascii: "E") {
                var j = index + 1
                if j < bytes.count, bytes[j] == UInt8(ascii: "+") || bytes[j] == UInt8(ascii: "-") { j += 1 }
                if j < bytes.count, Self.isDigit(bytes[j]) {
                    index = j
                    while index < bytes.count, Self.isDigit(bytes[index]) { index += 1 }
                }
            }
            guard let text = String(bytes: bytes[begin..<index], encoding: .ascii), let value = Double(text) else {
                index = begin; return nil
            }
            return CGFloat(value)
        }

        /// 円弧の旗（0 か 1 の 1 字。区切りなしで続くことがある）。
        mutating func flag() -> Bool? {
            skipSeparators()
            guard index < bytes.count else { return nil }
            switch bytes[index] {
            case UInt8(ascii: "0"): index += 1; return false
            case UInt8(ascii: "1"): index += 1; return true
            default: return nil
            }
        }
    }
}

#if DEBUG
/// path の読み取りの自己確認（デバッグビルドで、起動引数 `-nohack-pathcheck` を付けたとき）。
/// 数の詰め書きと円弧の旗、既知のロゴ（GitHub・Google・Spotify）が 24×24 の中に収まることを確かめる。
enum SVGPathCheck {
    static func run() -> [String] {
        var failures: [String] = []
        func check(_ ok: Bool, _ name: String) { if !ok { failures.append(name) } }
        func near(_ a: CGRect, _ b: CGRect) -> Bool {
            abs(a.minX - b.minX) < 0.01 && abs(a.minY - b.minY) < 0.01 && abs(a.width - b.width) < 0.01 && abs(a.height - b.height) < 0.01
        }
        // 「1.5.5」= 1.5, 0.5。「-.3」= -0.3。相対の l の繰り返し。
        if let p = SVGPath.parse("M1.5.5l2 0 0 2-.5-.5z") {
            check(near(p.boundingRect, CGRect(x: 1.5, y: 0.5, width: 2, height: 2)), "compact numbers \(p.boundingRect)")
        } else { check(false, "compact numbers: nil") }
        // H・V の相対と絶対。
        if let p = SVGPath.parse("M2 2h4v4H2z") {
            check(near(p.boundingRect, CGRect(x: 2, y: 2, width: 4, height: 4)), "h/v \(p.boundingRect)")
        } else { check(false, "h/v: nil") }
        // 円弧: 旗の詰め書き「a6 6 0 1012 0」= 半径 6 の半円 2 つで円になる。
        if let p = SVGPath.parse("M0 12a12 12 0 1024 0 12 12 0 10-24 0") {
            check(near(p.boundingRect, CGRect(x: 0, y: 0, width: 24, height: 24)), "arc circle \(p.boundingRect)")
        } else { check(false, "arc: nil") }
        // 指数と、M のあとの暗黙の L。
        if let p = SVGPath.parse("M0 0 1e1 0 10 1E1") {
            check(near(p.boundingRect, CGRect(x: 0, y: 0, width: 10, height: 10)), "exponent \(p.boundingRect)")
        } else { check(false, "exponent: nil") }
        // 読めないもの。
        check(SVGPath.parse("") == nil, "empty should fail")
        check(SVGPath.parse("12 3") == nil, "no command should fail")
        check(SVGPath.parse("M1 1 L2 x") == nil, "garbage should fail")
        // 既知のロゴ: 24×24 の中に収まり、ほぼいっぱいに広がる。
        for url in ["https://github.com", "https://google.com", "https://spotify.com", "https://notion.so", "https://x.com"] {
            guard let brand = brandIcon(url: url) else { failures.append("no brand for \(url)"); continue }
            guard let p = SVGPath.parse(brand.path) else { failures.append("parse failed: \(brand.title)"); continue }
            let r = p.boundingRect
            check(r.minX > -0.05 && r.minY > -0.05 && r.maxX < 24.05 && r.maxY < 24.05 && max(r.width, r.height) > 20,
                  "\(brand.title) bounds \(r)")
        }
        return failures
    }
}
#endif

/// 閉じるボタン（×）。見た目は小さな丸、押せる範囲は 44pt。
/// ツールバーの中では、OS が丸い背景を付けるので、記号だけを出す（`bare`）。
struct CloseButton: View {
    var bare = false
    let action: () -> Void
    var body: some View {
        if bare {
            Button(action: action) {
                Image(systemName: "xmark").font(.system(size: 15, weight: .semibold)).foregroundStyle(Brand.muted)
            }
            .accessibilityLabel("閉じる")
        } else {
            circle
        }
    }

    private var circle: some View {
        Button(action: action) {
            Image(systemName: "xmark")
                .font(.system(size: 13, weight: .bold))
                .foregroundStyle(Brand.muted)
                .frame(width: 30, height: 30)
                .background(Circle().fill(Brand.surface3))
                .frame(width: 44, height: 44)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("閉じる")
    }
}
