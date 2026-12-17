import SwiftUI

/// Tokens from public/assets/guide.css (light) with derived dark variants (Assets.xcassets).
enum G {
    static let ink = Color("Ink"), primary = Color("Primary"), steel = Color("Steel"), night = Color("Night")
    static let text = Color("Text"), muted = Color("Muted"), line = Color("Line"), lineStrong = Color("LineStrong")
    static let surface = Color("Surface"), canvas = Color("Canvas")
    static let radius: CGFloat = 2

    /// Lato body, Oswald display, Crimson Pro serif; all scale with Dynamic Type.
    static func body(_ size: CGFloat = 16, _ style: Font.TextStyle = .body) -> Font { .custom("Lato-Regular", size: size, relativeTo: style) }
    static func bold(_ size: CGFloat = 16, _ style: Font.TextStyle = .body) -> Font { .custom("Lato-Bold", size: size, relativeTo: style) }
    static func display(_ size: CGFloat = 22, _ style: Font.TextStyle = .title2) -> Font { .custom("Oswald-Regular", size: size, relativeTo: style).weight(.medium) }
    static func serif(_ size: CGFloat = 18, _ style: Font.TextStyle = .title3) -> Font { .custom("CrimsonPro-Regular", size: size, relativeTo: style) }
    static func mono(_ size: CGFloat = 15) -> Font { .system(size: size, design: .monospaced) }
}

enum Tone {
    case ok, warn, err, info, muted
    var fg: Color { switch self { case .ok: Color("Ok"); case .warn: Color("Warn"); case .err: Color("Err"); case .info: Color("Info"); case .muted: G.muted } }
    var bg: Color { switch self { case .ok: Color("OkBg"); case .warn: Color("WarnBg"); case .err: Color("ErrBg"); case .info: Color("InfoBg"); case .muted: G.canvas } }
}

struct Icon: View {
    let name: String
    var size: CGFloat = 20
    init(_ name: String, size: CGFloat = 20) { self.name = name; self.size = size }
    var body: some View {
        Image("icon-\(name)").renderingMode(.template).resizable().scaledToFit()
            .frame(width: size, height: size).accessibilityHidden(true)
    }
}

struct PrimaryButton: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(G.bold(16)).foregroundStyle(.white)
            .frame(maxWidth: .infinity, minHeight: 44)
            .background(G.primary.opacity(enabled ? (configuration.isPressed ? 0.8 : 1) : 0.4))
            .clipShape(RoundedRectangle(cornerRadius: G.radius))
    }
}

struct SecondaryButton: ButtonStyle {
    var tone: Color = G.ink
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(G.bold(15)).foregroundStyle(tone)
            .padding(.horizontal, 12).frame(minHeight: 40)
            .background(G.surface.opacity(configuration.isPressed ? 0.6 : 1))
            .overlay(RoundedRectangle(cornerRadius: G.radius).stroke(G.lineStrong, lineWidth: 1))
    }
}

struct Card<Content: View>: View {
    @ViewBuilder var content: Content
    var body: some View {
        VStack(alignment: .leading, spacing: 10) { content }
            .padding(16).frame(maxWidth: .infinity, alignment: .leading)
            .background(G.surface)
            .overlay(RoundedRectangle(cornerRadius: G.radius).stroke(G.line, lineWidth: 1))
    }
}

struct Notice: View {
    let tone: Tone
    let text: String
    var body: some View {
        Text(text).font(G.body(14, .callout)).foregroundStyle(tone.fg)
            .fixedSize(horizontal: false, vertical: true)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(.vertical, 10).padding(.leading, 13).padding(.trailing, 10)
            .background(alignment: .leading) { Rectangle().fill(tone.fg).frame(width: 3) }
            .background(tone.bg)
        .accessibilityElement(children: .combine)
    }
}

struct Badge: View {
    let text: String
    let tone: Tone
    var body: some View {
        Text(text.uppercased(with: Locale(identifier: "tr_TR"))).font(G.bold(11, .caption2)).tracking(0.6)
            .padding(.horizontal, 6).padding(.vertical, 2)
            .foregroundStyle(tone.fg).background(tone.bg)
            .overlay(RoundedRectangle(cornerRadius: G.radius).stroke(tone.fg.opacity(0.35), lineWidth: 1))
    }
}

struct FieldLabel: View {
    let text: String
    init(_ t: String) { text = t }
    var body: some View { Text(text).font(G.bold(13, .footnote)).foregroundStyle(G.muted) }
}

struct InputStyle: ViewModifier {
    func body(content: Content) -> some View {
        content.font(G.body(16)).padding(10).background(G.surface)
            .overlay(RoundedRectangle(cornerRadius: G.radius).stroke(G.lineStrong, lineWidth: 1))
    }
}
extension View { func guideInput() -> some View { modifier(InputStyle()) } }

/// Header band: night strip with logo and steel underline, as on the panel.
struct Masthead: View {
    var subtitle: String? = nil
    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 10) {
                Image("Logo").renderingMode(.template).resizable().frame(width: 26, height: 26).foregroundStyle(.white)
                    .accessibilityHidden(true)
                Text("GUIDE").font(G.display(20)).tracking(2).foregroundStyle(.white)
                if let subtitle { Text(subtitle).font(G.body(13, .footnote)).foregroundStyle(.white.opacity(0.7)) }
                Spacer()
            }
            .padding(.horizontal, 16).padding(.vertical, 12).background(G.night)
            Rectangle().fill(G.steel).frame(height: 3)
        }
        .accessibilityElement(children: .combine).accessibilityLabel("GUIDE \(subtitle ?? "")")
        .accessibilityAddTraits(.isHeader)
    }
}

func groupFingerprint(_ s: String) -> String {
    // Only whitespace is presentation; every other character (base64url "-" / "_") is part of the fingerprint.
    let compact = s.filter { !$0.isWhitespace }
    guard compact.count > 4, !s.contains(" ") else { return s }
    var out: [String] = []
    var i = compact.startIndex
    while i < compact.endIndex {
        let j = compact.index(i, offsetBy: 4, limitedBy: compact.endIndex) ?? compact.endIndex
        out.append(String(compact[i..<j])); i = j
    }
    return out.joined(separator: " ")
}

/// Fingerprint block: monospaced, grouped by 4, read aloud group by group by VoiceOver.
struct FingerprintView: View {
    let value: String
    var body: some View {
        let g = groupFingerprint(value)
        Text(g).font(G.mono(17)).foregroundStyle(G.ink).textSelection(.enabled)
            .padding(12).frame(maxWidth: .infinity, alignment: .leading)
            .background(G.canvas).overlay(RoundedRectangle(cornerRadius: G.radius).stroke(G.line))
            .accessibilityLabel("Parmak izi: " + g.split(separator: " ").map { $0.map(String.init).joined(separator: " ") }.joined(separator: ", "))
            .accessibilityIdentifier("fingerprint")
    }
}

func formatBytes(_ n: UInt64) -> String {
    let f = ByteCountFormatter(); f.countStyle = .file
    return f.string(fromByteCount: Int64(n))
}

func shortTime(_ iso: String?) -> String {
    guard let iso else { return "" }
    let p = ISO8601DateFormatter(); p.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
    let d = p.date(from: iso) ?? ISO8601DateFormatter().date(from: iso)
    guard let d else { return "" }
    let f = DateFormatter(); f.locale = Locale(identifier: "tr_TR")
    f.dateFormat = Calendar.current.isDateInToday(d) ? "HH:mm" : "d MMM HH:mm"
    return f.string(from: d)
}

/// Initials avatar (no photos in GUIDE).
struct Avatar: View {
    let name: String
    var group = false
    var size: CGFloat = 44
    var initials: String {
        let parts = name.split(whereSeparator: { $0 == " " || $0 == "." || $0 == "@" }).prefix(2)
        let s = parts.compactMap { $0.first.map(String.init) }.joined()
        return s.isEmpty ? "?" : s.uppercased(with: Locale(identifier: "tr_TR"))
    }
    var body: some View {
        ZStack {
            Circle().fill(G.steel.opacity(0.18))
            if group { Image("icon-chat-group").renderingMode(.template).resizable().scaledToFit().padding(size * 0.26).foregroundStyle(G.steel) }
            else { Text(initials).font(G.bold(size * 0.38)).foregroundStyle(G.steel) }
        }
        .frame(width: size, height: size).accessibilityHidden(true)
    }
}
