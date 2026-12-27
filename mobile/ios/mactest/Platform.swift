/// Stands in for GUIDE/Platform.swift (UIKit) when the tests run on a Mac.
@MainActor
enum Platform {
    static var active = true
    static var voiceOver = false
    static func haptic(success: Bool) {}
    static func announce(_ text: String) {}
}
