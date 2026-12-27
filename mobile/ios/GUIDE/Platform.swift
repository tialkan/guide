import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// The UIKit calls the model needs. mactest/Platform.swift stands in for them on a Mac.
@MainActor
enum Platform {
    static var active: Bool { UIApplication.shared.applicationState == .active }

    static func haptic(success: Bool) {
        UINotificationFeedbackGenerator().notificationOccurred(success ? .success : .error)
    }

    /// Spoken by VoiceOver without moving the focus.
    static func announce(_ text: String) {
        AccessibilityNotification.Announcement(text).post()
    }

    static var voiceOver: Bool { UIAccessibility.isVoiceOverRunning }

    /// Stays on this phone: no Universal Clipboard to the user's other devices.
    static func copy(_ text: String) {
        UIPasteboard.general.setItems([[UTType.utf8PlainText.identifier: text]], options: [.localOnly: true])
    }

    static func openSettings() {
        if let u = URL(string: UIApplication.openSettingsURLString) { UIApplication.shared.open(u) }
    }
}

/// Covers the app switcher picture. Its own window, so that sheets are covered too. Only in the
/// background: a file picker, a share sheet or a permission question makes the app merely inactive.
@MainActor
final class Curtain {
    static let shared = Curtain()
    private var windows: [ObjectIdentifier: UIWindow] = [:]
    private var observers: [NSObjectProtocol] = []

    func install() {
        guard observers.isEmpty else { return }
        let c = NotificationCenter.default
        // Synchronous (queue nil, posted on the main thread): the picture is taken right after this returns.
        observers = [
            c.addObserver(forName: UIScene.didEnterBackgroundNotification, object: nil, queue: nil) { n in
                MainActor.assumeIsolated { Curtain.shared.draw(n.object as? UIWindowScene) }
            },
            c.addObserver(forName: UIScene.willEnterForegroundNotification, object: nil, queue: nil) { n in
                MainActor.assumeIsolated { Curtain.shared.lift(n.object as? UIWindowScene) }
            },
        ]
    }

    private func draw(_ scene: UIWindowScene?) {
        guard let scene, windows[ObjectIdentifier(scene)] == nil else { return }
        let w = UIWindow(windowScene: scene)
        w.windowLevel = .alert + 1
        w.rootViewController = UIHostingController(rootView: CurtainView())
        w.isHidden = false
        w.layoutIfNeeded()
        windows[ObjectIdentifier(scene)] = w
    }

    private func lift(_ scene: UIWindowScene?) {
        guard let scene else { return }
        windows.removeValue(forKey: ObjectIdentifier(scene))?.isHidden = true
    }
}

struct CurtainView: View {
    var body: some View {
        VStack(spacing: 12) {
            Image("Logo").renderingMode(.template).resizable().frame(width: 56, height: 56)
            Text("GUIDE").font(G.display(24)).tracking(3)
        }
        .foregroundStyle(.white)
        .frame(maxWidth: .infinity, maxHeight: .infinity)
        .background(G.night).ignoresSafeArea()
        .accessibilityHidden(true)
    }
}
