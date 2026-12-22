import SwiftUI
import UIKit

@main
struct GuideApp: App {
    @StateObject private var model = AppModel()
    @Environment(\.scenePhase) private var phase

    init() {
        // Corporate type on native navigation bars (Oswald large titles, Lato inline).
        let nav = UINavigationBar.appearance()
        if let big = UIFont(name: "Oswald-Regular", size: 34) {
            nav.largeTitleTextAttributes = [.font: UIFontMetrics(forTextStyle: .largeTitle).scaledFont(for: big), .foregroundColor: UIColor(named: "Ink")!]
        }
        if let small = UIFont(name: "Lato-Bold", size: 17) {
            nav.titleTextAttributes = [.font: UIFontMetrics(forTextStyle: .headline).scaledFont(for: small), .foregroundColor: UIColor(named: "Ink")!]
        }
    }

    var body: some Scene {
        WindowGroup {
            RootView().environmentObject(model)
                .tint(G.steel)
                .task { await model.start() }
                .onChange(of: phase) { _, p in
                    // iOS drops the realtime connection in background; resume on return (ADR 0011).
                    if p == .active, model.me != nil { Task { await model.start() } }
                }
        }
    }
}

struct RootView: View {
    @EnvironmentObject var m: AppModel
    var body: some View {
        Group {
            if let f = m.fatal {
                VStack(spacing: 0) { Masthead(); Notice(tone: .err, text: f).padding(16); Spacer() }
            } else if m.status == nil {
                ProgressView().tint(.white).accessibilityLabel("Profil açılıyor")
                    .frame(maxWidth: .infinity, maxHeight: .infinity)
                    .background { SetupBackground() }
            } else if m.me == nil {
                SetupView()
            } else {
                MainTabs()
            }
        }
        .overlay(alignment: .top) { TopBanners() }
        .sheet(item: Binding(get: { m.trustPrompt }, set: { if $0 == nil { m.cancelTrust() } })) { TrustSheet(prompt: $0).presentationDetents([.medium, .large]) }
    }
}

struct SetupBackground: View {
    var body: some View {
        // Owner-approved texture, wizard only (mobile/assets/KAYNAK.md); white text on it is 13.9:1.
        GeometryReader { g in
            Image("SetupBackground").resizable().scaledToFill()
                .frame(width: g.size.width, height: g.size.height).clipped()
        }
        .background(G.night)
        .ignoresSafeArea().accessibilityHidden(true)
    }
}

/// "Bağlanıyor…" strip + transient in-app banner (foreground only; no push).
struct TopBanners: View {
    @EnvironmentObject var m: AppModel
    var body: some View {
        VStack(spacing: 6) {
            if let c = m.connection {
                HStack(spacing: 6) { ProgressView().controlSize(.mini).tint(.white); Text(c).font(G.bold(12, .caption)) }
                    .foregroundStyle(.white).frame(maxWidth: .infinity).padding(.vertical, 4)
                    .background(Color("Warn"))
                    .accessibilityElement(children: .combine)
            }
            if let t = m.toast {
                Text(t).font(G.bold(14, .callout)).foregroundStyle(.white)
                    .padding(.horizontal, 16).padding(.vertical, 10)
                    .background(G.night.opacity(0.92), in: Capsule())
                    .padding(.top, 4)
                    .transition(.move(edge: .top).combined(with: .opacity))
                    .onTapGesture { m.toast = nil }
                    .accessibilityAddTraits(.updatesFrequently)
            }
        }
        .animation(.spring(duration: 0.3), value: m.toast)
        .animation(.easeInOut, value: m.connection)
    }
}

/// Error banner inside screens (suggestion text only, never raw codes).
struct Banners: View {
    @EnvironmentObject var m: AppModel
    var body: some View {
        if let e = m.error {
            Notice(tone: .err, text: e).onTapGesture { m.error = nil }
                .accessibilityHint("Kapatmak için iki kez dokunun").accessibilityIdentifier("errorBanner")
        }
    }
}

/// Plain "verify this person" sheet, like Messages' contact key verification.
struct TrustSheet: View {
    @EnvironmentObject var m: AppModel
    let prompt: TrustPrompt
    var changed: Bool { prompt.pending.contains { $0.contact.trust == .changed } }
    var body: some View {
        ScrollView {
            VStack(spacing: 18) {
                Image("icon-fingerprint").renderingMode(.template).resizable().scaledToFit()
                    .frame(width: 44, height: 44).foregroundStyle(changed ? Color("Err") : G.steel).padding(.top, 24)
                    .accessibilityHidden(true)
                Text(changed ? "Parmak izi değişti" : "Kişiyi doğrulayın").font(G.display(26, .title)).foregroundStyle(G.ink)
                    .accessibilityAddTraits(.isHeader)
                Text(changed
                     ? "Bu kişinin cihazının parmak izi daha önce doğruladığınızdan farklı. Yüz yüze ya da telefonda karşılaştırmadan \(prompt.receiving ? "dosyayı almayın. Dosya henüz indirilmedi." : "göndermeyin.")"
                     : "Aşağıdaki parmak izini kişinin kendi Ayarlar ekranındakiyle yüz yüze ya da telefonda karşılaştırın. Aynıysa gönderebilirsiniz.")
                    .font(G.body(15, .subheadline)).foregroundStyle(G.muted).multilineTextAlignment(.center)
                ForEach(prompt.pending, id: \.contact.deviceId) { p in
                    VStack(alignment: .leading, spacing: 8) {
                        HStack(spacing: 10) {
                            Avatar(name: p.contact.displayName, size: 36)
                            VStack(alignment: .leading) {
                                Text(p.contact.displayName).font(G.bold(16, .headline))
                                Text(p.contact.deviceName).font(G.body(13, .footnote)).foregroundStyle(G.muted)
                            }
                        }
                        FingerprintView(value: p.contact.fingerprint)
                        if p.contact.trust == .changed, let old = p.storedFingerprint {
                            Text("Önceki parmak izi: \(groupFingerprint(old))").font(G.body(13, .footnote)).foregroundStyle(G.muted)
                        }
                    }
                }
                VStack(spacing: 10) {
                    Button(prompt.receiving ? "Doğruladım, al" : "Doğruladım, gönder") { m.approveTrust() }
                    .buttonStyle(PrimaryButton()).accessibilityIdentifier("approveFingerprint")
                    Button("Vazgeç") { m.cancelTrust() }.font(G.bold(16)).frame(minHeight: 44)
                }
                .padding(.top, 6)
            }
            .padding(.horizontal, 22).padding(.bottom, 24)
        }
        .background(G.surface)
    }
}
