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
        Curtain.shared.install()
    }

    var body: some Scene {
        WindowGroup {
            RootView().environmentObject(model)
                .tint(G.steel)
                .task { await model.start() }
                .onChange(of: phase) { _, p in
                    // iOS drops the realtime connection in background; resume on return (ADR 0011).
                    if p == .active, model.status != nil { Task { await model.start() } }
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
            } else if !m.inside {
                SetupView()
            } else {
                MainTabs()
            }
        }
        .overlay(alignment: .top) { TopBanners() }
        .sheet(item: Binding(get: { m.trustPrompt }, set: { if $0 == nil { m.cancelTrust() } }), onDismiss: { m.nextTrust() }) {
            TrustSheet(prompt: $0).presentationDetents([.medium, .large])
        }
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
    @State private var confirmErase = false
    var body: some View {
        VStack(spacing: 8) {
            if let e = m.error {
                Notice(tone: .err, text: e).onTapGesture { m.error = nil }
                    .accessibilityAddTraits(.isButton)
                    .accessibilityHint("Kapatmak için iki kez dokunun").accessibilityIdentifier("errorBanner")
            }
            if m.storeDamaged {
                ActionNotice(tone: .warn, text: "Bu telefondaki mesaj geçmişinin bir kısmı okunamıyor. Okunabilen mesajlar kurtarılabilir; bozuk dosya kenarda saklanır.",
                             action: "Mesajları kurtar") { Task { await m.recoverStore() } }
            }
            if m.otherUser {
                ActionNotice(tone: .warn, text: "Bu telefonda başka bir kullanıcının mesajları duruyor.", action: "Bu mesajları sil") { confirmErase = true }
            }
        }
        .confirmationDialog("Önceki kullanıcının mesajları silinsin mi?", isPresented: $confirmErase, titleVisibility: .visible) {
            Button("Mesajları sil", role: .destructive) { Task { await m.eraseOtherUser() } }
        } message: { Text("Bu telefondaki mesajlar ve onaylanmış cihaz kayıtları silinir. Geri alınamaz.") }
    }
}

struct ActionNotice: View {
    let tone: Tone, text: String, action: String
    let run: () -> Void
    var body: some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(text).font(G.body(14, .callout)).foregroundStyle(tone.fg).fixedSize(horizontal: false, vertical: true)
            Button(action, action: run).font(G.bold(15, .callout)).buttonStyle(.borderless).tint(tone.fg).frame(minHeight: 44)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .padding(.top, 10).padding(.leading, 13).padding(.trailing, 10)
        .background(alignment: .leading) { Rectangle().fill(tone.fg).frame(width: 3) }
        .background(tone.bg)
        .accessibilityElement(children: .contain)
    }
}

/// Plain "verify this person" sheet, like Messages' contact key verification. A changed device is
/// ticked by itself, and the prominent button is then the one that does not send.
struct TrustSheet: View {
    @EnvironmentObject var m: AppModel
    let prompt: TrustPrompt
    @State private var ticked: Set<String> = []
    var body: some View {
        let changed = prompt.pending.contains(where: needsOwnTick)
        let buttons = trustButtons(prompt.pending, receiving: prompt.receiving)
        ScrollView {
            VStack(spacing: 18) {
                Image("icon-fingerprint").renderingMode(.template).resizable().scaledToFit()
                    .frame(width: 44, height: 44).foregroundStyle(changed ? Color("Err") : G.steel).padding(.top, 24)
                    .accessibilityHidden(true)
                Text(trustTitle(prompt.pending)).font(G.display(26, .title)).foregroundStyle(G.ink).multilineTextAlignment(.center)
                    .accessibilityAddTraits(.isHeader)
                Text(prompt.receiving ? "Dosya henüz indirilmedi. Onayınız hatırlanır, bu cihaz için yeniden sorulmaz."
                                      : "Henüz hiçbir şey gönderilmedi. Onayınız hatırlanır, bu cihaz için yeniden sorulmaz.")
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
                        .accessibilityElement(children: .combine)
                        Text(trustText(p, myId: m.myId)).font(G.body(15, .subheadline)).foregroundStyle(G.text)
                            .fixedSize(horizontal: false, vertical: true)
                        FingerprintView(value: p.contact.fingerprint)
                        if p.reason == .keyChanged, let old = p.storedFingerprint {
                            Text("Önceki parmak izi: \(groupFingerprint(old))").font(G.body(13, .footnote)).foregroundStyle(G.muted)
                        }
                        if needsOwnTick(p) {
                            Toggle("Bu cihazın izini kişiyle karşılaştırdım, aynı", isOn: tick(p.contact.deviceId))
                                .font(G.bold(15, .subheadline)).accessibilityIdentifier("tick-\(p.contact.deviceId)")
                        }
                    }
                    .frame(maxWidth: .infinity, alignment: .leading)
                }
                VStack(spacing: 10) {
                    if buttons.declineFirst {
                        Button(buttons.decline) { m.cancelTrust() }.buttonStyle(PrimaryButton()).accessibilityIdentifier("declineFingerprint")
                        approve(buttons.approve).font(G.bold(16)).frame(minHeight: 44).tint(Color("Err"))
                    } else {
                        approve(buttons.approve).buttonStyle(PrimaryButton())
                        Button(buttons.decline) { m.cancelTrust() }.font(G.bold(16)).frame(minHeight: 44).accessibilityIdentifier("declineFingerprint")
                    }
                }
                .padding(.top, 6)
            }
            .padding(.horizontal, 22).padding(.bottom, 24)
        }
        .background(G.surface)
    }

    private func approve(_ title: String) -> some View {
        Button(title) { m.approveTrust(ticked: ticked) }
            .disabled(approvals(prompt.pending, ticked: ticked) == nil)
            .accessibilityIdentifier("approveFingerprint")
    }

    private func tick(_ id: String) -> Binding<Bool> {
        Binding(get: { ticked.contains(id) }, set: { if $0 { ticked.insert(id) } else { ticked.remove(id) } })
    }
}
