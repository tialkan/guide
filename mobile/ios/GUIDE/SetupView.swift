import SwiftUI
import UniformTypeIdentifiers

/// One question per screen on the dark wizard background; progress dots on top.
struct SetupView: View {
    @EnvironmentObject var m: AppModel
    @State private var edgeUrl = "https://"
    @State private var ca = ""
    @State private var changing = false   // back at the address although a server is saved
    @State private var askCA = false      // institution: second question (CA) after the address
    @State private var code = ""
    @State private var askAccount = false // enroll: account after the code

    var step: SetupStep { changing ? .institution : m.status?.step ?? .institution }
    var dot: Int {
        switch step {
        case .institution: askCA ? 1 : 0
        case .enroll: askAccount ? 3 : 2
        case .awaiting: 4
        case .login: 5
        }
    }

    var body: some View {
        VStack(spacing: 0) {
                HStack(spacing: 10) {
                    Image("Logo").renderingMode(.template).resizable().frame(width: 24, height: 24)
                    Text("GUIDE").font(G.display(18)).tracking(2)
                    Spacer()
                }
                .foregroundStyle(.white).padding(.horizontal, 24).padding(.top, 8)
                .accessibilityElement(children: .combine).accessibilityLabel("GUIDE kurulum")
                Dots(index: dot, count: 6).padding(.top, 18)
                ScrollView {
                    VStack(alignment: .leading, spacing: 22) {
                        Banners()
                        switch step {
                        case .institution:
                            if askCA { CAStep(url: edgeUrl, ca: $ca, back: { askCA = false }, done: { changing = false; askCA = false }) }
                            else {
                                AddressStep(url: $edgeUrl) { askCA = true }
                                if changing { BackLink { changing = false } }
                            }
                        case .enroll:
                            if askAccount { AccountStep(code: code, back: { askAccount = false }) }
                            else { CodeStep(code: $code, next: { askAccount = true }, changeServer: changeServer) }
                        case .awaiting: AwaitingStep(changeServer: changeServer)
                        case .login: LoginStep()
                        }
                    }
                    .padding(24)
                }
                .scrollDismissesKeyboard(.interactively)
        }
        // Background outside the layout so the content keeps the safe area and keyboard avoidance.
        .background { SetupBackground() }
        .animation(.easeInOut(duration: 0.25), value: dot)
        .onChange(of: m.enrollRejected) { _, rejected in if rejected { code = ""; askAccount = false } }
        // A new enrollment that did not go through goes on here with another code.
        .onChange(of: m.status?.step) { _, s in if s == .awaiting { code = ""; askAccount = false } }
    }

    private func changeServer() {
        edgeUrl = m.status?.edgeUrl ?? edgeUrl
        askCA = false; askAccount = false; changing = true
    }
}

struct Dots: View {
    let index: Int, count: Int
    var body: some View {
        HStack(spacing: 8) {
            ForEach(0..<count, id: \.self) { i in
                Capsule().fill(i <= index ? Color.white : Color.white.opacity(0.3))
                    .frame(width: i == index ? 22 : 8, height: 8)
            }
        }
        .accessibilityElement().accessibilityLabel("Adım \(index + 1) / \(count)")
    }
}

struct Question: View {
    let title: String, text: String
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text(title).font(G.display(30, .largeTitle)).foregroundStyle(.white).accessibilityAddTraits(.isHeader)
            Text(text).font(G.serif(19, .body)).foregroundStyle(.white.opacity(0.85)).fixedSize(horizontal: false, vertical: true)
        }
    }
}

/// Large white input on the dark background.
struct BigField<F: View>: View {
    @ViewBuilder var field: F
    var body: some View {
        field.font(G.body(20, .title3)).padding(.horizontal, 16).frame(minHeight: 56)
            .background(G.surface).clipShape(RoundedRectangle(cornerRadius: 10))
    }
}

struct WizardButton: ButtonStyle {
    @Environment(\.isEnabled) private var enabled
    func makeBody(configuration: Configuration) -> some View {
        configuration.label.font(G.bold(18, .headline)).foregroundStyle(G.night)
            .frame(maxWidth: .infinity, minHeight: 56)
            .background(Color.white.opacity(enabled ? (configuration.isPressed ? 0.8 : 1) : 0.35))
            .clipShape(RoundedRectangle(cornerRadius: 10))
    }
}

struct BackLink: View {
    var title = "Geri"
    let action: () -> Void
    var body: some View {
        Button(title, action: action).font(G.bold(16)).foregroundStyle(.white.opacity(0.85)).frame(minHeight: 44)
    }
}

struct AddressStep: View {
    @Binding var url: String
    let next: () -> Void
    var valid: Bool { url.hasPrefix("https://") && url.count > 10 }
    var body: some View {
        Question(title: "Kurumunuzun adresi", text: "Bilgi işlem biriminin verdiği GUIDE sunucu adresini girin.")
        BigField {
            TextField("https://guide.kurum.edu.tr", text: $url).keyboardType(.URL)
                .textInputAutocapitalization(.never).autocorrectionDisabled().textContentType(.URL)
                .submitLabel(.next).onSubmit { if valid { next() } }
                .accessibilityLabel("Sunucu adresi").accessibilityIdentifier("edgeUrl")
        }
        Button("Devam", action: next).buttonStyle(WizardButton()).disabled(!valid).accessibilityIdentifier("addressContinue")
    }
}

struct CAStep: View {
    @EnvironmentObject var m: AppModel
    let url: String
    @Binding var ca: String
    let back: () -> Void
    let done: () -> Void
    @State private var picking = false
    @State private var pasting = false
    var valid: Bool { ca.contains("BEGIN CERTIFICATE") }
    var body: some View {
        Question(title: "Kurum sertifikası", text: "Sunucunun kök sertifikasını (CA) Dosyalar'dan seçin. Bu, bağlandığınız sunucunun gerçekten kurumunuza ait olduğunu doğrular.")
        Button { picking = true } label: {
            Label { Text(valid ? "Sertifika seçildi" : "Dosyalar'dan seç") } icon: { Icon(valid ? "accept" : "certificate", size: 20) }
        }
        .buttonStyle(WizardButton()).accessibilityIdentifier("pickCA")
        DisclosureGroup(isExpanded: $pasting) {
            TextEditor(text: $ca).font(G.mono(.caption)).frame(minHeight: 140).scrollContentBackground(.hidden)
                .padding(6).background(G.surface).clipShape(RoundedRectangle(cornerRadius: 10))
                .accessibilityLabel("Sertifika metni").accessibilityIdentifier("caPem")
        } label: { Text("Ya da metin olarak yapıştırın").font(G.body(15)).foregroundStyle(.white.opacity(0.85)) }
        .tint(.white)
        if let p = m.serverProblem {
            VStack(alignment: .leading, spacing: 10) {
                Notice(tone: .warn, text: p.text).accessibilityIdentifier("serverProblem")
                Button(p.aboutCA ? "Başka sertifika seç" : "Adresi düzelt") {
                    m.forgetServerProblem()
                    if p.aboutCA { picking = true } else { back() }
                }
                .buttonStyle(WizardButton()).accessibilityIdentifier("fixServer")
                if p.maybeNetwork { BackLink(title: "Ayarlar'ı aç") { Platform.openSettings() } }
                BackLink(title: "Yine de devam et") { connect(anyway: true) }.disabled(m.busy).accessibilityIdentifier("continueAnyway")
            }
        }
        Button(m.busy ? "Bağlanıyor…" : m.serverProblem == nil ? "Bağlan" : "Yeniden dene") { connect() }
            .buttonStyle(WizardButton()).disabled(!valid || m.busy).accessibilityIdentifier("institutionContinue")
            .onChange(of: ca) { _, _ in m.forgetServerProblem() }
        BackLink(action: { m.forgetServerProblem(); back() })
            .fileImporter(isPresented: $picking, allowedContentTypes: [.x509Certificate, .data, .text]) { r in
                guard case let .success(u) = r else { return }
                let s = u.startAccessingSecurityScopedResource(); defer { if s { u.stopAccessingSecurityScopedResource() } }
                if let t = try? String(contentsOf: u, encoding: .utf8), t.contains("BEGIN CERTIFICATE") { ca = t }
                else { m.error = "Seçilen dosya bir PEM sertifikası değil." }
            }
    }

    private func connect(anyway: Bool = false) {
        Task { if await m.connect(url: url.trimmingCharacters(in: .whitespaces), ca: ca, anyway: anyway) { done() } }
    }
}

struct CodeStep: View {
    @EnvironmentObject var m: AppModel
    @Binding var code: String
    let next: () -> Void
    let changeServer: () -> Void
    var body: some View {
        Question(title: "Kayıt kodu", text: "Yöneticinizin size verdiği tek kullanımlık kodu girin.")
        if m.enrollRejected {
            Notice(tone: .err, text: "Kayıt isteğiniz reddedildi. Yöneticinizden yeni bir kayıt kodu isteyin.")
        }
        BigField {
            TextField("Kayıt kodu", text: $code).textInputAutocapitalization(.characters).autocorrectionDisabled()
                .textContentType(.oneTimeCode).submitLabel(.next).onSubmit { if !code.isEmpty { next() } }
                .accessibilityIdentifier("enrollCode")
        }
        Button("Devam", action: next).buttonStyle(WizardButton()).disabled(code.trimmingCharacters(in: .whitespaces).isEmpty)
            .accessibilityIdentifier("codeContinue")
        if let url = m.status?.edgeUrl {
            Text("Sunucu: \(url)").font(G.body(14, .footnote)).foregroundStyle(.white.opacity(0.85)).textSelection(.enabled)
        }
        BackLink(title: "Sunucuyu değiştir", action: changeServer).accessibilityIdentifier("changeServer")
    }
}

struct AccountStep: View {
    @EnvironmentObject var m: AppModel
    let code: String
    let back: () -> Void
    @State private var user = ""
    @State private var password = ""
    @State private var device = UIDevice.current.name
    var body: some View {
        Question(title: "Kurum hesabınız", text: "Bu cihazın anahtarları yalnız bu iPhone'un Anahtar Zinciri'nde tutulur.")
        VStack(spacing: 10) {
            BigField { TextField("Kullanıcı adı", text: $user).textInputAutocapitalization(.never).autocorrectionDisabled()
                .textContentType(.username).accessibilityIdentifier("enrollUser") }
            BigField { SecureField("Parola", text: $password).textContentType(.password).accessibilityIdentifier("enrollPassword") }
            BigField { TextField("Cihaz adı", text: $device).accessibilityLabel("Cihaz adı").accessibilityIdentifier("deviceName") }
        }
        Button("Kaydı gönder") {
            Task { if await m.enroll(code: code.trimmingCharacters(in: .whitespaces), user: user, password: password, device: device) != nil { password = "" } }
        }
        .buttonStyle(WizardButton()).disabled(m.busy || user.isEmpty || password.isEmpty || device.isEmpty)
        .accessibilityIdentifier("enrollSubmit")
        BackLink(action: back)
    }
}

struct AwaitingStep: View {
    @EnvironmentObject var m: AppModel
    let changeServer: () -> Void
    @State private var confirmChange = false
    @State private var pulse = false
    var body: some View {
        Question(title: "Onay bekleniyor", text: "Yöneticiniz onayladığında kendiliğinden devam edeceğiz. Yönetici sizden aşağıdaki parmak izini okumanızı isteyebilir.")
        HStack {
            Spacer()
            ZStack {
                Circle().stroke(Color.white.opacity(0.25), lineWidth: 2).frame(width: 96, height: 96)
                    .scaleEffect(pulse ? 1.25 : 0.9).opacity(pulse ? 0 : 1)
                Circle().fill(Color.white.opacity(0.12)).frame(width: 84, height: 84)
                Image("icon-device-pending").renderingMode(.template).resizable().frame(width: 38, height: 38).foregroundStyle(.white)
            }
            .accessibilityHidden(true)
            Spacer()
        }
        .frame(height: 120)
        .onAppear { withAnimation(.easeOut(duration: 1.8).repeatForever(autoreverses: false)) { pulse = true } }
        VStack(alignment: .leading, spacing: 8) {
            Text("Bu cihazın parmak izi").font(G.bold(14)).foregroundStyle(.white.opacity(0.8))
            FingerprintView(value: m.status?.deviceFingerprint ?? "—")
            if let id = m.status?.deviceId {
                Text("Cihaz kimliği: \(id)").font(G.mono(.caption2)).foregroundStyle(.white.opacity(0.7)).textSelection(.enabled)
            }
        }
        BackLink(title: "Sunucuyu değiştir") { confirmChange = true }.disabled(m.busy).accessibilityIdentifier("changeServer")
            .confirmationDialog("Bekleyen kayıt iptal edilsin mi?", isPresented: $confirmChange, titleVisibility: .visible) {
                Button("Kaydı iptal et ve sunucuyu değiştir", role: .destructive) { Task { if await m.cancelEnrollment() { changeServer() } } }
            } message: { Text("Yeniden kaydolmak için yöneticinizden yeni bir kayıt kodu istemeniz gerekir.") }
        Color.clear.frame(height: 1).task {
            while !Task.isCancelled {
                let last = await m.poll()
                if last == .approved { Platform.haptic(success: true) }
                if last == .approved || last == .rejected || last == .notPending { break }
                try? await Task.sleep(for: .seconds(4))
            }
        }
    }
}

struct LoginStep: View {
    @EnvironmentObject var m: AppModel
    @State private var user = ""
    @State private var password = ""
    @State private var renewing = false
    var expired: Bool { m.status?.certState == .expired }
    var body: some View {
        Group {
            if renewing { ReenrollStep(back: { renewing = false }) }
            else {
                Question(title: expired ? "Cihaz kaydı sona erdi" : "Hoş geldiniz",
                         text: expired ? "Bu telefonla devam etmek için cihazı yeniden kaydedin." : "Kurum hesabınızla giriş yapın.")
                if let n = certNotice(m.status?.certState, expiresAt: m.status?.certExpiresAt) {
                    Notice(tone: expired ? .err : .warn, text: n).accessibilityIdentifier("certNotice")
                }
                if expired {
                    Button("Bu cihazı yeniden kaydet") { m.error = nil; renewing = true }.buttonStyle(WizardButton()).accessibilityIdentifier("reenroll")
                } else {
                    VStack(spacing: 10) {
                        BigField { TextField("Kullanıcı adı", text: $user).textInputAutocapitalization(.never).autocorrectionDisabled()
                            .textContentType(.username).accessibilityIdentifier("loginUser") }
                        BigField { SecureField("Parola", text: $password).textContentType(.password)
                            .submitLabel(.go).onSubmit { if ready { signIn() } }
                            .accessibilityIdentifier("loginPassword") }
                    }
                    Button("Giriş yap", action: signIn).buttonStyle(WizardButton()).disabled(!ready).accessibilityIdentifier("loginSubmit")
                    // Always here: a revoked device often looks like a lost connection from the phone.
                    BackLink(title: "Bu cihazı yeniden kaydet") { m.error = nil; renewing = true }.accessibilityIdentifier("reenroll")
                }
                if m.history { BackLink(title: "Kayıtlı mesajları göster") { m.showHistory() }.accessibilityIdentifier("showHistory") }
            }
        }
        .onAppear { if user.isEmpty { user = m.status?.username ?? "" } }
    }

    private var ready: Bool { !m.busy && !user.isEmpty && !password.isEmpty }
    private func signIn() { Task { await m.login(user: user, password: password); password = "" } }
}

/// A new code and the administrator's approval, like the first enrollment. The old keys go only after the confirmation.
struct ReenrollStep: View {
    @EnvironmentObject var m: AppModel
    let back: () -> Void
    @State private var form = ReenrollForm(device: UIDevice.current.name)
    var ready: Bool { !m.busy && ![form.code.trimmingCharacters(in: .whitespaces), form.user, form.password, form.device].contains("") }
    var body: some View {
        Question(title: "Cihazı yeniden kaydet", text: "Kaydın süresi dolduysa ya da yöneticiniz cihazı iptal ettiyse yeni bir kayıt kodu isteyin.")
        VStack(spacing: 10) {
            BigField { TextField("Kayıt kodu", text: $form.code).textInputAutocapitalization(.characters).autocorrectionDisabled()
                .textContentType(.oneTimeCode).accessibilityIdentifier("reenrollCode") }
            BigField { TextField("Kullanıcı adı", text: $form.user).textInputAutocapitalization(.never).autocorrectionDisabled()
                .textContentType(.username).accessibilityIdentifier("reenrollUser") }
            BigField { SecureField("Parola", text: $form.password).textContentType(.password).accessibilityIdentifier("reenrollPassword") }
            BigField { TextField("Cihaz adı", text: $form.device).accessibilityLabel("Cihaz adı") }
        }
        Button("Yeniden kaydet") { m.askReenroll(form) }
            .buttonStyle(WizardButton()).disabled(!ready).accessibilityIdentifier("reenrollSubmit")
            .confirmationDialog("Bu cihaz yeniden kaydedilsin mi?",
                                isPresented: Binding(get: { m.reenrollRequest != nil }, set: { if !$0 { m.declineReenroll() } }), titleVisibility: .visible) {
                // The dialog clears the request as it closes, so the answer carries the form itself.
                Button("Yeniden kaydet", role: .destructive) { m.askReenroll(form); m.confirmReenroll(); form.password = "" }
            } message: {
                Text("Bu telefondaki eski cihaz anahtarları silinir ve yöneticinizin yeniden onaylaması gerekir. Henüz almadığınız dosyaların yeniden gönderilmesi gerekebilir. Kayıtlı mesajlarınız kalır.")
            }
            .onAppear { if form.user.isEmpty { form.user = m.status?.username ?? "" } }
        BackLink(action: back)
    }
}
