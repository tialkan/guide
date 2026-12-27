import Combine
import Foundation

/// Rust thread → MainActor bridge.
final class Listener: EventListener, @unchecked Sendable {
    weak var model: AppModel?
    func onEvent(event: CoreEvent) {
        Task { @MainActor [weak model] in model?.handle(event) }
    }
}

/// Fingerprints the user must confirm before a send / message continues.
struct TrustPrompt: Identifiable {
    let id = UUID()
    let pending: [PendingDevice]
    /// The answer decides whether a file is received, not whether something is sent.
    let receiving: Bool
    let cancel: @MainActor () -> Void
    let resume: @MainActor ([Approval]) async -> Void
}

/// What the user typed to enroll this phone again. Nothing happens before the confirmation.
struct ReenrollForm {
    var code = "", user = "", password = "", device = ""
}

struct Progress: Equatable {
    var phase: Phase
    var done: UInt64
    var total: UInt64
    var fraction: Double { total == 0 ? 0 : min(1, Double(done) / Double(total)) }
}

@MainActor
final class AppModel: ObservableObject {
    static let profile = "varsayilan"

    @Published var status: ProfileStatus?
    @Published var me: Me?
    /// The chats stored on this phone can be read: signed in, or not signed out and no connection yet.
    @Published private(set) var history = false
    /// The user (or an expired certificate) asked for the sign-in screen although the history is readable.
    @Published var showLogin = false
    @Published var transfers = TransferLists(inbox: [], outbox: [])
    @Published var progress: [String: Progress] = [:]
    @Published var chats: [Chat] = []
    /// Why the chat list is not up to date; nil while it is.
    @Published private(set) var chatsProblem: SyncProblem?
    @Published private(set) var failedMessages: UInt64 = 0
    @Published var openMessages: [String: ChatMessages] = [:]
    @Published var contacts: [Contact] = []
    @Published var error: String? { didSet { if let error, error != oldValue { Platform.announce(error) } } }
    /// The message store on this phone is damaged: offer to keep what can be read.
    @Published private(set) var storeDamaged = false
    /// The messages of another user are on this phone; the enrollment waits until they are erased.
    @Published private(set) var otherUser = false
    @Published private(set) var serverProblem: ServerProblem?
    @Published private(set) var trustPrompt: TrustPrompt?
    /// Questions raised while another one was open.
    private var waitingPrompts: [TrustPrompt] = []
    @Published private(set) var reenrollRequest: ReenrollForm?
    /// Setup and sign-in only. Transfers and chats have their own sets: a long one must not lock the rest.
    @Published private(set) var busy = false
    /// Transfers this app is accepting, rejecting or resuming, also while their question is open.
    @Published private(set) var activeTransfers: Set<String> = []
    /// Chats with a text message on its way (files are not in it).
    @Published private(set) var sending: Set<String> = []
    @Published private(set) var connection: String?
    private var outage: Task<Void, Never>?
    private var outageAnnounced = false
    @Published var fatal: String?
    @Published var toast: String?
    /// Transfer id → file name in Gelen/ (the container path changes on app updates).
    @Published private var savedNames: [String: String] = [:]
    /// The administrator rejected the last enrollment: the code step says so.
    @Published private(set) var enrollRejected = false
    @Published var tab = 0
    @Published var readReceipts: ReadReceipts?
    /// The chat currently on screen; read reports go out only for it, only while active.
    var visibleChat: String?
    /// Raised when a session ends: a late answer must not fill the screens of the next user.
    private var epoch = 0
    private var restoring: Task<Void, Never>?
    private static let savedKey = "guide.saved.v1"
    private static let installedKey = "guide.installed.v1"

    private(set) var core: GuideCore?
    private let listener = Listener()
    private let defaults: UserDefaults
    private let ownsKeychain: Bool

    let profilesDir: URL
    let inboxDir: URL
    let outgoingDir: URL

    /// Signed in, or reading the stored history while the server is away.
    var inside: Bool { me != nil || (history && !showLogin) }
    var online: Bool { me != nil }
    /// The own user, also before the session is back.
    var myId: String? { me?.userId ?? status?.userId }

    /// Tests pass a fake core with their own directory and defaults; the Keychain is then not touched.
    init(core fake: GuideCore? = nil, root: URL? = nil, defaults: UserDefaults = .standard) {
        let fm = FileManager.default
        func dir(_ d: FileManager.SearchPathDirectory) -> URL { root ?? fm.urls(for: d, in: .userDomainMask)[0] }
        self.defaults = defaults
        ownsKeychain = fake == nil
        profilesDir = dir(.applicationSupportDirectory).appendingPathComponent("profiles", isDirectory: true)
        inboxDir = dir(.documentDirectory).appendingPathComponent("Gelen", isDirectory: true)
        outgoingDir = dir(.cachesDirectory).appendingPathComponent("giden", isDirectory: true)
        // Plaintext copies left by an earlier run: its send or confirmation never finished.
        try? fm.removeItem(at: outgoingDir)
        for d in [profilesDir, inboxDir, outgoingDir] { try? fm.createDirectory(at: d, withIntermediateDirectories: true) }
        // Profile files and received files stay on this device: no iCloud or device backup
        // (institutional data must not leave the site; Android sets allowBackup=false likewise).
        var v = URLResourceValues(); v.isExcludedFromBackup = true
        for dir in [profilesDir, inboxDir] { var d = dir; try? d.setResourceValues(v) }
        // New files take the class of the directory, the ones already there keep theirs.
        protect(inboxDir)
        for f in (try? fm.contentsOfDirectory(at: inboxDir, includingPropertiesForKeys: nil)) ?? [] { protect(f) }
        let names = defaults.dictionary(forKey: Self.savedKey) as? [String: String] ?? [:]
        savedNames = names.filter { [inboxDir] in fm.fileExists(atPath: inboxDir.appendingPathComponent($0.value).path) }
        listener.model = self
        if let fake { core = fake; return }
        settleKeychain()
        do {
            core = try GuideCore(profilesDir: profilesDir.path, profile: Self.profile,
                                 store: KeychainStore(profile: Self.profile), listener: listener)
        } catch {
            fatal = describe(error)
        }
    }

    private func settleKeychain() {
        Self.settleInstall(defaults, profilesDir: profilesDir, wipe: KeychainStore.deleteAll)
    }

    /// A reinstall would otherwise reuse the old device keys under a new enrollment. The marker is
    /// written only when the old items are really gone.
    static func settleInstall(_ defaults: UserDefaults, profilesDir: URL, wipe: () -> Bool) {
        switch installStep(marked: defaults.bool(forKey: installedKey), profileExists: profileExists(in: profilesDir)) {
        case .none: return
        case .mark: defaults.set(true, forKey: installedKey)
        case .wipe: if wipe() { defaults.set(true, forKey: installedKey) }
        }
    }

    /// Received files are closed while the phone is locked, but a running download can still finish.
    private func protect(_ url: URL) {
        #if os(iOS)
        try? FileManager.default.setAttributes([.protectionKey: FileProtectionType.completeUnlessOpen], ofItemAtPath: url.path)
        #endif
    }

    // MARK: - helpers

    func describe(_ e: Error) -> String {
        if let c = e as? CoreError {
            switch c {
            case let .Failed(code, message, suggestion):
                // Codes stay out of the UI; the core's Turkish suggestion is the user-facing text.
                return withNetworkHint(code, suggestion.isEmpty ? message : suggestion)
            case .TrustRequired: return "Cihaz parmak izi onayı gerekiyor."
            case .NotLoggedIn: return "Oturum kapalı; yeniden giriş yapın."
            case let .Invalid(message): return message
            }
        }
        return e.localizedDescription
    }

    private func code(_ e: Error) -> String {
        if case let .Failed(code, _, _)? = e as? CoreError { return code }
        return ""
    }

    /// Shows an error in the banner. Without a session it is the connection that is missing, not the sign-in.
    private func report(_ e: Error) async {
        if case .NotLoggedIn? = e as? CoreError {
            if me == nil, history {
                error = "Kurum sunucusuna bağlanılamadığı için bu işlem şimdi yapılamıyor."
                return
            }
            endSession()
            await refreshStatus()
            error = "Oturum kapandı; yeniden giriş yapın."
            return
        }
        noteCode(code(e))
        error = describe(e)
        Platform.haptic(success: false)
    }

    private func noteCode(_ code: String) {
        if code == "LOCAL_STORE" { storeDamaged = true }
        if code == "OTHER_USER" { otherUser = true }
    }

    /// Runs a core call, shows errors in the banner; returns nil on failure.
    @discardableResult
    func run<T>(_ f: (GuideCore) async throws -> T) async -> T? {
        guard let core else { return nil }
        do { error = nil; return try await f(core) }
        catch { await report(error); return nil }
    }

    /// `run` for setup and sign-in: one at a time.
    private func setup<T>(_ f: (GuideCore) async throws -> T) async -> T? {
        guard !busy else { return nil }
        busy = true; defer { busy = false }
        return await run(f)
    }

    /// `announce` for what the user waits for; other notices are only seen.
    func showToast(_ s: String, announce: Bool = false) {
        toast = s
        if announce { Platform.announce(s) }
        let stay = Platform.voiceOver ? 8 : 3
        Task { try? await Task.sleep(for: .seconds(stay)); if toast == s { toast = nil } }
    }

    private func connected() {
        outage?.cancel(); outage = nil
        if connection != nil { connection = nil }
        if outageAnnounced { outageAnnounced = false; Platform.announce("Kurum sunucusuna yeniden bağlanıldı.") }
    }

    /// Short breaks only show the strip. A long one is said once, not at every attempt.
    private func disconnected() {
        guard connection == nil else { return }
        connection = "Bağlanıyor…"
        outage = Task {
            try? await Task.sleep(for: .seconds(10))
            if Task.isCancelled { return }
            connection = "Kurum sunucusuna ulaşılamıyor, yeniden deneniyor"
            outageAnnounced = true
            Platform.announce("Kurum sunucusuna ulaşılamıyor.")
        }
    }

    /// The file this transfer was saved as, while it is still in Gelen/.
    func savedFile(_ t: TransferInfo) -> URL? {
        guard let n = savedNames[t.transferId] else { return nil }
        let u = inboxDir.appendingPathComponent(n)
        return FileManager.default.fileExists(atPath: u.path) ? u : nil
    }

    private func remember(_ id: String, _ path: String) {
        let name = (path as NSString).lastPathComponent
        // The user may have deleted an earlier file of this name: its transfer must not open this one.
        savedNames = savedNames.filter { $0.value != name }
        savedNames[id] = name
        protect(inboxDir.appendingPathComponent(name))
        defaults.set(savedNames, forKey: Self.savedKey)
    }

    func transfer(_ id: String) -> TransferInfo? {
        transfers.inbox.first { $0.transferId == id } ?? transfers.outbox.first { $0.transferId == id }
    }

    // MARK: - setup / session

    func start() async {
        guard let core, !busy else { return }
        do {
            let s = try await core.status()
            // Before the first screen: with the history readable the sign-in screen must not flash up.
            if s.step == .login, me == nil { await loadLocal() }
            status = s
            guard s.step == .login else { return }
            if s.certState == .expired, me == nil { showLogin = true; return }
        } catch { await report(error); return }
        restore()
    }

    /// The history on this phone, without asking the server. Closed after signing out.
    private func loadLocal() async {
        guard let core else { return }
        do {
            let list = try await core.localChats()
            history = true
            if me == nil || chats.isEmpty { chats = list.chats }
            failedMessages = list.failedMessages
        } catch {
            history = false
            noteCode(code(error))
        }
    }

    /// Continues the stored session, 2 to 30 seconds apart, until it is back, refused or there is no
    /// point in asking again (`keepTrying`). Meanwhile the stored history stays readable.
    private func restore(after delay: Int = 0) {
        guard let core else { return }
        restoring?.cancel()
        restoring = Task {
            var pause = delay, tries = 0
            while true {
                if pause > 0 { try? await Task.sleep(for: .seconds(pause)) }
                if Task.isCancelled { return }
                do {
                    let restored = try await core.restoreSession()
                    if Task.isCancelled { return }
                    connected()
                    if let restored {
                        if me == nil { error = nil }
                        me = restored; history = true; showLogin = false
                        await refreshAll()
                        if let id = visibleChat { await reload(id); await markRead(id) }
                    } else if me != nil || history {
                        endSession()
                        await refreshStatus()
                        error = "Oturum sona erdi; yeniden giriş yapın."
                    }
                    return
                } catch {
                    if Task.isCancelled { return }
                    tries += 1
                    guard keepTrying(code(error), tries: tries) else {
                        connected()
                        if code(error) == "CERT_EXPIRED" { me = nil }
                        if me == nil { showLogin = true }
                        await report(error)
                        await refreshStatus()
                        return
                    }
                    if me == nil, !history, connection == nil { self.error = describe(error) }
                    disconnected()
                }
                pause = min(max(pause * 2, 2), 30)
            }
        }
    }

    /// Nothing of the signed-in user stays behind for the next one.
    private func endSession() {
        epoch += 1
        restoring?.cancel()
        let open = [trustPrompt].compactMap { $0 } + waitingPrompts
        trustPrompt = nil; waitingPrompts = []
        open.forEach { $0.cancel() }
        connected()
        me = nil; history = false; showLogin = false; readReceipts = nil
        chats = []; chatsProblem = nil; failedMessages = 0
        contacts = []; openMessages = [:]; progress = [:]
        transfers = TransferLists(inbox: [], outbox: [])
    }

    /// From the sign-in screen back to the stored chats.
    func showHistory() {
        showLogin = false; error = nil
        if status?.certState != .expired { restore() }
    }

    /// Leaves the error banner alone: it is mostly called right after a failure.
    func refreshStatus() async {
        guard let core else { return }
        do { status = try await core.status() } catch { self.error = describe(error) }
    }

    /// Checks the address with the chosen certificate, then saves both. A failed check is shown and
    /// the user decides (`anyway`): a phone may be set up outside the institution's network.
    func connect(url: String, ca: String, anyway: Bool = false) async -> Bool {
        guard let core, !busy else { return false }
        busy = true; defer { busy = false }
        error = nil; serverProblem = nil
        if !anyway {
            do { try await core.probeServer(edgeUrl: url, caPem: ca) }
            catch let CoreError.Failed(code, _, suggestion) {
                serverProblem = ServerProblem(code: code, text: withNetworkHint(code, suggestion))
                Platform.announce(suggestion)
                return false
            } catch { await report(error); return false }
        }
        // Not done at launch if the Keychain was still locked.
        if ownsKeychain { settleKeychain() }
        guard let s = await run({ try await $0.configure(edgeUrl: url, caPem: ca) }) else { return false }
        status = s; return true
    }

    func forgetServerProblem() { serverProblem = nil }

    /// Gives up an enrollment that waits for approval; the wizard then starts again at the address.
    func cancelEnrollment() async -> Bool {
        guard let s = await setup({ try await $0.cancelEnrollment() }) else { return false }
        status = s; return true
    }

    func enroll(code: String, user: String, password: String, device: String) async -> EnrollInfo? {
        enrollRejected = false; otherUser = false
        guard let i = await setup({ try await $0.enroll(code: code, username: user, password: password, deviceName: device) }) else { return nil }
        await refreshStatus()
        return i
    }

    /// First tap of "Bu cihazı yeniden kaydet": only asks. `confirmReenroll` does it.
    func askReenroll(_ form: ReenrollForm) { reenrollRequest = form }
    func declineReenroll() { reenrollRequest = nil }

    /// The core deletes the old keys before the server judges the code, so after a failure the step
    /// may be `.enroll`: the wizard goes on there with a new code.
    @discardableResult
    func confirmReenroll() -> Task<Void, Never>? {
        guard let f = reenrollRequest else { return nil }
        reenrollRequest = nil
        return Task { await reenroll(f) }
    }

    private func reenroll(_ f: ReenrollForm) async {
        restoring?.cancel()
        enrollRejected = false; otherUser = false
        let done = await setup {
            try await $0.reenroll(code: f.code.trimmingCharacters(in: .whitespaces), username: f.user, password: f.password, deviceName: f.device)
        }
        let e = error
        await refreshStatus()
        guard done != nil || status?.step != .login else { return }
        endSession()
        error = e
    }

    func poll() async -> EnrollmentPoll? {
        guard let core else { return nil }
        do {
            let p = try await core.pollEnrollment()
            if p == .rejected { enrollRejected = true }
            if p != .pending { await refreshStatus() }
            return p
        }
        catch {
            // Repeated every few seconds: one vibration for one problem.
            let text = describe(error)
            if self.error != text { self.error = text; Platform.haptic(success: false) }
            return nil
        }
    }

    func login(user: String, password: String) async {
        restoring?.cancel()
        connected()
        if let m = await setup({ try await $0.login(username: user, password: password) }) {
            // Another user's screens may still be filled from the stored history.
            if let old = myId, old != m.userId { endSession() }
            me = m; history = true; showLogin = false
            await refreshStatus(); await refreshAll()
        } else {
            let e = error
            await refreshStatus()
            error = e
        }
    }

    /// `erase`: also the messages stored on this phone. Saved files and confirmed devices stay.
    func logout(erase: Bool = false) async {
        guard !busy else { return }
        // Its answer would be "no session", which is what the user has just asked for.
        restoring?.cancel()
        await setup { try await $0.logout() }
        let e = error
        endSession()
        if erase, await setup({ try await $0.wipeLocalMessages(forgetDevices: false) }) != nil {
            showToast("Bu telefondaki mesajlar silindi", announce: true)
        }
        await refreshStatus()
        if error == nil { error = e }
    }

    /// Another user's messages block the enrollment; their confirmed devices are not this user's either.
    func eraseOtherUser() async {
        if await setup({ try await $0.wipeLocalMessages(forgetDevices: true) }) != nil {
            otherUser = false
            showToast("Mesajlar silindi. Kayda devam edebilirsiniz.", announce: true)
        }
    }

    func recoverStore() async {
        guard let r = await run({ try await $0.recoverLocalStore() }) else { return }
        storeDamaged = false
        showToast(r.skipped == 0 ? "Mesajlar kurtarıldı" : "\(r.kept) kayıt kurtarıldı, \(r.skipped) kayıt okunamadı", announce: true)
        await loadLocal()
        await refreshChats()
        if let id = visibleChat { await reload(id) }
    }

    func refreshAll() async {
        async let a: Void = refreshTransfers()
        async let b: Void = refreshChats()
        async let c: Void = refreshContacts()
        async let d: Void = refreshReadReceipts()
        _ = await (a, b, c, d)
    }

    // MARK: - transfers

    func refreshTransfers() async {
        guard let core, me != nil else { return }
        let e = epoch
        if let t = try? await core.transfers(), e == epoch { transfers = t }
    }

    /// False when this transfer is already being handled.
    private func begin(_ id: String) -> Bool { activeTransfers.insert(id).inserted }
    private func finish(_ id: String) { activeTransfers.remove(id) }

    /// Also continues a download that was cut short. A sender the user has never confirmed is asked
    /// about once, before anything is downloaded; the approval confirms the device for good.
    func accept(_ t: TransferInfo) async {
        let id = t.transferId
        guard begin(id) else { return }
        await attempt(receiving: true, done: { [weak self] in
            self?.finish(id)
            self?.progress[id] = nil
            Task { await self?.refreshTransfers() }
        }) { [weak self, inboxDir] core, approvals in
            // An error here must stop it: only a clear nil means the sender is confirmed.
            if approvals.isEmpty, let p = try await core.incomingTrust(transferId: id) {
                throw CoreError.TrustRequired(pending: [p])
            }
            let r = try await core.acceptTransfer(transferId: id, destDir: inboxDir.path, approvals: approvals)
            guard let self else { return }
            remember(id, r.path)
            Platform.haptic(success: true)
            showToast("Dosya eksiksiz alındı: \((r.path as NSString).lastPathComponent)", announce: true)
            if let w = r.warning { error = w }
            if !approvals.isEmpty { await trustChanged() }
        }
    }

    func reject(_ t: TransferInfo) async {
        guard begin(t.transferId) else { return }
        await run { try await $0.rejectTransfer(transferId: t.transferId) }
        finish(t.transferId)
        await refreshTransfers()
    }

    /// Not held back by a running `resume`: the user's cancel comes first.
    func cancel(_ t: TransferInfo) async { await run { try await $0.cancelTransfer(transferId: t.transferId) }; progress[t.transferId] = nil; await refreshTransfers() }

    /// An outgoing file whose upload stands still. It goes on by itself too; this only does it now.
    func canResume(_ t: TransferInfo) -> Bool {
        online && t.resumable && !t.terminal && t.direction == .outgoing && progress[t.transferId] == nil && !activeTransfers.contains(t.transferId)
    }

    func resume(_ t: TransferInfo) async {
        guard begin(t.transferId) else { return }
        await run { try await $0.resumeTransfer(transferId: t.transferId) }
        finish(t.transferId)
        await refreshTransfers()
    }

    /// Copies a security-scoped pick into the app sandbox; the core only ever sees our copy.
    func importFile(_ url: URL) throws -> URL {
        let scoped = url.startAccessingSecurityScopedResource()
        defer { if scoped { url.stopAccessingSecurityScopedResource() } }
        let dir = outgoingDir.appendingPathComponent(UUID().uuidString, isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        let dest = dir.appendingPathComponent(url.lastPathComponent)
        var err: NSError?
        var copyErr: Error?
        NSFileCoordinator().coordinate(readingItemAt: url, options: [], error: &err) { src in
            do { try FileManager.default.copyItem(at: src, to: dest) } catch { copyErr = error }
        }
        if let e = err ?? copyErr { discard(dest); throw e }
        return dest
    }

    private func discard(_ copy: URL) {
        try? FileManager.default.removeItem(at: copy.deletingLastPathComponent())
    }

    /// Runs a send, or a receive (`receiving`). When fingerprints must be confirmed it asks, then repeats with the approvals.
    /// `done` runs once it is over (finished, failed or given up), not while the question is open.
    private func attempt(receiving: Bool = false, approvals: [Approval] = [], done: @escaping @MainActor () -> Void = {},
                         _ block: @escaping @MainActor (GuideCore, [Approval]) async throws -> Void) async {
        guard let core else { return done() }
        let e = epoch
        error = nil
        do { try await block(core, approvals) }
        catch let CoreError.TrustRequired(pending) where e == epoch {
            ask(TrustPrompt(pending: pending, receiving: receiving, cancel: done) { [weak self] more in
                guard let self else { return done() }
                await attempt(receiving: receiving, approvals: approvals + more, done: done, block)
            })
            return
        } catch { if e == epoch { await report(error) } }
        done()
    }

    /// One question at a time; another one waits instead of replacing it.
    private func ask(_ p: TrustPrompt) {
        if trustPrompt == nil, waitingPrompts.isEmpty { trustPrompt = p } else { waitingPrompts.append(p) }
    }

    /// Called when the sheet is gone.
    func nextTrust() {
        if trustPrompt == nil, !waitingPrompts.isEmpty { trustPrompt = waitingPrompts.removeFirst() }
    }

    /// `ticked`: changed devices the user has confirmed one by one. Without all of them nothing happens.
    @discardableResult
    func approveTrust(ticked: Set<String> = []) -> Bool {
        guard let p = trustPrompt, let ok = approvals(p.pending, ticked: ticked) else { return false }
        trustPrompt = nil
        Task { await p.resume(ok) }
        return true
    }

    func cancelTrust() {
        guard let p = trustPrompt else { return }
        trustPrompt = nil
        p.cancel()
    }

    /// Contact card: the user has compared the fingerprint, nothing is sent.
    func confirm(_ c: Contact) async -> Bool {
        let ok: Void? = await run { try await $0.confirmDevices(approvals: [Approval(deviceId: c.deviceId, fingerprint: c.fingerprint)]) }
        guard ok != nil else { return false }
        Platform.haptic(success: true)
        showToast("\(c.displayName) doğrulandı", announce: true)
        await trustChanged()
        return true
    }

    /// Badges, file rows and the open chat show the new state.
    private func trustChanged() async {
        await refreshContacts()
        await refreshTransfers()
        if let id = visibleChat { await reloadLocal(id) }
    }

    /// Sends our plaintext copy (`importFile`) and deletes it afterwards.
    func send(file: URL, to contact: Contact) async {
        await attempt(done: { [weak self] in
            self?.discard(file)
            Task { await self?.refreshTransfers() }
        }) { [weak self] core, approvals in
            let fp = approvals.last { $0.deviceId == contact.deviceId }?.fingerprint
            _ = try await core.sendFile(deviceId: contact.deviceId, path: file.path, approvedFingerprint: fp)
            guard let self else { return }
            Platform.haptic(success: true)
            showToast("Yüklendi: \(file.lastPathComponent). Alıcının kabul etmesi bekleniyor.", announce: true)
            if fp != nil { await refreshContacts() }
        }
    }

    // MARK: - messages

    func refreshChats() async {
        guard let core, history else { return }
        let e = epoch
        guard let c = try? await core.chats(), e == epoch else { return }
        chats = c.chats; failedMessages = c.failedMessages
        chatsProblem = c.stale ? c.problem : nil
        if let p = c.problem { noteCode(p.code) }
    }

    /// Paints what is on the phone, then syncs. The server may take half a minute to be given up.
    func open(_ id: String) async {
        await reloadLocal(id)
        await reload(id)
        await markRead(id)
        await refreshChats()
    }

    /// Only for the chat on screen: `openChat` syncs the conversation and marks it read.
    private func reload(_ id: String) async {
        guard let core, visibleChat == id else { return }
        let e = epoch
        do {
            let m = try await core.openChat(conversationId: id)
            if e == epoch { openMessages[id] = m; if let p = m.problem { noteCode(p.code) } }
        } catch {
            guard e == epoch else { return }
            // Without an entry the screen would show the chat as still loading.
            if openMessages[id] == nil {
                openMessages[id] = ChatMessages(messages: [], stale: true, problem: SyncProblem(code: code(error), suggestion: describe(error)))
            }
            await report(error)
        }
    }

    /// Delivery and read marks, and trust badges, are already on the phone: no request for them.
    private func reloadLocal(_ id: String) async {
        guard let core, visibleChat == id else { return }
        let e = epoch
        guard var m = try? await core.localMessages(conversationId: id), e == epoch else { return }
        // It says nothing about how fresh the chat is; that stays as it was.
        if let old = openMessages[id] { m.stale = old.stale; m.problem = old.problem }
        openMessages[id] = m
    }

    /// The `mark_read` point: the chat is on screen and the app is in the foreground. The core
    /// sends a report only for new incoming messages and only when policy and preference allow.
    func markRead(_ id: String) async {
        guard let core, me != nil, visibleChat == id, Platform.active else { return }
        _ = try? await core.markChatRead(conversationId: id)
    }

    func refreshReadReceipts() async {
        guard let core, me != nil else { return }
        let e = epoch
        if let r = try? await core.readReceipts(), e == epoch { readReceipts = r }
    }

    func setReadReceipts(_ on: Bool) async {
        if let r = await run({ try await $0.setReadReceipts(enabled: on) }) { readReceipts = r }
        else { await refreshReadReceipts() }
    }

    func direct(_ userId: String) async -> Chat? {
        let c = await run { try await $0.createDirectChat(userId: userId) }
        await refreshChats(); return c
    }

    func group(_ title: String, _ members: [String]) async -> Chat? {
        let c = await run { try await $0.createGroupChat(title: title, memberUserIds: members) }
        await refreshChats(); return c
    }

    func leave(_ id: String) async { await run { try await $0.leaveChat(conversationId: id) }; await refreshChats() }

    /// Message or file share (our plaintext copy, deleted afterwards). `sent` runs only on success,
    /// `failed` when it was not sent or was given up.
    func post(_ id: String, text: String, file: URL? = nil, replyTo: String? = nil,
              sent: @escaping @MainActor () -> Void = {}, failed: @escaping @MainActor () -> Void = {}) async {
        if file == nil { guard sending.insert(id).inserted else { return } }
        var ok = false
        await attempt(done: { [weak self] in
            if let file { self?.discard(file) } else { self?.sending.remove(id) }
            if !ok { failed() }
        }) { [weak self] core, approvals in
            var missed: String?
            if let file { missed = try await core.shareFile(conversationId: id, path: file.path, text: text, approvals: approvals).missedNote }
            else { _ = try await core.sendMessage(conversationId: id, text: text, replyTo: replyTo, approvals: approvals) }
            ok = true
            sent()
            guard let self else { return }
            Platform.haptic(success: true)
            // The next message must not wait for the sync below.
            if file == nil { sending.remove(id) }
            if let missed { error = missed }
            Task { await self.open(id) }
        }
    }

    // MARK: - directory

    /// The whole directory; screens filter this list themselves.
    func refreshContacts() async {
        guard let core, me != nil else { return }
        let e = epoch
        if let c = try? await core.directory(query: nil), e == epoch { contacts = c }
    }

    func name(of userId: String) -> String {
        if userId == myId { return "Siz" }
        if let c = contacts.first(where: { $0.userId == userId }) { return c.displayName }
        for ch in chats { if let m = ch.members.first(where: { $0.userId == userId }) { return m.displayName } }
        return "Bilinmeyen kullanıcı"
    }

    func chatTitle(_ c: Chat) -> String {
        if let t = c.title, !t.isEmpty { return t }
        let others = c.members.filter { $0.userId != myId }.map(\.displayName)
        return others.isEmpty ? "Sohbet" : others.joined(separator: ", ")
    }

    // MARK: - events

    func handle(_ e: CoreEvent) {
        switch e {
        case let .transferProgress(id, phase, done, total):
            progress[id] = Progress(phase: phase, done: done, total: total)
        case let .realtime(kind, id):
            connected()
            Task {
                await refreshTransfers()
                // The edge tells the sending device too; only the recipient gets the notice.
                if kind == "transfer.available", let id, transfers.inbox.contains(where: { $0.transferId == id && $0.state == "QUEUED" }) {
                    showToast("Yeni dosya geldi"); Platform.haptic(success: true)
                }
                if kind.lowercased().contains("message") { await refreshChats() }
            }
        case let .transferState(id, state, _):
            connected()
            if ["DELIVERED", "EXPIRED", "CANCELLED", "REJECTED", "FAILED"].contains(state) { progress[id] = nil }
            Task { await refreshTransfers() }
        case let .sendStarted(_, fileName, _):
            // Same text for every device of a share, so it is one notice.
            showToast("Gönderiliyor: \(fileName)")
            connected()
            Task { await refreshTransfers() }
        case .receiptSent:
            connected()
            Task { await refreshTransfers() }
        case let .fileSaved(id, path):
            progress[id] = nil
            remember(id, path)
            Task { await refreshTransfers() }
        case .receiptPending:
            showToast("Dosya kaydedildi; teslim bildirimi bağlantı gelince gönderilecek.", announce: true)
        case let .receiveFailed(id, _, suggestion):
            progress[id] = nil
            error = suggestion; Platform.haptic(success: false)
            Task { await refreshTransfers() }
        case .reconnecting:
            // Whatever was moving stands still now; the next progress event brings its bar back.
            progress = [:]
            disconnected()
        case let .messagesSynced(new, _, _):
            if !new.isEmpty { showToast(new.count == 1 ? "Yeni mesaj" : "\(new.count) yeni mesaj"); Platform.haptic(success: true) }
            fallthrough
        case .messageSent, .conversationChanged:
            connected()
            Task {
                await refreshChats()
                openMessages = openMessages.filter { $0.key == visibleChat }
                if let id = visibleChat { await reload(id); await markRead(id) }
            }
        case let .receiptsChanged(id):
            Task { await reloadLocal(id) }
        case let .sessionEnded(err, _):
            if err != nil, me != nil {
                progress = [:]
                disconnected()
                restore(after: 2)
            } else if err == nil {
                endSession()
                Task { await refreshStatus() }
            }
        case let .backgroundError(code, message):
            noteCode(code)
            error = message
        }
    }
}
