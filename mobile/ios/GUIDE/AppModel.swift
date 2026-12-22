import Foundation
import SwiftUI
import UIKit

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
    @Published var transfers = TransferLists(inbox: [], outbox: [])
    @Published var progress: [String: Progress] = [:]
    @Published var chats: [Chat] = []
    @Published var openMessages: [String: [Message]] = [:]
    @Published var contacts: [Contact] = []
    @Published var error: String?
    @Published private(set) var trustPrompt: TrustPrompt?
    @Published var busy = false
    @Published var connection: String?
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
    private var restoring: Task<Void, Never>?
    private static let savedKey = "guide.saved.v1"

    private(set) var core: GuideCore?
    private let listener = Listener()

    let profilesDir: URL
    let inboxDir: URL
    let outgoingDir: URL

    init() {
        let fm = FileManager.default
        let support = fm.urls(for: .applicationSupportDirectory, in: .userDomainMask)[0]
        profilesDir = support.appendingPathComponent("profiles", isDirectory: true)
        inboxDir = fm.urls(for: .documentDirectory, in: .userDomainMask)[0].appendingPathComponent("Gelen", isDirectory: true)
        outgoingDir = fm.urls(for: .cachesDirectory, in: .userDomainMask)[0].appendingPathComponent("giden", isDirectory: true)
        // Plaintext copies left by an earlier run: its send or confirmation never finished.
        try? fm.removeItem(at: outgoingDir)
        for d in [profilesDir, inboxDir, outgoingDir] { try? fm.createDirectory(at: d, withIntermediateDirectories: true) }
        // Profile files and received files stay on this device: no iCloud or device backup
        // (institutional data must not leave the site; Android sets allowBackup=false likewise).
        var v = URLResourceValues(); v.isExcludedFromBackup = true
        for dir in [profilesDir, inboxDir] { var d = dir; try? d.setResourceValues(v) }
        let names = UserDefaults.standard.dictionary(forKey: Self.savedKey) as? [String: String] ?? [:]
        savedNames = names.filter { [inboxDir] in fm.fileExists(atPath: inboxDir.appendingPathComponent($0.value).path) }
        Self.forgetKeychainAfterReinstall()
        listener.model = self
        do {
            core = try GuideCore(profilesDir: profilesDir.path, profile: Self.profile,
                                 store: KeychainStore(profile: Self.profile), listener: listener)
        } catch {
            fatal = describe(error)
        }
    }

    /// iOS keeps Keychain items after the app is deleted; app files do not survive. A reinstall
    /// would otherwise reuse the old device keys under a new enrollment. The marker lives in
    /// UserDefaults (removed with the app), so its absence means a fresh install: wipe GUIDE items.
    private static func forgetKeychainAfterReinstall() {
        let marker = "guide.installed.v1"
        guard !UserDefaults.standard.bool(forKey: marker) else { return }
        KeychainStore.deleteAll()
        UserDefaults.standard.set(true, forKey: marker)
    }

    // MARK: - helpers

    func describe(_ e: Error) -> String {
        if let c = e as? CoreError {
            switch c {
            case let .Failed(_, message, suggestion):
                // Codes stay out of the UI; the core's Turkish suggestion is the user-facing text.
                return suggestion.isEmpty ? message : suggestion
            case .TrustRequired: return "Cihaz parmak izi onayı gerekiyor."
            case .NotLoggedIn: return "Oturum kapalı; yeniden giriş yapın."
            case let .Invalid(message): return message
            }
        }
        return e.localizedDescription
    }

    /// Runs a core call, shows errors in the banner; returns nil on failure.
    @discardableResult
    func run<T>(_ f: (GuideCore) async throws -> T) async -> T? {
        guard let core else { return nil }
        busy = true; defer { busy = false }
        do { error = nil; return try await f(core) }
        catch CoreError.NotLoggedIn { me = nil; await refreshStatus(); error = "Oturum kapandı; yeniden giriş yapın."; return nil }
        catch { self.error = describe(error); haptic(.error); return nil }
    }

    func haptic(_ t: UINotificationFeedbackGenerator.FeedbackType) {
        UINotificationFeedbackGenerator().notificationOccurred(t)
    }

    func showToast(_ s: String) {
        toast = s
        Task { try? await Task.sleep(for: .seconds(3)); if toast == s { toast = nil } }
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
        UserDefaults.standard.set(savedNames, forKey: Self.savedKey)
    }

    func transfer(_ id: String) -> TransferInfo? {
        transfers.inbox.first { $0.transferId == id } ?? transfers.outbox.first { $0.transferId == id }
    }

    // MARK: - setup / session

    func start() async {
        await refreshStatus()
        if status?.step == .login { restore() }
    }

    /// Continues the stored session. While the edge cannot be reached the user stays where they
    /// are and it tries again, 2 to 30 seconds apart; only a refused session signs out.
    private func restore(after delay: Int = 0) {
        guard let core else { return }
        restoring?.cancel()
        restoring = Task {
            var pause = delay
            while true {
                if pause > 0 { try? await Task.sleep(for: .seconds(pause)) }
                if Task.isCancelled { return }
                do {
                    let restored = try await core.restoreSession()
                    if Task.isCancelled { return }
                    connection = nil
                    if let restored {
                        if me == nil { error = nil }
                        me = restored
                        await refreshAll()
                    } else if me != nil {
                        endSession()
                        error = "Oturum sona erdi; yeniden giriş yapın."
                    }
                    return
                } catch {
                    if Task.isCancelled { return }
                    if me == nil, connection == nil { self.error = describe(error) }
                    connection = "Bağlanıyor…"
                }
                pause = min(max(pause * 2, 2), 30)
            }
        }
    }

    /// Nothing of the signed-in user stays behind for the next one.
    private func endSession() {
        restoring?.cancel()
        cancelTrust()
        me = nil; connection = nil; readReceipts = nil
        chats = []; contacts = []; openMessages = [:]; progress = [:]
        transfers = TransferLists(inbox: [], outbox: [])
    }

    func refreshStatus() async {
        if let s = await run({ try await $0.status() }) { status = s }
    }

    func configure(url: String, ca: String) async -> Bool {
        guard let s = await run({ try await $0.configure(edgeUrl: url, caPem: ca) }) else { return false }
        status = s; return true
    }

    func enroll(code: String, user: String, password: String, device: String) async -> EnrollInfo? {
        enrollRejected = false
        guard let i = await run({ try await $0.enroll(code: code, username: user, password: password, deviceName: device) }) else { return nil }
        await refreshStatus()
        return i
    }

    func poll() async -> EnrollmentPoll? {
        guard let core else { return nil }
        do {
            let p = try await core.pollEnrollment()
            if p == .rejected { enrollRejected = true }
            if p != .pending { await refreshStatus() }
            return p
        }
        catch { self.error = describe(error); haptic(.error); return nil }
    }

    func login(user: String, password: String) async {
        restoring?.cancel()
        connection = nil
        if let m = await run({ try await $0.login(username: user, password: password) }) {
            me = m; await refreshStatus(); await refreshAll()
        }
    }

    func logout() async {
        await run { try await $0.logout() }
        endSession()
        await refreshStatus()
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
        if let t = try? await core.transfers() { transfers = t }
    }

    func accept(_ t: TransferInfo) async {
        await attempt(receiving: true, done: { [weak self] in
            self?.progress[t.transferId] = nil
            Task { await self?.refreshTransfers() }
        }) { [weak self, inboxDir] core, approvals in
            let r = try await core.acceptTransfer(transferId: t.transferId, destDir: inboxDir.path, approvals: approvals)
            guard let self else { return }
            remember(t.transferId, r.path)
            haptic(.success)
            showToast("Kaydedildi: \((r.path as NSString).lastPathComponent)")
        }
    }
    func reject(_ t: TransferInfo) async { await run { try await $0.rejectTransfer(transferId: t.transferId) }; await refreshTransfers() }
    func cancel(_ t: TransferInfo) async { await run { try await $0.cancelTransfer(transferId: t.transferId) }; progress[t.transferId] = nil; await refreshTransfers() }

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
        busy = true; defer { busy = false }
        error = nil
        do { try await block(core, approvals) }
        catch let CoreError.TrustRequired(pending) {
            cancelTrust()
            trustPrompt = TrustPrompt(pending: pending, receiving: receiving, cancel: done) { [weak self] more in
                await self?.attempt(receiving: receiving, approvals: approvals + more, done: done, block)
            }
            return
        } catch CoreError.NotLoggedIn {
            me = nil
            await refreshStatus()
            error = "Oturum kapandı; yeniden giriş yapın."
        } catch { self.error = describe(error); haptic(.error) }
        done()
    }

    func approveTrust() {
        guard let p = trustPrompt else { return }
        trustPrompt = nil
        let approvals = p.pending.map { Approval(deviceId: $0.contact.deviceId, fingerprint: $0.contact.fingerprint) }
        Task { await p.resume(approvals) }
    }

    func cancelTrust() {
        guard let p = trustPrompt else { return }
        trustPrompt = nil
        p.cancel()
    }

    /// Sends our plaintext copy (`importFile`) and deletes it afterwards.
    func send(file: URL, to contact: Contact) async {
        await attempt(done: { [weak self] in self?.discard(file) }) { [weak self] core, approvals in
            let fp = approvals.last { $0.deviceId == contact.deviceId }?.fingerprint
            _ = try await core.sendFile(deviceId: contact.deviceId, path: file.path, approvedFingerprint: fp)
            guard let self else { return }
            haptic(.success)
            showToast("Gönderiliyor: \(file.lastPathComponent) → \(contact.displayName)")
            await refreshTransfers()
            if fp != nil { await refreshContacts() }
        }
    }

    // MARK: - messages

    func refreshChats() async {
        guard let core, me != nil else { return }
        if let c = try? await core.chats() { chats = c }
    }

    func open(_ id: String) async {
        if visibleChat == id, let m = await run({ try await $0.openChat(conversationId: id) }) { openMessages[id] = m }
        await markRead(id)
        await refreshChats()
    }

    /// Only for the chat on screen: `openChat` syncs the conversation and marks it read.
    private func reload(_ id: String) async {
        guard let core, visibleChat == id, let m = try? await core.openChat(conversationId: id) else { return }
        openMessages[id] = m
    }

    /// The `mark_read` point: the chat is on screen and the app is in the foreground. The core
    /// sends a report only for new incoming messages and only when policy and preference allow.
    func markRead(_ id: String) async {
        guard let core, visibleChat == id, UIApplication.shared.applicationState == .active else { return }
        _ = try? await core.markChatRead(conversationId: id)
    }

    func refreshReadReceipts() async {
        guard let core, me != nil else { return }
        if let r = try? await core.readReceipts() { readReceipts = r }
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

    /// Message or file share (our plaintext copy, deleted afterwards). `sent` runs only on success.
    func post(_ id: String, text: String, file: URL? = nil, replyTo: String? = nil, sent: @escaping @MainActor () -> Void) async {
        await attempt(done: { [weak self] in if let file { self?.discard(file) } }) { [weak self] core, approvals in
            var missed: String?
            if let file { missed = try await core.shareFile(conversationId: id, path: file.path, text: text, approvals: approvals).missedNote }
            else { _ = try await core.sendMessage(conversationId: id, text: text, replyTo: replyTo, approvals: approvals) }
            sent()
            self?.haptic(.success)
            await self?.open(id)
            // After `open`, which clears the banner.
            if let missed { self?.error = missed }
        }
    }

    // MARK: - directory

    /// The whole directory; screens filter this list themselves.
    func refreshContacts() async {
        guard let core, me != nil else { return }
        if let c = try? await core.directory(query: nil) { contacts = c }
    }

    func name(of userId: String) -> String {
        if userId == me?.userId { return "Siz" }
        if let c = contacts.first(where: { $0.userId == userId }) { return c.displayName }
        for ch in chats { if let m = ch.members.first(where: { $0.userId == userId }) { return m.displayName } }
        return "Bilinmeyen kullanıcı"
    }

    func chatTitle(_ c: Chat) -> String {
        if let t = c.title, !t.isEmpty { return t }
        let others = c.members.filter { $0.userId != me?.userId }.map(\.displayName)
        return others.isEmpty ? "Sohbet" : others.joined(separator: ", ")
    }

    // MARK: - events

    func handle(_ e: CoreEvent) {
        switch e {
        case let .transferProgress(id, phase, done, total):
            progress[id] = Progress(phase: phase, done: done, total: total)
        case let .realtime(kind, id):
            connection = nil
            Task {
                await refreshTransfers()
                // The edge tells the sending device too; only the recipient gets the notice.
                if kind == "transfer.available", let id, transfers.inbox.contains(where: { $0.transferId == id && $0.state == "QUEUED" }) {
                    showToast("Yeni dosya geldi"); haptic(.success)
                }
                if kind.lowercased().contains("message") { await refreshChats() }
            }
        case let .transferState(id, state, _):
            connection = nil
            if ["DELIVERED", "EXPIRED", "CANCELLED", "REJECTED", "FAILED"].contains(state) { progress[id] = nil }
            Task { await refreshTransfers() }
        case .sendStarted, .receiptSent:
            connection = nil
            Task { await refreshTransfers() }
        case let .fileSaved(id, path):
            progress[id] = nil
            remember(id, path)
            Task { await refreshTransfers() }
        case .receiptPending:
            showToast("Dosya kaydedildi; teslim bildirimi bağlantı gelince gönderilecek.")
        case let .receiveFailed(id, _, suggestion):
            progress[id] = nil
            error = suggestion; haptic(.error)
            Task { await refreshTransfers() }
        case .reconnecting:
            connection = "Bağlanıyor…"
        case let .messagesSynced(new, _, _):
            connection = nil
            if !new.isEmpty { showToast(new.count == 1 ? "Yeni mesaj" : "\(new.count) yeni mesaj"); haptic(.success) }
            fallthrough
        case .messageSent, .conversationChanged:
            connection = nil
            Task {
                await refreshChats()
                openMessages = openMessages.filter { $0.key == visibleChat }
                if let id = visibleChat { await reload(id); await markRead(id) }
            }
        case let .receiptsChanged(id):
            Task { await reload(id) }
        case let .sessionEnded(err):
            if err != nil, me != nil {
                connection = "Bağlanıyor…"
                restore(after: 2)
            } else {
                endSession()
                Task { await refreshStatus() }
            }
        case let .backgroundError(_, message):
            error = message
        }
    }
}
