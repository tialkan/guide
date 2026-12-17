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
    @Published var info: String?
    @Published var trustPrompt: TrustPrompt?
    @Published var busy = false
    @Published var connection: String?
    @Published var fatal: String?
    @Published var toast: String?
    @Published var savedPaths: [String: URL] = [:]
    @Published var tab = 0
    @Published var readReceipts: ReadReceipts?
    /// The chat currently on screen; read reports go out only for it, only while active.
    var visibleChat: String?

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
        for d in [profilesDir, inboxDir, outgoingDir] { try? fm.createDirectory(at: d, withIntermediateDirectories: true) }
        // Profile files and received files stay on this device: no iCloud or device backup
        // (institutional data must not leave the site; Android sets allowBackup=false likewise).
        var v = URLResourceValues(); v.isExcludedFromBackup = true
        for dir in [profilesDir, inboxDir] { var d = dir; try? d.setResourceValues(v) }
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

    /// Saved file for a transfer: this session's receipt, else a same-named file in Gelen/.
    func savedFile(_ t: TransferInfo) -> URL? {
        if let u = savedPaths[t.transferId] { return u }
        guard t.direction == .incoming, t.state == "DELIVERED", let n = t.fileName else { return nil }
        let u = inboxDir.appendingPathComponent(n)
        return FileManager.default.fileExists(atPath: u.path) ? u : nil
    }

    func transfer(_ id: String) -> TransferInfo? {
        transfers.inbox.first { $0.transferId == id } ?? transfers.outbox.first { $0.transferId == id }
    }

    // MARK: - setup / session

    func start() async {
        await refreshStatus()
        guard status?.step == .login, let core else { return }
        // Silent: no stored session simply means "show the login form".
        if let m = try? await core.restoreSession() { me = m; await refreshAll() }
    }

    func refreshStatus() async {
        if let s = await run({ try await $0.status() }) { status = s }
    }

    func configure(url: String, ca: String) async -> Bool {
        guard let s = await run({ try await $0.configure(edgeUrl: url, caPem: ca) }) else { return false }
        status = s; return true
    }

    func enroll(code: String, user: String, password: String, device: String) async -> EnrollInfo? {
        guard let i = await run({ c -> EnrollInfo in
            _ = try await c.makeCsr()
            return try await c.enroll(code: code, username: user, password: password, deviceName: device)
        }) else { return nil }
        await refreshStatus()
        return i
    }

    func poll() async -> EnrollmentPoll? {
        guard let core else { return nil }
        do { let p = try await core.pollEnrollment(); if p != .pending { await refreshStatus() }; return p }
        catch { self.error = describe(error); haptic(.error); return nil }
    }


    func login(user: String, password: String) async {
        if let m = await run({ try await $0.login(username: user, password: password) }) {
            me = m; await refreshStatus(); await refreshAll()
        }
    }

    func logout() async {
        await run { try await $0.logout() }
        me = nil; readReceipts = nil; chats = []; transfers = TransferLists(inbox: [], outbox: []); contacts = []; openMessages = [:]
        await refreshStatus()
    }

    func refreshAll() async {
        async let a: Void = refreshTransfers()
        async let b: Void = refreshChats()
        async let c: Void = refreshContacts(nil)
        async let d: Void = refreshReadReceipts()
        _ = await (a, b, c, d)
    }

    // MARK: - transfers

    func refreshTransfers() async {
        guard let core, me != nil else { return }
        if let t = try? await core.transfers() { transfers = t }
    }

    func accept(_ t: TransferInfo) async {
        if let r = await run({ [inboxDir] in try await $0.acceptTransfer(transferId: t.transferId, destDir: inboxDir.path) }) {
            savedPaths[t.transferId] = URL(fileURLWithPath: r.path)
            haptic(.success)
            showToast("Kaydedildi: \((r.path as NSString).lastPathComponent)")
        }
        await refreshTransfers()
    }
    func reject(_ t: TransferInfo) async { await run { try await $0.rejectTransfer(transferId: t.transferId) }; await refreshTransfers() }
    func cancel(_ t: TransferInfo) async { await run { try await $0.cancelTransfer(transferId: t.transferId) }; await refreshTransfers() }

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
        if let e = err ?? copyErr { throw e }
        return dest
    }

    func send(file: URL, to contact: Contact, approved: String? = nil) async {
        guard let core else { return }
        busy = true; defer { busy = false }
        do {
            _ = try await core.sendFile(deviceId: contact.deviceId, path: file.path, approvedFingerprint: approved)
            haptic(.success)
            showToast("Gönderiliyor: \(file.lastPathComponent) → \(contact.displayName)")
            error = nil
            await refreshTransfers()
        } catch let CoreError.TrustRequired(pending) where approved == nil {
            trustPrompt = TrustPrompt(pending: pending) { [weak self] approvals in
                guard let fp = approvals.first(where: { $0.deviceId == contact.deviceId })?.fingerprint else { return }
                await self?.send(file: file, to: contact, approved: fp)
            }
        } catch { self.error = describe(error); haptic(.error) }
    }

    // MARK: - messages

    func refreshChats() async {
        guard let core, me != nil else { return }
        if let c = try? await core.chats() { chats = c }
    }

    func open(_ id: String) async {
        if let m = await run({ try await $0.openChat(conversationId: id) }) { openMessages[id] = m }
        await markRead(id)
        await refreshChats()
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

    /// Message or file share; on TrustRequired shows every pending fingerprint, retries with approvals.
    func post(_ id: String, text: String, file: URL?, replyTo: String? = nil, approvals: [Approval] = []) async -> Bool {
        guard let core else { return false }
        busy = true; defer { busy = false }
        do {
            if let file { _ = try await core.shareFile(conversationId: id, path: file.path, text: text, approvals: approvals) }
            else { _ = try await core.sendMessage(conversationId: id, text: text, replyTo: replyTo, approvals: approvals) }
            error = nil
            haptic(.success)
            await open(id)
            return true
        } catch let CoreError.TrustRequired(pending) {
            trustPrompt = TrustPrompt(pending: pending) { [weak self] more in
                _ = await self?.post(id, text: text, file: file, replyTo: replyTo, approvals: approvals + more)
            }
            return true
        } catch { self.error = describe(error); haptic(.error); return false }
    }

    // MARK: - directory

    func refreshContacts(_ q: String?) async {
        guard let core, me != nil else { return }
        if let c = try? await core.directory(query: q?.isEmpty == false ? q : nil) { contacts = c }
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
        case let .realtime(kind, _):
            connection = nil
            let before = Set(transfers.inbox.map(\.transferId))
            Task {
                await refreshTransfers()
                if transfers.inbox.contains(where: { !before.contains($0.transferId) && !$0.terminal }) {
                    showToast("Yeni dosya geldi"); haptic(.success)
                }
                if kind.lowercased().contains("message") { await refreshChats() }
            }
        case .transferState, .sendStarted, .receiptSent:
            connection = nil
            Task { await refreshTransfers() }
        case let .fileSaved(id, path):
            progress[id] = nil
            savedPaths[id] = URL(fileURLWithPath: path)
            Task { await refreshTransfers() }
        case let .receiptPending(_, err):
            _ = err
            showToast("Dosya kaydedildi; teslim bildirimi bağlantı gelince gönderilecek.")
        case let .receiveFailed(_, _, suggestion):
            error = suggestion; haptic(.error)
            Task { await refreshTransfers() }
        case let .reconnecting(attempt, delay):
            _ = (attempt, delay)
            connection = "Bağlanıyor…"
        case let .messagesSynced(new, _, _):
            connection = nil
            if !new.isEmpty { showToast(new.count == 1 ? "Yeni mesaj" : "\(new.count) yeni mesaj"); haptic(.success) }
            fallthrough
        case .messageSent, .conversationChanged:
            connection = nil
            Task {
                await refreshChats()
                for id in openMessages.keys { if let m = try? await core?.openChat(conversationId: id) { openMessages[id] = m } }
                if let id = visibleChat { await markRead(id) }
            }
        case let .receiptsChanged(id):
            guard openMessages[id] != nil else { return }
            Task { if let m = try? await core?.openChat(conversationId: id) { openMessages[id] = m } }
        case let .sessionEnded(err):
            me = nil
            if err != nil { error = "Oturum sona erdi; yeniden giriş yapın." }
            Task { await refreshStatus() }
        case let .backgroundError(_, message):
            error = message
        }
    }
}
