import XCTest
@testable import GUIDE

/// Holds a call back until the test lets it go.
actor Gate {
    private var isOpen = false
    private var waiting: [CheckedContinuation<Void, Never>] = []
    func wait() async {
        if isOpen { return }
        await withCheckedContinuation { waiting.append($0) }
    }
    func open() {
        isOpen = true
        waiting.forEach { $0.resume() }
        waiting = []
    }
}

/// The core without Rust behind it. A method that is not overridden here crashes when it is called.
final class FakeCore: GuideCore, @unchecked Sendable {
    private let lock = NSLock()
    private var log: [String] = []
    var calls: [String] { lock.withLock { log } }
    func count(_ prefix: String) -> Int { calls.filter { $0.hasPrefix(prefix) }.count }
    private func note(_ s: String) { lock.withLock { log.append(s) } }

    var step = SetupStep.login
    var cert: CertState? = .valid
    var signedOut = false
    var restore: Result<Me?, CoreError> = .success(Fake.me)
    var pendingSender: Result<PendingDevice?, CoreError> = .success(nil)
    var pendingMessage: [PendingDevice] = []
    var acceptGate: Gate?
    var sendGate: Gate?
    var restoreGate: Gate?
    var logoutGate: Gate?
    var probe: CoreError?
    var reenrollError: CoreError?
    var lists = TransferLists(inbox: [], outbox: [])
    var online = true
    var messagesError: CoreError?
    var stored = [Fake.message("eski")]
    var failed: UInt64 = 0

    init() { super.init(noHandle: NoHandle()) }
    required init(unsafeFromHandle handle: UInt64) { fatalError("fake") }

    static let network = CoreError.Failed(code: "NETWORK", message: "ağ", suggestion: "Kurum sunucusuna ulaşılamıyor.")

    private func messages() -> ChatMessages {
        ChatMessages(messages: stored, stale: !online, problem: online ? nil : SyncProblem(code: "NETWORK", suggestion: "Ulaşılamıyor."))
    }
    private func list() -> ChatList {
        ChatList(chats: [Fake.chat], stale: !online, problem: online ? nil : SyncProblem(code: "NETWORK", suggestion: "Ulaşılamıyor."), failedMessages: failed)
    }

    override func status() async throws -> ProfileStatus { note("status"); return Fake.status(step, cert) }
    override func restoreSession() async throws -> Me? { note("restore"); await restoreGate?.wait(); return try restore.get() }
    override func localChats() async throws -> ChatList {
        note("localChats")
        if signedOut { throw CoreError.NotLoggedIn }
        return ChatList(chats: [Fake.chat], stale: true, problem: nil, failedMessages: failed)
    }
    override func chats() async throws -> ChatList { note("chats"); return list() }
    override func openChat(conversationId: String) async throws -> ChatMessages { note("openChat"); if let messagesError { throw messagesError }; return messages() }
    override func localMessages(conversationId: String) async throws -> ChatMessages {
        note("localMessages")
        if let messagesError { throw messagesError }
        return ChatMessages(messages: stored, stale: true, problem: nil)
    }
    override func markChatRead(conversationId: String) async throws -> Bool { false }
    override func transfers() async throws -> TransferLists { note("transfers"); return lists }
    override func directory(query: String?) async throws -> [Contact] { note("directory"); return [] }
    override func readReceipts() async throws -> ReadReceipts { ReadReceipts(enabled: true, organizationEnabled: true) }
    override func incomingTrust(transferId: String) async throws -> PendingDevice? { note("incomingTrust"); return try pendingSender.get() }
    override func acceptTransfer(transferId: String, destDir: String, approvals: [Approval]) async throws -> ReceivedFile {
        note("accept \(transferId) \(approvals.map(\.fingerprint).joined(separator: ","))")
        await acceptGate?.wait()
        return ReceivedFile(transferId: transferId, path: destDir + "/rapor.pdf", receiptSent: true, status: "DELIVERED", senderTrust: .known, warning: nil)
    }
    override func resumeTransfer(transferId: String) async throws -> TransferInfo { note("resume \(transferId)"); return Fake.transfer(transferId) }
    override func sendMessage(conversationId: String, text: String, replyTo: String?, approvals: [Approval]) async throws -> Message {
        note("send \(conversationId) \(text) \(approvals.map(\.fingerprint).joined(separator: ","))")
        await sendGate?.wait()
        if approvals.isEmpty, !pendingMessage.isEmpty { throw CoreError.TrustRequired(pending: pendingMessage) }
        return Fake.message(text, outgoing: true)
    }
    override func probeServer(edgeUrl: String, caPem: String) async throws { note("probe"); if let probe { throw probe } }
    override func configure(edgeUrl: String, caPem: String) async throws -> ProfileStatus { note("configure"); step = .enroll; return Fake.status(step, nil) }
    override func reenroll(code: String, username: String, password: String, deviceName: String) async throws -> EnrollInfo {
        note("reenroll")
        if let reenrollError { throw reenrollError }
        step = .awaiting
        return EnrollInfo(deviceId: "d", status: "PENDING", deviceFingerprint: "ABCD")
    }
    override func logout() async throws { note("logout"); signedOut = true; await logoutGate?.wait() }
    override func wipeLocalMessages(forgetDevices: Bool) async throws { note("wipe \(forgetDevices)") }
}

enum Fake {
    static let me = Me(userId: "ben", username: "bugra", displayName: "Buğra", deviceId: "d-ben")
    static let chat = Chat(conversationId: "s1", group: false, title: nil,
                           members: [ChatMember(userId: "ben", displayName: "Buğra", owner: false), ChatMember(userId: "ayse", displayName: "Ayşe", owner: false)],
                           version: 1, lastMessageAt: "2026-12-16T10:00:00Z", unread: 0, lastText: "eski")

    static func status(_ step: SetupStep, _ cert: CertState?) -> ProfileStatus {
        ProfileStatus(step: step, edgeUrl: "https://guide.kurum.edu.tr", username: "bugra", deviceId: "d-ben", deviceFingerprint: "ABCD", loggedIn: false,
                      userId: "ben", certExpiresAt: "2027-01-05T10:00:00Z", certState: cert, keystore: "sahte", p2pEnabled: false)
    }
    static func pending(_ reason: TrustReason, device: String = "d1", user: String = "ayse", trust: Trust = .new,
                        storedName: String? = nil, newMember: Bool = false) -> PendingDevice {
        PendingDevice(contact: Contact(userId: user, displayName: "Ayşe", deviceId: device, deviceName: "Ayşe iPad", fingerprint: "iz-\(device)", trust: trust),
                      reason: reason, storedFingerprint: nil, storedName: storedName, knownDevicesOfUser: 0, newMember: newMember)
    }
    static func transfer(_ id: String, incoming: Bool = true, state: String = "QUEUED", terminal: Bool = false, trust: Trust? = nil,
                         receipt: ReceiptState? = nil, resumable: Bool = false) -> TransferInfo {
        TransferInfo(transferId: id, direction: incoming ? .incoming : .outgoing, state: state, terminal: terminal, sizeBytes: 3_000_000,
                     createdAt: "2026-12-16T10:00:00Z", expiresAt: "2026-12-17T10:00:00Z", reason: nil, senderUserId: "ayse", senderDeviceId: "d1",
                     recipientUserId: "ben", recipientDeviceId: "d-ben", fileName: "rapor.pdf", peerName: "Ayşe", senderTrust: trust,
                     receipt: receipt, resumable: resumable)
    }
    static func message(_ text: String, outgoing: Bool = false, trust: Trust = .known, transfers: [String] = [], clockNote: String? = nil) -> Message {
        Message(messageId: "m-\(text)", conversationId: "s1", senderUserId: outgoing ? "ben" : "ayse", senderDeviceId: "d1",
                sentAt: "2026-12-09T10:00:00Z", receivedAt: "2026-12-16T10:00:00Z", displayTime: "2026-12-16T10:00:00Z", clockNote: clockNote,
                text: text, replyTo: nil, transferIds: transfers, outgoing: outgoing, senderTrust: trust, deliveredDevices: 0, recipientDevices: 1,
                readCount: 0, recipientUsers: 1, readByAll: false, status: .sent)
    }
}
