import XCTest
@testable import GUIDE

@MainActor
final class AppModelTests: XCTestCase {
    private var root: URL!
    private var defaults: UserDefaults!
    private let suite = "guide.tests"

    override func setUp() async throws {
        root = FileManager.default.temporaryDirectory.appendingPathComponent("guide-tests-\(UUID().uuidString)", isDirectory: true)
        defaults = UserDefaults(suiteName: suite)
        defaults.removePersistentDomain(forName: suite)
    }

    override func tearDown() async throws {
        defaults.removePersistentDomain(forName: suite)
        try? FileManager.default.removeItem(at: root)
    }

    private func model(_ core: FakeCore) -> AppModel { AppModel(core: core, root: root, defaults: defaults) }

    private func signedIn(_ core: FakeCore) async -> AppModel {
        let m = model(core)
        await m.start()
        await eventually { m.me != nil }
        return m
    }

    private func eventually(_ what: String = #function, line: UInt = #line, _ ok: () -> Bool) async {
        for _ in 0..<500 {
            if ok() { return }
            try? await Task.sleep(for: .milliseconds(10))
        }
        XCTFail("not reached: \(what)", line: line)
    }

    // MARK: transfers and messages

    func testAMessageGoesOutWhileAFileIsBeingReceived() async {
        let core = FakeCore(), gate = Gate()
        core.acceptGate = gate
        let m = await signedIn(core)
        let t = Fake.transfer("t1")
        let first = Task { await m.accept(t) }
        await eventually { core.count("accept") == 1 }
        XCTAssertFalse(m.busy)
        XCTAssertEqual(m.activeTransfers, ["t1"])

        var sent = false
        await m.post("s1", text: "merhaba", sent: { sent = true })
        XCTAssertTrue(sent)
        XCTAssertEqual(m.activeTransfers, ["t1"], "the message must not release the transfer")

        let again = Task { await m.accept(t) }
        try? await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(core.count("accept"), 1, "one transfer is accepted once")
        await gate.open()
        await first.value; await again.value
        XCTAssertTrue(m.activeTransfers.isEmpty)
        XCTAssertNotNil(m.toast)
    }

    func testOnlyTheOwnChatWaitsForAMessage() async {
        let core = FakeCore(), gate = Gate()
        core.sendGate = gate
        let m = await signedIn(core)
        let one = Task { await m.post("s1", text: "bir") }
        await eventually { core.count("send s1") == 1 }
        XCTAssertEqual(m.sending, ["s1"])
        let again = Task { await m.post("s1", text: "bir") }
        try? await Task.sleep(for: .milliseconds(100))
        XCTAssertEqual(core.count("send s1"), 1)
        let two = Task { await m.post("s2", text: "iki") }
        await eventually { core.count("send s2") == 1 }
        await gate.open()
        await one.value; await two.value; await again.value
        XCTAssertTrue(m.sending.isEmpty)
    }

    func testAnUnconfirmedSenderIsAskedAboutBeforeTheDownload() async {
        let core = FakeCore()
        core.pendingSender = .success(Fake.pending(.firstMeeting))
        let m = await signedIn(core)
        let t = Fake.transfer("t1", trust: .new)
        await m.accept(t)
        XCTAssertEqual(core.count("accept"), 0)
        XCTAssertEqual(m.trustPrompt?.receiving, true)
        await m.accept(t)
        XCTAssertEqual(core.count("incomingTrust"), 1, "the open question holds the transfer")

        XCTAssertTrue(m.approveTrust())
        await eventually { m.activeTransfers.isEmpty }
        XCTAssertTrue(core.calls.contains("accept t1 iz-d1"))

        await m.accept(Fake.transfer("t2", trust: .new))
        m.cancelTrust()
        XCTAssertEqual(core.count("accept"), 1)
        XCTAssertTrue(m.activeTransfers.isEmpty)
    }

    func testAnUnknownAnswerAboutTheSenderDownloadsNothing() async {
        let core = FakeCore()
        core.pendingSender = .failure(FakeCore.network)
        let m = await signedIn(core)
        await m.accept(Fake.transfer("t1"))
        XCTAssertEqual(core.count("accept"), 0)
        XCTAssertNotNil(m.error)
        XCTAssertTrue(m.activeTransfers.isEmpty)
    }

    func testAChangedDeviceDoesNotPassWithTheOthers() async {
        let core = FakeCore()
        core.pendingMessage = [Fake.pending(.firstMeeting, device: "a"), Fake.pending(.keyChanged, device: "b", trust: .changed)]
        let m = await signedIn(core)
        await m.post("s1", text: "gizli")
        XCTAssertFalse(m.approveTrust())
        XCTAssertFalse(m.approveTrust(ticked: ["a"]))
        XCTAssertNotNil(m.trustPrompt)
        XCTAssertEqual(core.count("send"), 1)
        XCTAssertTrue(m.approveTrust(ticked: ["b"]))
        await eventually { core.calls.contains("send s1 gizli iz-a,iz-b") }
    }

    func testASecondQuestionWaitsForTheFirst() async {
        let core = FakeCore()
        core.pendingMessage = [Fake.pending(.firstMeeting)]
        core.pendingSender = .success(Fake.pending(.additionalDevice, device: "d2"))
        let m = await signedIn(core)
        var failed = false
        await m.post("s1", text: "bir", failed: { failed = true })
        await m.accept(Fake.transfer("t1"))
        XCTAssertEqual(m.trustPrompt?.receiving, false)
        XCTAssertFalse(failed)
        m.cancelTrust()
        XCTAssertTrue(failed)
        m.nextTrust()
        XCTAssertEqual(m.trustPrompt?.receiving, true)
    }

    func testAStoppedUploadCanBeContinued() async {
        let core = FakeCore()
        let m = await signedIn(core)
        let t = Fake.transfer("t1", incoming: false, state: "UPLOADING", resumable: true)
        m.handle(.transferProgress(transferId: "t1", phase: .uploading, done: 1, total: 9))
        XCTAssertFalse(m.canResume(t))
        m.handle(.reconnecting(attempt: 1, delayMs: 1000))
        XCTAssertTrue(m.canResume(t))
        await m.resume(t)
        XCTAssertEqual(core.count("resume t1"), 1)
    }

    // MARK: session

    func testWithoutAServerTheStoredChatIsReadable() async {
        let core = FakeCore()
        core.online = false
        core.restore = .failure(FakeCore.network)
        let m = model(core)
        await m.start()
        XCTAssertTrue(m.inside)
        XCTAssertFalse(m.online)
        XCTAssertEqual(m.chats.count, 1)
        XCTAssertEqual(m.name(of: "ben"), "Siz")
        m.visibleChat = "s1"
        await m.open("s1")
        XCTAssertEqual(m.openMessages["s1"]?.messages.map(\.text), ["eski"])
        XCTAssertEqual(m.openMessages["s1"]?.stale, true)
        await eventually { m.connection != nil }
        await m.logout()
        XCTAssertFalse(m.inside)
        XCTAssertTrue(m.chats.isEmpty && m.openMessages.isEmpty)
        await m.start()
        XCTAssertFalse(m.inside, "closed after signing out")
    }

    func testAReceiptOnlyReadsThePhone() async {
        let core = FakeCore()
        let m = await signedIn(core)
        m.visibleChat = "s1"
        await m.open("s1")
        let before = core.count("openChat")
        let local = core.count("localMessages")
        m.handle(.receiptsChanged(conversationId: "s1"))
        await eventually { core.count("localMessages") > local }
        XCTAssertEqual(core.count("openChat"), before)
        XCTAssertEqual(m.openMessages["s1"]?.stale, false, "a local refresh does not make the chat stale")
    }

    func testAChatThatCannotBeReadDoesNotLoadForever() async {
        let core = FakeCore()
        let m = await signedIn(core)
        core.messagesError = .Failed(code: "LOCAL_STORE", message: "bozuk", suggestion: "Mesaj deposu açılamadı.")
        m.visibleChat = "s1"
        await m.open("s1")
        XCTAssertEqual(m.openMessages["s1"]?.problem?.code, "LOCAL_STORE")
        core.messagesError = nil
        await m.open("s1")
        XCTAssertEqual(m.openMessages["s1"]?.messages.count, 1)
        XCTAssertNil(m.openMessages["s1"]?.problem)
    }

    func testFailedMessagesAreCounted() async {
        let core = FakeCore()
        core.failed = 2
        let m = await signedIn(core)
        await eventually { m.failedMessages == 2 }
    }

    func testAnExpiredDeviceIsEnrolledAgainOnlyAfterTheConfirmation() async {
        let core = FakeCore()
        core.cert = .expired
        let m = model(core)
        await m.start()
        XCTAssertFalse(m.inside)
        XCTAssertTrue(m.history, "the stored messages stay reachable")
        XCTAssertEqual(m.status?.certState, .expired)
        XCTAssertEqual(core.count("restore"), 0)

        m.askReenroll(ReenrollForm(code: "K", user: "bugra", password: "p", device: "iPhone"))
        m.declineReenroll()
        XCTAssertNil(m.confirmReenroll())
        XCTAssertEqual(core.count("reenroll"), 0)

        m.askReenroll(ReenrollForm(code: "K", user: "bugra", password: "p", device: "iPhone"))
        XCTAssertEqual(core.count("reenroll"), 0)
        await m.confirmReenroll()?.value
        XCTAssertEqual(core.count("reenroll"), 1)
        XCTAssertEqual(m.status?.step, .awaiting)
    }

    func testAnExpiredCertificateStopsTheRestoreLoop() async {
        let core = FakeCore()
        core.restore = .failure(.Failed(code: "CERT_EXPIRED", message: "x", suggestion: "Süresi doldu."))
        let m = model(core)
        await m.start()
        await eventually { m.showLogin }
        XCTAssertFalse(m.inside)
        XCTAssertNil(m.connection)
        XCTAssertEqual(core.count("restore"), 1)
    }

    func testAFailedReenrollKeepsItsError() async {
        let core = FakeCore()
        core.reenrollError = .Failed(code: "invalid_code", message: "x", suggestion: "Kod geçersiz.")
        let m = model(core)
        await m.start()
        m.askReenroll(ReenrollForm(code: "K", user: "bugra", password: "p", device: "iPhone"))
        core.step = .enroll
        await m.confirmReenroll()?.value
        XCTAssertEqual(m.error, "Kod geçersiz.")
        XCTAssertEqual(m.status?.step, .enroll)
    }

    func testErasingFollowsTheSignOut() async {
        let core = FakeCore()
        let m = await signedIn(core)
        await m.logout()
        XCTAssertEqual(core.count("wipe"), 0)
        await m.logout(erase: true)
        XCTAssertEqual(core.calls.filter { $0 == "logout" || $0.hasPrefix("wipe") }, ["logout", "logout", "wipe false"])
    }

    func testSigningOutIsNotReportedAsAnEndedSession() async {
        let core = FakeCore(), answer = Gate(), leave = Gate()
        let m = await signedIn(core)
        // Back in the foreground: the question is under way when the user signs out, and the core
        // answers it with "no session" while the sign-out still runs.
        core.restoreGate = answer; core.logoutGate = leave; core.restore = .success(nil)
        await m.start()
        await eventually { core.count("restore") == 2 }
        let out = Task { await m.logout() }
        await eventually { core.count("logout") == 1 }
        await answer.open()
        try? await Task.sleep(for: .milliseconds(100))
        await leave.open()
        await out.value
        XCTAssertNil(m.me)
        XCTAssertNil(m.error)
    }

    // MARK: setup

    func testAFailedConnectionCheckWarnsAndDoesNotStop() async {
        let core = FakeCore()
        core.step = .institution
        core.probe = .Failed(code: "SERVER_UNREACHABLE", message: "x", suggestion: "Sunucuya ulaşılamadı.")
        let m = model(core)
        await m.start()
        let first = await m.connect(url: "https://giude.kurum.edu.tr", ca: "PEM")
        XCTAssertFalse(first)
        XCTAssertEqual(core.count("configure"), 0)
        XCTAssertEqual(m.serverProblem?.maybeNetwork, true)
        XCTAssertEqual(m.serverProblem?.text.contains("Yerel Ağ"), true)
        let second = await m.connect(url: "https://giude.kurum.edu.tr", ca: "PEM", anyway: true)
        XCTAssertTrue(second)
        XCTAssertEqual(core.count("probe"), 1)
        XCTAssertEqual(m.status?.step, .enroll)
    }

    func testTheInstallMarkerIsWrittenOnlyAfterTheKeysAreGone() throws {
        let key = "guide.installed.v1"
        let profiles = root.appendingPathComponent("p", isDirectory: true)
        var wiped = 0
        AppModel.settleInstall(defaults, profilesDir: profiles) { wiped += 1; return false }
        XCTAssertEqual(wiped, 1)
        XCTAssertFalse(defaults.bool(forKey: key), "a locked Keychain is tried again")
        AppModel.settleInstall(defaults, profilesDir: profiles) { wiped += 1; return true }
        XCTAssertTrue(defaults.bool(forKey: key))

        defaults.removeObject(forKey: key)
        // Where the core keeps it: <profilesDir>/profiles/<name>.
        let dir = profiles.appendingPathComponent("profiles/varsayilan", isDirectory: true)
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
        try Data("{}".utf8).write(to: dir.appendingPathComponent("config.json"))
        AppModel.settleInstall(defaults, profilesDir: profiles) { wiped += 1; return true }
        XCTAssertEqual(wiped, 2, "a profile is here: its keys stay")
        XCTAssertTrue(defaults.bool(forKey: key))
    }
}
