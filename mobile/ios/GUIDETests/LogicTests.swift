import XCTest
@testable import GUIDE

final class LogicTests: XCTestCase {
    private var istanbul: Calendar {
        var c = Calendar(identifier: .gregorian)
        c.timeZone = TimeZone(identifier: "Europe/Istanbul")!
        return c
    }

    func testKeysAreErasedOnlyWithoutAProfile() {
        XCTAssertEqual(installStep(marked: true, profileExists: true), .none)
        XCTAssertEqual(installStep(marked: true, profileExists: false), .none)
        XCTAssertEqual(installStep(marked: false, profileExists: true), .mark)
        XCTAssertEqual(installStep(marked: false, profileExists: false), .wipe)
    }

    func testDeadline() throws {
        let now = try XCTUnwrap(parseDate("2026-12-16T15:30:00Z")) // 18.30 in Istanbul
        func at(_ iso: String) -> (String, Tone)? { deadline(iso, now: now, calendar: istanbul).map { ($0.text, $0.tone) } }
        XCTAssertEqual(at("2026-12-17T11:30:00Z")?.0, "Son alma: yarın 14.30") // 20 hours
        XCTAssertEqual(at("2026-12-17T11:30:00Z")?.1, .warn)
        XCTAssertEqual(at("2026-12-16T15:40:00.123456Z")?.0, "Son alma: bugün 18.40") // 10 minutes
        XCTAssertEqual(at("2026-12-16T15:29:00Z")?.0, "Son alma zamanı geçti")
        XCTAssertEqual(at("2026-12-21T11:30:00Z")?.0, "Son alma: 21 Aralık 14.30")
        XCTAssertEqual(at("2026-12-21T11:30:00Z")?.1, .muted)
        XCTAssertNil(at("bozuk"))
    }

    func testAChangedDeviceNeedsItsOwnTick() {
        let list = [Fake.pending(.firstMeeting, device: "yeni"), Fake.pending(.keyChanged, device: "degisen", trust: .changed),
                    Fake.pending(.ownerChanged, device: "sahip", trust: .changed)]
        XCTAssertNil(approvals(list, ticked: []))
        XCTAssertNil(approvals(list, ticked: ["yeni", "degisen"]))
        XCTAssertEqual(approvals(list, ticked: ["degisen", "sahip"])?.map(\.fingerprint), ["iz-yeni", "iz-degisen", "iz-sahip"])
        // A new member whose device is known is approved as well.
        XCTAssertEqual(approvals([Fake.pending(.newGroupMember, trust: .known)], ticked: [])?.count, 1)
        XCTAssertTrue(trustButtons(list, receiving: false).declineFirst)
        XCTAssertEqual(trustButtons(list, receiving: false).decline, "Gönderme")
        XCTAssertFalse(trustButtons([list[0]], receiving: true).declineFirst)
    }

    func testEveryReasonHasItsOwnText() {
        let reasons: [TrustReason] = [.firstMeeting, .additionalDevice, .newGroupMember, .keyChanged, .ownerChanged]
        XCTAssertEqual(Set(reasons.map { trustText(Fake.pending($0), myId: "ben") }).count, reasons.count)
        XCTAssertEqual(Set(reasons.map { trustTitle([Fake.pending($0)]) }).count, reasons.count)
        XCTAssertTrue(trustText(Fake.pending(.additionalDevice), myId: "ben").hasPrefix("Ayşe hesabına yeni bir cihaz eklendi: Ayşe iPad."))
        XCTAssertTrue(trustText(Fake.pending(.firstMeeting, user: "ben"), myId: "ben").hasPrefix("Hesabınıza yeni bir cihaz eklendi"))
        XCTAssertTrue(trustText(Fake.pending(.ownerChanged, storedName: "Mehmet"), myId: "ben").contains("Mehmet adıyla onaylamıştınız"))
        XCTAssertFalse(trustText(Fake.pending(.newGroupMember, trust: .known), myId: "ben").contains("karşılaştırın"))
        XCTAssertTrue(trustText(Fake.pending(.keyChanged, newMember: true), myId: "ben").contains("gruba da yeni eklendi"))
    }

    func testReceiptAndSenderTexts() {
        func sent(_ r: ReceiptState) -> TransferInfo { Fake.transfer("t", incoming: false, state: "DELIVERED", terminal: true, receipt: r) }
        XCTAssertEqual(transferLabel(sent(.verified)).0, "Teslim edildi")
        XCTAssertNil(transferNote(sent(.verified)))
        XCTAssertEqual(transferLabel(sent(.unchecked)).0, "Teslim edildi")
        XCTAssertNotNil(transferNote(sent(.unchecked)))
        XCTAssertNotEqual(transferLabel(sent(.invalid)).0, "Teslim edildi")
        XCTAssertTrue(fileState([sent(.verified), sent(.invalid)], devices: 2)!.hasSuffix("1/2 cihaza teslim edildi"))
        XCTAssertEqual(notedTransfer([sent(.verified), sent(.invalid)])?.receipt, .invalid)
        XCTAssertEqual(senderNote(Fake.transfer("t", trust: .new))?.tone, .warn)
        XCTAssertEqual(senderNote(Fake.transfer("t", trust: .changed))?.tone, .err)
        XCTAssertNil(senderNote(Fake.transfer("t", trust: .known)))
    }

    func testVoiceOverHearsTheWarningTheFileAndItsState() {
        func label(_ m: Message, _ files: [String] = []) -> String { bubbleLabel(m, sender: "Ayşe", files: files, calendar: istanbul) }
        XCTAssertTrue(label(Fake.message("selam", trust: .changed)).hasPrefix("Uyarı: gönderenin cihazı değişti. Ayşe: selam"))
        XCTAssertTrue(label(Fake.message("selam", trust: .new)).hasPrefix("Yeni cihaz"))
        XCTAssertTrue(label(Fake.message("selam")).hasPrefix("Ayşe: selam"))
        let file = label(Fake.message("📎 rapor.pdf", transfers: ["t"]), [fileLabel([Fake.transfer("t")], devices: 1)])
        XCTAssertTrue(file.contains("Dosya: rapor.pdf, 3,0 MB · Onayınızı bekliyor"), file)
        XCTAssertTrue(label(Fake.message("selam", clockNote: "Gönderenin saati 7 gün geride.")).contains("Gönderenin saati 7 gün geride"))
    }

    func testTheShownTimeIsTheServersNotTheSenders() {
        // `Fake.message` was sent on 9 December by the sender's clock and received on the 16th.
        XCTAssertTrue(bubbleLabel(Fake.message("x"), sender: "Ayşe", files: [], calendar: istanbul).contains("16 Ara"))
    }

    func testRestoreDoesNotAskForever() {
        XCTAssertFalse(keepTrying("CERT_EXPIRED", tries: 1))
        XCTAssertTrue(keepTrying("NETWORK", tries: 500))
        XCTAssertTrue(keepTrying("address_not_allowed", tries: 500))
        XCTAssertTrue(keepTrying("DEVICE_PENDING", tries: 4))
        XCTAssertFalse(keepTrying("DEVICE_PENDING", tries: 5))
    }

    func testNotices() {
        XCTAssertNil(certNotice(.valid, expiresAt: nil))
        XCTAssertEqual(certNotice(.expiringSoon, expiresAt: "2027-01-05T10:00:00Z", calendar: istanbul)?.contains("5 Ocak günü"), true)
        XCTAssertNotNil(certNotice(.expired, expiresAt: nil))
        XCTAssertNil(failedNotice(0))
        XCTAssertEqual(failedNotice(3)?.hasPrefix("3 mesaj"), true)
        XCTAssertTrue(withNetworkHint("NETWORK", "x").contains("Yerel Ağ"))
        XCTAssertEqual(withNetworkHint("CERT_EXPIRED", "x"), "x")
    }

    func testLocalNetworkPermissionIsExplained() throws {
        let plist = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent().appendingPathComponent("Support/Info.plist")
        let d = try XCTUnwrap(NSDictionary(contentsOf: plist))
        XCTAssertEqual((d["NSLocalNetworkUsageDescription"] as? String)?.contains("yerel ağ"), true)
    }
}
