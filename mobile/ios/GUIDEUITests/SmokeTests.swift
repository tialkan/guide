import XCTest

/// Secret-free smoke tests of the wizard: they never talk to a real edge and never type credentials.
/// A simulator that is already enrolled has no wizard; those tests are then skipped.
final class SmokeTests: XCTestCase {
    /// Public certificate of a throwaway CA; its key was never kept.
    private static let ca = """
    -----BEGIN CERTIFICATE-----
    MIIBPDCB4qADAgECAgkAnkLoC0mtXhEwCgYIKoZIzj0EAwIwGTEXMBUGA1UEAwwO
    R1VJREUgVUkgdGVzdGkwHhcNMjYxMjI3MTQyMTM2WhcNNDYxMjIyMTQyMTM2WjAZ
    MRcwFQYDVQQDDA5HVUlERSBVSSB0ZXN0aTBZMBMGByqGSM49AgEGCCqGSM49AwEH
    A0IABIXiSB2JiimCxbFJNB7+JA/1Yqr4jG0gXQNjVvhDa+fLcv5ousxBUW7D48E6
    wce9PZ3oN+hxxBLwhW4VzRj/5X+jEzARMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZI
    zj0EAwIDSQAwRgIhALyjeXNTQB//yeeM2DyTbKo3zWmK3vOZ/BkJos7+pBlYAiEA
    ysAV3rn9iA5+CwZFVdBUwgR5CmMm/uqAlmG4jHJO0xc=
    -----END CERTIFICATE-----
    """

    override func setUp() { continueAfterFailure = false }

    /// The address step, from a fresh install or from the code step an earlier test left behind.
    private func addressField(_ app: XCUIApplication) throws -> XCUIElement {
        let url = app.textFields["edgeUrl"]
        if url.waitForExistence(timeout: 15) { return url }
        guard app.textFields["enrollCode"].exists else { throw XCTSkip("bu simülatör kayıtlı") }
        app.buttons["changeServer"].tap()
        XCTAssertTrue(url.waitForExistence(timeout: 5))
        return url
    }

    private func type(_ text: String, into field: XCUIElement) {
        field.tap()
        let old = (field.value as? String) ?? ""
        field.typeText(String(repeating: XCUIKeyboardKey.delete.rawValue, count: old.count) + text)
    }

    func testLaunchShowsWizardAndValidatesAddress() throws {
        let app = XCUIApplication()
        app.launch()
        let url = try addressField(app)
        XCTAssertTrue(app.staticTexts["Kurumunuzun adresi"].exists)
        let next = app.buttons["addressContinue"]
        type("http://guide", into: url)
        XCTAssertFalse(next.isEnabled, "Devam must stay disabled until an https:// address is typed")
        type("https://guide.example.invalid", into: url)
        XCTAssertTrue(next.isEnabled)
        next.tap()
        XCTAssertTrue(app.staticTexts["Kurum sertifikası"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["institutionContinue"].isEnabled, "Bağlan needs a PEM certificate")
    }

    func testAnUnreachableAddressCanBeCorrected() throws {
        let app = XCUIApplication()
        app.launch()
        type("https://127.0.0.1:9", into: try addressField(app))
        app.buttons["addressContinue"].tap()
        app.staticTexts["Ya da metin olarak yapıştırın"].tap()
        let pem = app.textViews["caPem"]
        XCTAssertTrue(pem.waitForExistence(timeout: 5))
        pem.tap()
        pem.typeText(Self.ca)
        app.swipeUp()
        app.buttons["institutionContinue"].tap()
        // Reported, not a wall.
        XCTAssertTrue(app.buttons["fixServer"].waitForExistence(timeout: 20))
        app.buttons["continueAnyway"].tap()
        XCTAssertTrue(app.textFields["enrollCode"].waitForExistence(timeout: 10))
        app.buttons["changeServer"].tap()
        let url = app.textFields["edgeUrl"]
        XCTAssertTrue(url.waitForExistence(timeout: 5))
        XCTAssertEqual(url.value as? String, "https://127.0.0.1:9")
    }

    /// The curtain is for the app switcher; a file picker only makes the app inactive.
    func testTheFilePickerIsNotCovered() throws {
        let app = XCUIApplication()
        app.launch()
        type("https://guide.example.invalid", into: try addressField(app))
        app.buttons["addressContinue"].tap()
        XCTAssertTrue(app.buttons["pickCA"].waitForExistence(timeout: 5))
        app.buttons["pickCA"].tap()
        let close = app.buttons.matching(NSPredicate(format: "label IN %@", ["Cancel", "Vazgeç", "İptal"])).firstMatch
        XCTAssertTrue(close.waitForExistence(timeout: 10))
        XCTAssertTrue(close.isHittable)
    }

    /// Needs a signed-in simulator with a group; skipped otherwise.
    func testLeavingAGroupIsAskedFirst() throws {
        let app = XCUIApplication()
        app.launch()
        guard app.tabBars.buttons["Sohbetler"].waitForExistence(timeout: 15) else { throw XCTSkip("oturum yok") }
        let leave = app.buttons["Ayrıl"]
        let rows = app.cells.count
        for i in 0..<rows {
            app.cells.element(boundBy: i).swipeLeft(velocity: .fast)
            if leave.waitForExistence(timeout: 1) { break }
        }
        guard leave.exists else { throw XCTSkip("grup yok") }
        leave.tap()
        XCTAssertTrue(app.staticTexts["Gruptan ayrılmak istiyor musunuz?"].waitForExistence(timeout: 5))
        XCTAssertEqual(app.cells.count, rows, "nothing is left before the answer")
    }
}
