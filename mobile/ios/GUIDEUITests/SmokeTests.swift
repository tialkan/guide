import XCTest

/// Secret-free smoke test: fresh install opens the wizard; the address question validates input.
/// It never talks to an edge and never types credentials.
final class SmokeTests: XCTestCase {
    func testLaunchShowsWizardAndValidatesAddress() throws {
        let app = XCUIApplication()
        app.launch()
        let url = app.textFields["edgeUrl"]
        guard url.waitForExistence(timeout: 15) else {
            // Simulator already enrolled: the main tabs (or login) must be shown instead.
            XCTAssertTrue(app.tabBars.buttons["Sohbetler"].exists || app.buttons["loginSubmit"].exists)
            return
        }
        XCTAssertTrue(app.staticTexts["Kurumunuzun adresi"].exists)
        let next = app.buttons["addressContinue"]
        XCTAssertFalse(next.isEnabled, "Devam must stay disabled until an https:// address is typed")
        url.tap()
        url.typeText("guide.example.invalid")
        XCTAssertTrue(next.waitForExistence(timeout: 2))
        XCTAssertTrue(next.isEnabled)
        next.tap()
        XCTAssertTrue(app.staticTexts["Kurum sertifikası"].waitForExistence(timeout: 5))
        XCTAssertFalse(app.buttons["institutionContinue"].isEnabled, "Bağlan needs a PEM certificate")
    }
}
