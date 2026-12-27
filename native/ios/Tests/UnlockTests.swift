import XCTest

final class UnlockTests: XCTestCase {
    func testUnlock() throws {
        let bundle = Bundle(for: UnlockTests.self)
        func read(_ name: String) throws -> String {
            let url = try XCTUnwrap(bundle.url(forResource: name, withExtension: "txt"))
            return try String(contentsOf: url, encoding: .utf8).trimmingCharacters(in: .whitespacesAndNewlines)
        }
        let app = XCUIApplication()
        app.launch()
        let status = app.staticTexts["result"]
        XCTAssertTrue(status.waitForExistence(timeout: 15))
        XCTAssertEqual(status.label, "Resource locked")
        let field = app.secureTextFields["access"]
        let key = try read("access")
        let message = try read("expected")
        let wrong = (key.hasPrefix("0") ? "1" : "0") + String(key.dropFirst())
        for (value, expected) in [(wrong, "Access denied"), (key, message)] {
            field.tap()
            field.typeText(value)
            app.buttons["Unlock"].tap()
            let match = NSPredicate(format: "label == %@", expected)
            let changed = XCTNSPredicateExpectation(predicate: match, object: status)
            XCTAssertEqual(XCTWaiter.wait(for: [changed], timeout: 8), .completed)
        }
        app.terminate()
        app.launch()
        XCTAssertTrue(status.waitForExistence(timeout: 15))
        XCTAssertEqual(status.label, "Resource locked")
    }
}
