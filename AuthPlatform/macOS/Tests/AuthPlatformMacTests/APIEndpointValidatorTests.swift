import XCTest
@testable import AuthPlatformMac
final class APIEndpointValidatorTests: XCTestCase {
    func testAcceptsHTTPSAPIURL() throws {
        let url = try APIEndpointValidator.validate("https://auth.example.com")
        XCTAssertEqual(url.scheme, "https")
        XCTAssertEqual(url.host, "auth.example.com")
    }
    func testAcceptsLocalhostHTTPForDevelopment() throws {
        let url = try APIEndpointValidator.validate("http://localhost:3000")
        XCTAssertEqual(url.scheme, "http")
        XCTAssertEqual(url.port, 3000)
    }
    func testRejectsInsecureRemoteHTTP() {
        XCTAssertThrowsError(try APIEndpointValidator.validate("http://auth.example.com"))
    }
    func testRejectsEmbeddedCredentialsAndQuery() {
        XCTAssertThrowsError(try APIEndpointValidator.validate("https://user:pass@example.com"))
        XCTAssertThrowsError(try APIEndpointValidator.validate("https://example.com?token=secret"))
    }
}
