import AuthenticationServices
import Foundation
import UIKit

/// Runs the server-owned OAuth/PKCE transaction in Apple's system browser.
@MainActor
final class OneDriveAuthService: NSObject, ASWebAuthenticationPresentationContextProviding {
    enum ConnectionError: LocalizedError {
        case invalidCallback
        case accountMismatch
        var errorDescription: String? {
            switch self {
            case .invalidCallback: return "Microsoft did not return a valid OneDrive connection callback."
            case .accountMismatch: return "The Microsoft account did not match the configured OneDrive account."
            }
        }
    }

    private var webAuthenticationSession: ASWebAuthenticationSession?

    func connect(api: AuthPlatformAPI, accessToken: String, expectedAccount: String) async throws -> OneDriveConnectionStatus {
        let authorizationURL = try await api.startOneDrive(accessToken: accessToken, loginHint: expectedAccount)
        let callback = try await beginBrowserAuthentication(url: authorizationURL)
        guard callback.scheme == "authplatform",
              callback.host == "onedrive",
              callback.path == "/callback",
              URLComponents(url: callback, resolvingAgainstBaseURL: false)?
                .queryItems?.first(where: { $0.name == "status" })?.value == "connected"
        else { throw ConnectionError.invalidCallback }

        let status = try await api.oneDriveStatus(accessToken: accessToken)
        guard status.connected,
              status.account?.caseInsensitiveCompare(expectedAccount) == .orderedSame
        else {
            try? await api.disconnectOneDrive(accessToken: accessToken)
            throw ConnectionError.accountMismatch
        }
        return status
    }

    private func beginBrowserAuthentication(url: URL) async throws -> URL {
        try await withCheckedThrowingContinuation { continuation in
            let session = ASWebAuthenticationSession(url: url, callbackURLScheme: "authplatform") { callbackURL, error in
                self.webAuthenticationSession = nil
                if let error { continuation.resume(throwing: error) }
                else if let callbackURL { continuation.resume(returning: callbackURL) }
                else { continuation.resume(throwing: ConnectionError.invalidCallback) }
            }
            session.presentationContextProvider = self
            session.prefersEphemeralWebBrowserSession = false
            self.webAuthenticationSession = session
            guard session.start() else {
                self.webAuthenticationSession = nil
                continuation.resume(throwing: ConnectionError.invalidCallback)
                return
            }
        }
    }

    func presentationAnchor(for session: ASWebAuthenticationSession) -> ASPresentationAnchor {
        UIApplication.shared.connectedScenes
            .compactMap { $0 as? UIWindowScene }
            .flatMap(\.windows)
            .first(where: \.isKeyWindow) ?? ASPresentationAnchor()
    }
}
