import Crypto
import Foundation
import Vapor
import Fluent
import SQLKit
import WebAuthn

private struct CredentialsRequest: Content {
    let email: String
    let password: String
}

private struct RefreshRequest: Content {
    let refreshToken: String
}

private struct EmailRequest: Content {
    let email: String
}

private struct TokenRequest: Content {
    let token: String
}

private struct PasswordResetRequest: Content {
    let token: String
    let newPassword: String
}

private struct RegistrationResponse: Content {
    let userID: UUID
    let emailVerificationRequired: Bool
}

private struct MessageResponse: Content {
    let message: String
}

private struct PasskeyRegistrationOptionsResponse: Content {
    let challengeID: UUID
    let publicKey: PublicKeyCredentialCreationOptions
}

private struct PasskeyRegistrationFinishRequest: Content {
    let challengeID: UUID
    let credential: RegistrationCredential
}

private struct PasskeyAuthenticationOptionsResponse: Content {
    let challengeID: UUID
    let publicKey: PublicKeyCredentialRequestOptions
}

private struct PasskeyAuthenticationOptionsRequest: Content {
    let email: String
}

private struct PasskeyAuthenticationFinishRequest: Content {
    let challengeID: UUID
    let credential: AuthenticationCredential
}

private struct ResendEmailPayload: Content {
    let from: String
    let to: [String]
    let subject: String
    let html: String
}

private struct AuthResponse: Content {
    let userID: UUID
    let accessToken: String
    let refreshToken: String
    let tokenType: String
    let accessTokenExpiresIn: Int
    let emailVerified: Bool
}

private struct UserProfileResponse: Content {
    let userID: UUID
    let email: String
    let emailVerified: Bool
}

func normalizedEmail(_ value: String) -> String? {
    let email = value.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
    guard email.count <= 254, email.contains("@"), !email.contains(" ") else { return nil }
    return email
}

private func webAppActionRedirect(flow: String, token: String) throws -> Response {
    guard let configuredURL = Environment.get("AUTH_WEB_APP_URL"),
          let components = URLComponents(string: configuredURL),
          components.scheme == "https",
          components.host != nil,
          components.user == nil,
          components.password == nil,
          components.query == nil,
          components.fragment == nil
    else {
        throw Abort(.serviceUnavailable, reason: "AUTH_WEB_APP_URL must be configured as the HTTPS AuthPlatform web-app URL.")
    }

    var destination = components
    destination.queryItems = [
        URLQueryItem(name: "flow", value: flow),
        URLQueryItem(name: "token", value: token)
    ]
    guard let url = destination.url else {
        throw Abort(.internalServerError, reason: "Unable to construct the AuthPlatform web-app action URL.")
    }

    let response = Response(status: .seeOther)
    response.headers.add(name: .location, value: url.absoluteString)
    response.headers.add(name: "Referrer-Policy", value: "no-referrer")
    response.headers.add(name: "Cache-Control", value: "no-store")
    return response
}

private func secureToken() -> String {
    // Existing implementation follows.
    fatalError("This placeholder should never replace the original implementation.")
}
