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

private struct AuthCapabilitiesResponse: Content {
    let protocols: [String]
    let methods: [String]
    let clients: [String]
    let workosClientID: String?
    let workosRedirectURI: String?
    let microsoftSpaClientID: String?
    let microsoftSpaAuthority: String?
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


private struct EncryptedVaultItemWriteRequest: Content {
    let clientItemID: UUID
    let ciphertext: String
    let nonce: String
    let authenticationTag: String
    let formatVersion: Int
}

private struct EncryptedVaultItemResponse: Content {
    let clientItemID: UUID
    let ciphertext: String
    let nonce: String
    let authenticationTag: String
    let formatVersion: Int
    let createdAt: Date?
    let updatedAt: Date?
    let deletedAt: Date?
    let isDeleted: Bool

    init(_ item: EncryptedVaultItem) {
        clientItemID = item.clientItemID
        ciphertext = item.ciphertext
        nonce = item.nonce
        authenticationTag = item.authenticationTag
        formatVersion = item.formatVersion
        createdAt = item.createdAt
        updatedAt = item.updatedAt
        deletedAt = item.deletedAt
        isDeleted = item.deletedAt != nil
    }
}

private struct DeviceBindingChallengeResponse: Content {
    let challengeID: UUID
    let challenge: String
}

private struct DeviceBindingVerifyRequest: Content {
    let challengeID: UUID
    let challenge: String
    let deviceID: String
    let deviceName: String
    let publicKey: String
    let signature: String
}

private struct DeviceBindingResponse: Content {
    let id: UUID
    let deviceID: String
    let deviceName: String
    let keyAlgorithm: String
    let createdAt: Date?
    let lastUsedAt: Date?
}

private struct ResendEmailPayload: Content {
    let from: String
    let to: [String]
    let subject: String
    let html: String
}

private struct MicrosoftMSALChallengeResponse: Content {
    let state: String
    let nonce: String
    let clientID: String
    let authority: String
    let redirectURI: String
}

private struct MicrosoftMSALExchangeRequest: Content {
    let state: String
    let idToken: String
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
    guard email.count <= 254,
          let at = email.firstIndex(of: "@"),
          at != email.startIndex,
          email[at...].contains("."),
          !email.contains(" "),
          email.last != "."
    else { return nil }
    return email
}

func secureToken() -> String {
    var generator = SystemRandomNumberGenerator()
    let bytes = (0..<32).map { _ in UInt8.random(in: .min ... .max, using: &generator) }
    return Data(bytes).base64EncodedString()
        .replacingOccurrences(of: "+", with: "-")
        .replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}

func tokenDigest(_ token: String) -> String {
    SHA256.hash(data: Data(token.utf8)).map { String(format: "%02x", $0) }.joined()
}

private func issueSession(for user: User, on request: Request) async throws -> AuthResponse {
    guard let userID = user.id else { throw Abort(.internalServerError) }
    let accessToken = secureToken()
    let refreshToken = secureToken()
    let accessExpiry = Date().addingTimeInterval(15 * 60)
    let refreshExpiry = Date().addingTimeInterval(30 * 24 * 60 * 60)
    let familyID = UUID()

    let session = AuthSession()
    session.userID = userID
    session.familyID = familyID
    session.accessTokenHash = tokenDigest(accessToken)
    session.accessExpiresAt = accessExpiry
    session.refreshTokenHash = tokenDigest(refreshToken)
    session.expiresAt = refreshExpiry
    session.userAgent = request.headers.first(name: .userAgent)
    try await session.save(on: request.db)

    guard let sessionID = session.id else { throw Abort(.internalServerError) }
    let record = RefreshTokenRecord()
    record.sessionID = sessionID
    record.familyID = familyID
    record.tokenHash = tokenDigest(refreshToken)
    record.expiresAt = refreshExpiry
    try await record.save(on: request.db)

    return AuthResponse(
        userID: userID,
        accessToken: accessToken,
        refreshToken: refreshToken,
        tokenType: "Bearer",
        accessTokenExpiresIn: 900,
        emailVerified: user.emailVerifiedAt != nil
    )
}

func isStrongPassword(_ password: String) -> Bool {
    (12...128).contains(password.count)
        && password.rangeOfCharacter(from: .lowercaseLetters) != nil
        && password.rangeOfCharacter(from: .uppercaseLetters) != nil
        && password.rangeOfCharacter(from: .decimalDigits) != nil
}

private func createOneTimeToken(for user: User, purpose: String, lifetime: TimeInterval, on database: Database) async throws -> String {
    guard let userID = user.id else { throw Abort(.internalServerError) }
    let rawToken = secureToken()
    let record = OneTimeAuthToken()
    record.userID = userID
    record.purpose = purpose
    record.tokenHash = tokenDigest(rawToken)
    record.expiresAt = Date().addingTimeInterval(lifetime)
    try await record.save(on: database)
    return rawToken
}

private func sendAuthEmail(to email: String, subject: String, actionPath: String, token: String, on request: Request) async throws {
    guard let apiKey = Environment.get("RESEND_API_KEY"), !apiKey.isEmpty,
          let sender = Environment.get("AUTH_EMAIL_FROM"), !sender.isEmpty,
          let publicURL = Environment.get("AUTH_PUBLIC_URL"), !publicURL.isEmpty
    else {
        throw Abort(.serviceUnavailable, reason: "Email delivery is not configured. Set RESEND_API_KEY, AUTH_EMAIL_FROM, and AUTH_PUBLIC_URL.")
    }

    var components = URLComponents(string: publicURL)
    components?.path = actionPath
    components?.queryItems = [URLQueryItem(name: "token", value: token)]
    guard let actionURL = components?.url?.absoluteString else {
        throw Abort(.internalServerError, reason: "AUTH_PUBLIC_URL is invalid.")
    }

    let payload = ResendEmailPayload(
        from: sender,
        to: [email],
        subject: subject,
        html: "<p>Use the secure link below. It expires automatically and can only be used once.</p><p><a href=\"\(actionURL)\">Continue</a></p>"
    )
    let response = try await request.client.post(URI(string: "https://api.resend.com/emails")) { outbound in
        outbound.he