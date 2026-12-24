import Foundation
import Security

struct AuthTokenResponse: Decodable {
    let userID: UUID
    let accessToken: String
    let refreshToken: String
    let tokenType: String
    let accessTokenExpiresIn: Int
    let emailVerified: Bool

    enum CodingKeys: String, CodingKey {
        case userID, accessToken, refreshToken, tokenType, accessTokenExpiresIn, emailVerified
    }
}

enum AuthPlatformAPIError: LocalizedError {
    case missingBaseURL
    case invalidResponse
    case rejected(Int, String)

    var errorDescription: String? {
        switch self {
        case .missingBaseURL: return "Set AUTH_API_BASE_URL in the app Info.plist to your HTTPS AuthPlatform server URL."
        case .invalidResponse: return "The authentication server returned an invalid response."
        case let .rejected(code, message): return "Authentication failed (HTTP \(code)): \(message)"
        }
    }
}

final class AuthPlatformAPI {
    private let baseURL: URL
    private let session: URLSession

    init(bundle: Bundle = .main, session: URLSession = .shared) throws {
        guard let raw = bundle.object(forInfoDictionaryKey: "AUTH_API_BASE_URL") as? String,
              let url = URL(string: raw),
              url.scheme == "https" || url.host == "127.0.0.1" || url.host == "localhost"
        else { throw AuthPlatformAPIError.missingBaseURL }
        baseURL = url
        self.session = session
    }

    func login(email: String, password: String) async throws -> AuthTokenResponse {
        var request = URLRequest(url: baseURL.appendingPathComponent("v1").appendingPathComponent("auth").appendingPathComponent("login"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(LoginRequest(email: email, password: password))
        let (data, response) = try await session.data(for: request)
        try Self.validate(response: response, data: data)
        return try JSONDecoder().decode(AuthTokenResponse.self, from: data)
    }

    func refresh(refreshToken: String) async throws -> AuthTokenResponse {
        if let material = try DeviceKeyStore.shared.load() {
            do {
                let challenge = try await deviceProofChallenge(refreshToken: refreshToken)
                guard challenge.method == "POST",
                      challenge.path == "/v1/auth/refresh",
                      challenge.expiresAt > Date() else {
                    throw AuthPlatformAPIError.invalidResponse
                }
                let issuedAt = Int64(Date().timeIntervalSince1970)
                let message = DeviceKeyStore.proofMessage(
                    challenge: challenge.challenge,
                    userID: challenge.userID,
                    material: material,
                    issuedAt: issuedAt,
                    challengeID: challenge.challengeID
                )
                let signature = try DeviceKeyStore.shared.sign(message: message)
                return try await sendRefresh(
                    refreshToken: refreshToken,
                    challengeID: challenge.challengeID,
                    issuedAt: issuedAt,
                    signature: signature
                )
            } catch let error as AuthPlatformAPIError {
                if case .rejected(403, _) = error {
                    return try await sendRefresh(refreshToken: refreshToken, challengeID: nil, issuedAt: nil, signature: nil)
                }
                throw error
            }
        }
        return try await sendRefresh(refreshToken: refreshToken, challengeID: nil, issuedAt: nil, signature: nil)
    }

    func enrollDevice(accessToken: String, userID: UUID, displayName: String) async throws -> DeviceSummaryResponse {
        let material = try DeviceKeyStore.shared.loadOrCreate()
        let challengeURL = baseURL.appendingPathComponent("v1").appendingPathComponent("devices").appendingPathComponent("registration-challenge")
        var challengeRequest = URLRequest(url: challengeURL)
        challengeRequest.httpMethod = "POST"
        challengeRequest.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        challengeRequest.setValue("application/json", forHTTPHeaderField: "Content-Type")
        challengeRequest.httpBody = try JSONEncoder().encode(
            DeviceRegistrationChallengeRequest(clientType: "ios", displayName: displayName)
        )
        let (challengeData, challengeResponse) = try await session.data(for: challengeRequest)
        try Self.validate(response: challengeResponse, data: challengeData)
        let challenge = try JSONDecoder().decode(DeviceRegistrationChallengeResponse.self, from: challengeData)
        let message = DeviceKeyStore.registrationMessage(
            challenge: challenge.challenge, userID: userID, clientType: "ios", material: material
        )
        let signature = try DeviceKeyStore.shared.sign(message: message)

        let registerURL = baseURL.appendingPathComponent("v1").appendingPathComponent("devices").appendingPathComponent("register")
        var registerRequest = URLRequest(url: registerURL)
        registerRequest.httpMethod = "POST"
        registerRequest.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        registerRequest.setValue("application/json", forHTTPHeaderField: "Content-Type")
        registerRequest.httpBody = try JSONEncoder().encode(DeviceRegistrationRequest(
            challengeID: challenge.challengeID,
            credentialType: material.credentialType,
            credentialID: material.credentialID,
            publicKey: material.publicKey,
            algorithm: "ES256",
            signature: signature,
            platform: "iOS",
            clientVersion: Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "unknown"
        ))
        let (data, response) = try await session.data(for: registerRequest)
        try Self.validate(response: response, data: data)
        return try JSONDecoder().decode(DeviceSummaryResponse.self, from: data)
    }

    private func deviceProofChallenge(refreshToken: String) async throws -> DeviceProofChallengeResponse {
        var request = URLRequest(url: baseURL.appendingPathComponent("v1").appendingPathComponent("devices").appendingPathComponent("proof-challenge"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(DeviceProofChallengeRequest(refreshToken: refreshToken))
        let (data, response) = try await session.data(for: request)
        try Self.validate(response: response, data: data)
        return try JSONDecoder().decode(DeviceProofChallengeResponse.self, from: data)
    }

    private func sendRefresh(
        refreshToken: String,
        challengeID: UUID?,
        issuedAt: Int64?,
        signature: String?
    ) async throws -> AuthTokenResponse {
        var request = URLRequest(url: baseURL.appendingPathComponent("v1").appendingPathComponent("auth").appendingPathComponent("refresh"))
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(RefreshRequest(
            refreshToken: refreshToken,
            deviceProofChallengeID: challengeID,
            deviceProofIssuedAt: issuedAt,
            deviceProofSignature: signature
        ))
        let (data, response) = try await session.data(for: request)
        try Self.validate(response: response, data: data)
        return try JSONDecoder().decode(AuthTokenResponse.self, from: data)
    }



    /// Exchanges a verified WorkOS access token for this API's own session.
    /// The WorkOS token is sent only over TLS and is never stored as an AuthPlatform token.
    func exchangeWorkOS(accessToken: String) async throws -> AuthTokenResponse {
        var request = URLRequest(url: baseURL.appendingPathComponent("v1").appendingPathComponent("auth").appendingPathComponent("workos").appendingPathComponent("exchange"))
        request.httpMethod = "POST"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        let (data, response) = try await session.data(for: request)
        try Self.validate(response: response, data: data)
        return try JSONDecoder().decode(AuthTokenResponse.self, from: data)
    }

    /// Exchanges an External ID API access token for an AuthPlatform session.
    /// The server validates signature, issuer, audience, tenant, and delegated scope.
    func exchangeMicrosoft(accessToken: String, idToken: String) async throws -> AuthTokenResponse {
        var request = URLRequest(url: baseURL.appendingPathComponent("v1").appendingPathComponent("auth").appendingPathComponent("microsoft").appendingPathComponent("exchange"))
        request.httpMethod = "POST"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        request.setValue(idToken, forHTTPHeaderField: "X-Microsoft-ID-Token")
        let (data, response) = try await session.data(for: request)
        try Self.validate(response: response, data: data)
        return try JSONDecoder().decode(AuthTokenResponse.self, from: data)
    }

    func listDevices(accessToken: String) async throws -> [DeviceSummaryResponse] {
        var request = URLRequest(url: baseURL.appendingPathComponent("v1").appendingPathComponent("devices"))
        request.httpMethod = "GET"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        let (data, response) = try await session.data(for: request)
        try Self.validate(response: response, data: data)
        return try JSONDecoder().decode([DeviceSummaryResponse].self, from: data)
    }

    func renameDevice(id: UUID, displayName: String, accessToken: String) async throws -> DeviceSummaryResponse {
        var request = URLRequest(url: baseURL.appendingPathComponent("v1").appendingPathComponent("devices").appendingPathComponent(id.uuidString))
        request.httpMethod = "PATCH"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONEncoder().encode(RenameDeviceRequest(displayName: displayName))
        let (data, response) = try await session.data(for: request)
        try Self.validate(response: response, data: data)
        return try JSONDecoder().decode(DeviceSummaryResponse.self, from: data)
    }

    func revokeDevice(id: UUID, accessToken: String) async throws {
        var request = URLRequest(url: baseURL.appendingPathComponent("v1").appendingPathComponent("devices").appendingPathComponent(id.uuidString))
        request.httpMethod = "DELETE"
        request.setValue("Bearer \(accessToken)", forHTTPHeaderField: "Authorization")
        let (data, response) = try await session.data(for: request)
        try Self.validate(response: response, data: data)
    }

    /// Links a separately authenticated WorkOS identity to an already-authenticated local account.
    func linkWorkOS(localAccessToken: String, workOSAccessToken: String) async throws {
        var request = URLRequest(url: baseURL.appendingPathComponent("v1").appendingPathComponent("auth").appendingPathComponent("workos").appendingPathComponent("link"))
        request.httpMethod = "POST"
        request.setValue("Bearer \(localAccessToken)", forHTTPHeaderField: "Authorization")
        request.setValue("Bearer \(workOSAccessToken)", forHTTPHeaderField: "X-WorkOS-Authorization")
        let (data, response) = try await session.data(for: request)
        try Self.validate(response: response, data: data)
    }

    private static func validate(response: URLResponse, data: Data) throws {
        guard let http = response as? HTTPURLResponse else { throw AuthPlatformAPIError.invalidResponse }
        guard (200..<300).contains(http.statusCode) else {
            let message = (try? JSONSerialization.jsonObject(with: data) as? [String: Any])?["reason"] as? String
                ?? HTTPURLResponse.localizedString(forStatusCode: http.statusCode)
            throw AuthPlatformAPIError.rejected(http.statusCode, message)
        }
    }
}

private struct LoginRequest: Encodable {
    let email: String
    let password: String
}

private struct RefreshRequest: Encodable {
    let refreshToken: String
    let deviceProofChallengeID: UUID?
    let deviceProofIssuedAt: Int64?
    let deviceProofSignature: String?
}

private struct DeviceRegistrationChallengeRequest: Encodable {
    let clientType: String
    let displayName: String
}

private struct DeviceRegistrationChallengeResponse: Decodable {
    let challengeID: UUID
    let challenge: String
    let expiresAt: Date
}

private struct DeviceRegistrationRequest: Encodable {
    let challengeID: UUID
    let credentialType: String
    let credentialID: String
    let publicKey: String
    let algorithm: String
    let signature: String
    let platform: String
    let clientVersion: String
}

struct DeviceSummaryResponse: Decodable {
    let id: UUID
    let credentialType: String
    let credentialID: String
    let displayName: String?
    let platform: String?
    let attestationLevel: String
    let createdAt: Date?
    let lastUsedAt: Date?
}

private struct RenameDeviceRequest: Encodable { let displayName: String }

private struct DeviceProofChallengeRequest: Encodable {
    let refreshToken: String
}

private struct DeviceProofChallengeResponse: Decodable {
    let userID: UUID
    let challengeID: UUID
    let challenge: String
    let method: String
    let path: String
    let expiresAt: Date
}

/// Keeps refresh tokens in the app/extension shared Keychain group; never UserDefaults.
enum AuthSessionVault {
    private static let service = "com.example.authplatform.session"
    private static let account = "refresh-token"

    static func save(refreshToken: String) throws {
        let data = Data(refreshToken.utf8)
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account
        ]
        if let group = Bundle.main.object(forInfoDictionaryKey: "CredentialKeychainAccessGroup") as? String {
            query[kSecAttrAccessGroup as String] = group
        }
        let update: [String: Any] = [kSecValueData as String: data,
                                     kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly]
        let status = SecItemUpdate(query as CFDictionary, update as CFDictionary)
        if status == errSecItemNotFound {
            var add = query
            add.merge(update) { _, new in new }
            let addStatus = SecItemAdd(add as CFDictionary, nil)
            guard addStatus == errSecSuccess else { throw AuthSessionVaultError.keychain(addStatus) }
        } else if status != errSecSuccess {
            throw AuthSessionVaultError.keychain(status)
        }
    }

    static func refreshToken() throws -> String? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        if let group = Bundle.main.object(forInfoDictionaryKey: "CredentialKeychainAccessGroup") as? String {
            query[kSecAttrAccessGroup as String] = group
        }
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data,
              let value = String(data: data, encoding: .utf8) else {
            throw AuthSessionVaultError.keychain(status)
        }
        return value
    }

    enum AuthSessionVaultError: Error {
        case keychain(OSStatus)
    }
}
