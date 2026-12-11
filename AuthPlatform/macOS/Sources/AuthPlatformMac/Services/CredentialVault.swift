import Foundation
import LocalAuthentication
import Security

struct VaultCredential: Codable, Identifiable, Equatable, Sendable {
    var id: UUID
    var title: String
    var website: String
    var username: String
    var password: String
    var updatedAt: Date
    init(id: UUID = UUID(), title: String, website: String, username: String, password: String, updatedAt: Date = .now) {
        self.id = id; self.title = title; self.website = website.lowercased()
        self.username = username; self.password = password; self.updatedAt = updatedAt
    }
}
enum CredentialVault {
    private static let service = "com.moredesa.authplatform.credentials"
    static func unlockAndLoad() async throws -> [VaultCredential] {
        let context = LAContext()
        context.localizedReason = "Unlock your AuthPlatform password vault"
        var policyError: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &policyError) else {
            throw policyError ?? VaultError.authenticationUnavailable
        }
        try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: context.localizedReason)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
            kSecReturnData as String: true, kSecMatchLimit as String: kSecMatchLimitAll,
            kSecUseAuthenticationContext as String: context, kSecUseOperationPrompt as String: "Authenticate to unlock AuthPlatform"
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let values = result as? [Data] else { throw KeychainError.status(status) }
        return try values.map { try JSONDecoder().decode(VaultCredential.self, from: $0) }
            .sorted { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
    }
    static func save(_ credential: VaultCredential) throws {
        let data = try JSONEncoder().encode(credential)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
            kSecAttrAccount as String: credential.id.uuidString
        ]
        SecItemDelete(query as CFDictionary)
        var accessError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .userPresence, &accessError) else {
            throw accessError?.takeRetainedValue() ?? VaultError.accessControlUnavailable
        }
        var item = query
        item[kSecValueData as String] = data
        item[kSecAttrAccessControl as String] = access
        let status = SecItemAdd(item as CFDictionary, nil)
        guard status == errSecSuccess else { throw KeychainError.status(status) }
    }
    static func delete(_ credential: VaultCredential) throws {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword, kSecAttrService as String: service,
            kSecAttrAccount as String: credential.id.uuidString
        ]
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else { throw KeychainError.status(status) }
    }
}
enum VaultError: LocalizedError {
    case authenticationUnavailable
    case accessControlUnavailable
    var errorDescription: String? {
        switch self {
        case .authenticationUnavailable: "This Mac does not currently offer a supported device-authentication policy."
        case .accessControlUnavailable: "Could not configure Keychain user-presence protection."
        }
    }
}
