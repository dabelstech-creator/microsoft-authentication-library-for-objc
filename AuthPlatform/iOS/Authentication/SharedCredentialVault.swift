import AuthenticationServices
import Foundation
import Security

public struct StoredPasswordCredential: Codable, Equatable, Sendable {
    public let service: String
    public let username: String
    public let password: String

    public init(service: String, username: String, password: String) {
        self.service = service.lowercased()
        self.username = username
        self.password = password
    }
}

/// Shared Keychain storage used by the host app and Credential Provider Extension.
/// Configure the same Keychain Access Group entitlement on both targets.
public enum SharedCredentialVault {
    /// A dedicated Keychain service prevents session tokens and unrelated generic
    /// passwords in the shared access group from being decoded as saved credentials.
    private static let keychainService = "com.example.authplatform.credentials"

    private static var accessGroup: String? {
        Bundle.main.object(forInfoDictionaryKey: "CredentialKeychainAccessGroup") as? String
    }

    @discardableResult
    public static func save(_ credential: StoredPasswordCredential) throws -> Bool {
        let data: Data
        do {
            data = try JSONEncoder().encode(credential)
        } catch {
            throw VaultError.encodingFailed
        }

        try upsert(data: data, account: accountKey(service: credential.service, username: credential.username))
        refreshSystemCredentialIdentity(for: credential) { _ in }
        return true
    }

    public static func credential(service: String, username: String) throws -> StoredPasswordCredential? {
        let normalizedService = service.lowercased()
        let account = accountKey(service: normalizedService, username: username)

        if let data = try readOne(query: query(account: account)) {
            return try decodeCredential(data)
        }

        // One-time compatibility path for entries written by earlier releases,
        // where the website domain itself was used as kSecAttrService.
        guard let legacyData = try readOne(query: legacyQuery(account: account, service: normalizedService)) else {
            return nil
        }
        let value = try decodeCredential(legacyData)
        try upsert(
            data: legacyData,
            account: account
        )
        try deleteLegacy(account: account, service: normalizedService)
        return value
    }

    public static func credentials(for service: String) throws -> [StoredPasswordCredential] {
        let normalizedService = service.lowercased()
        var credentials = try readAll(query: query(account: nil))
            .map(decodeCredential)
            .filter { $0.service == normalizedService }

        // Read and migrate only the requested legacy domain. Never enumerate
        // the entire shared access group, which may contain AuthPlatform sessions.
        let legacyItems = try readAll(query: legacyQuery(account: nil, service: normalizedService))
        for data in legacyItems {
            let item = try decodeCredential(data)
            guard item.service == normalizedService else { continue }
            let account = accountKey(service: item.service, username: item.username)
            try upsert(data: data, account: account)
            try deleteLegacy(account: account, service: normalizedService)
            credentials.removeAll { $0.username.caseInsensitiveCompare(item.username) == .orderedSame }
            credentials.append(item)
        }

        return credentials
    }

    public static func delete(service: String, username: String) throws {
        let normalizedService = service.lowercased()
        let account = accountKey(service: normalizedService, username: username)
        try deleteItem(query: query(account: account))
        try deleteItem(query: legacyQuery(account: account, service: normalizedService))

        let identity = ASPasswordCredentialIdentity(
            serviceIdentifier: ASCredentialServiceIdentifier(identifier: normalizedService, type: .domain),
            user: username,
            recordIdentifier: nil
        )
        ASCredentialIdentityStore.shared.removeCredentialIdentities([identity]) { _, _ in }
    }

    public static func allCredentials() throws -> [StoredPasswordCredential] {
        try readAll(query: query(account: nil)).map(decodeCredential)
    }

    /// Rebuild the system's local identity index from the dedicated credential
    /// service only. The index contains usernames/domains, never passwords.
    /// Update the system's credential identity index from the credential being saved.
    /// This stores only domain/username metadata in AuthenticationServices and avoids
    /// reading every password from the shared Keychain as a side effect of saving one.
    public static func refreshSystemCredentialIdentity(
        for credential: StoredPasswordCredential,
        completion: @escaping (Result<Void, Error>) -> Void
    ) {
        let identity = ASPasswordCredentialIdentity(
            serviceIdentifier: ASCredentialServiceIdentifier(identifier: credential.service, type: .domain),
            user: credential.username,
            recordIdentifier: nil
        )
        let store = ASCredentialIdentityStore.shared
        store.getState { state in
            guard state.isEnabled else {
                completion(.success(()))
                return
            }
            store.saveCredentialIdentities([identity]) { success, error in
                if let error { completion(.failure(error)) }
                else if success { completion(.success(())) }
                else { completion(.failure(VaultError.identityStoreUpdateFailed)) }
            }
        }
    }

    private static func upsert(data: Data, account: String) throws {
        let itemQuery = query(account: account)
        let attributes: [String: Any] = [kSecValueData as String: data]
        let updateStatus = SecItemUpdate(itemQuery as CFDictionary, attributes as CFDictionary)

        if updateStatus == errSecSuccess {
            return
        }
        guard updateStatus == errSecItemNotFound else {
            throw VaultError.keychain(updateStatus)
        }

        var insertion = itemQuery
        insertion[kSecValueData as String] = data
        insertion[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
        let addStatus = SecItemAdd(insertion as CFDictionary, nil)
        if addStatus == errSecSuccess {
            return
        }
        // A concurrent writer may have inserted the same account after the
        // initial update. Retry the update rather than deleting the existing item.
        if addStatus == errSecDuplicateItem {
            let retryStatus = SecItemUpdate(itemQuery as CFDictionary, attributes as CFDictionary)
            guard retryStatus == errSecSuccess else { throw VaultError.keychain(retryStatus) }
            return
        }
        throw VaultError.keychain(addStatus)
    }

    private static func readOne(query: [String: Any]) throws -> Data? {
        var attributes = query
        attributes[kSecReturnData as String] = true
        attributes[kSecMatchLimit as String] = kSecMatchLimitOne
        var result: CFTypeRef?
        let status = SecItemCopyMatching(attributes as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess, let data = result as? Data else {
            throw VaultError.keychain(status)
        }
        return data
    }

    private static func readAll(query: [String: Any]) throws -> [Data] {
        var attributes = query
        attributes[kSecReturnData as String] = true
        attributes[kSecMatchLimit as String] = kSecMatchLimitAll
        var result: CFTypeRef?
        let status = SecItemCopyMatching(attributes as CFDictionary, &result)
        if status == errSecItemNotFound { return [] }
        guard status == errSecSuccess, let values = result as? [Data] else {
            throw VaultError.keychain(status)
        }
        return values
    }

    private static func decodeCredential(_ data: Data) throws -> StoredPasswordCredential {
        do {
            return try JSONDecoder().decode(StoredPasswordCredential.self, from: data)
        } catch {
            throw VaultError.decodingFailed
        }
    }

    private static func deleteItem(query: [String: Any]) throws {
        let status = SecItemDelete(query as CFDictionary)
        guard status == errSecSuccess || status == errSecItemNotFound else {
            throw VaultError.keychain(status)
        }
    }

    private static func deleteLegacy(account: String?, service: String) throws {
        try deleteItem(query: legacyQuery(account: account, service: service))
    }

    private static func accountKey(service: String, username: String) -> String {
        service.lowercased() + "|" + username.lowercased()
    }

    private static func query(account: String?) -> [String: Any] {
        var value: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keychainService,
            kSecAttrSynchronizable as String: false
        ]
        if let account { value[kSecAttrAccount as String] = account }
        if let accessGroup { value[kSecAttrAccessGroup as String] = accessGroup }
        return value
    }

    private static func legacyQuery(account: String?, service: String) -> [String: Any] {
        var value: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service.lowercased(),
            kSecAttrSynchronizable as String: false
        ]
        if let account { value[kSecAttrAccount as String] = account }
        if let accessGroup { value[kSecAttrAccessGroup as String] = accessGroup }
        return value
    }

    public enum VaultError: Error {
        case encodingFailed
        case decodingFailed
        case keychain(OSStatus)
        case identityStoreUpdateFailed
    }
}
