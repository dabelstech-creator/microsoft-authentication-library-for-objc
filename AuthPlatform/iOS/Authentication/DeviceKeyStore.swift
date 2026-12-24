import CryptoKit
import Foundation
import Security

struct DeviceKeyMaterial: Sendable {
    let credentialID: String
    let publicKey: String
    let credentialType: String
}

enum DeviceKeyStoreError: LocalizedError {
    case keyGenerationFailed(String)
    case keyUnavailable
    case publicKeyUnavailable
    case signingFailed(String)

    var errorDescription: String? {
        switch self {
        case .keyGenerationFailed(let reason): return "Could not create a device key: \(reason)"
        case .keyUnavailable: return "The registered device key is unavailable. Re-enroll this device after authenticating again."
        case .publicKeyUnavailable: return "The device public key could not be exported."
        case .signingFailed(let reason): return "Device proof could not be signed: \(reason)"
        }
    }
}

/// Keeps a non-exportable P-256 private key in Keychain/Secure Enclave.
/// Only the X9.63 public key and DER signatures leave the device.
final class DeviceKeyStore: @unchecked Sendable {
    static let shared = DeviceKeyStore()

    private let applicationTag = Data("com.dabelstech.authplatform.device-binding.p256.v1".utf8)

    private init() {}

    func loadOrCreate() throws -> DeviceKeyMaterial {
        try ensureInstallMarker()
        if let key = try loadPrivateKey() {
            return try material(for: key)
        }

        do {
            let secureEnclaveKey = try createPrivateKey(useSecureEnclave: true)
            return try material(for: secureEnclaveKey)
        } catch {
            // Simulator and some devices do not expose Secure Enclave key generation.
            let keychainKey = try createPrivateKey(useSecureEnclave: false)
            return try material(for: keychainKey)
        }
    }

    func load() throws -> DeviceKeyMaterial? {
        try ensureInstallMarker()
        guard let key = try loadPrivateKey() else { return nil }
        return try material(for: key)
    }

    func sign(message: Data) throws -> String {
        guard let key = try loadPrivateKey() else { throw DeviceKeyStoreError.keyUnavailable }
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            key,
            .ecdsaSignatureMessageX962SHA256,
            message as CFData,
            &error
        ) as Data? else {
            let reason = error?.takeRetainedValue().localizedDescription ?? "Unknown Security framework error."
            throw DeviceKeyStoreError.signingFailed(reason)
        }
        return Self.base64URL(signature)
    }

    private func ensureInstallMarker() throws {
        let directory = try FileManager.default.url(
            for: .applicationSupportDirectory,
            in: .userDomainMask,
            appropriateFor: nil,
            create: true
        ).appendingPathComponent("AuthPlatform", isDirectory: true)
        try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
        let marker = directory.appendingPathComponent("device-binding-install-v1")
        guard !FileManager.default.fileExists(atPath: marker.path) else { return }

        // Keychain items can survive app removal. A missing app-container marker
        // means this is a fresh install: discard any orphaned device key and require
        // a new authenticated enrollment rather than silently reusing old identity.
        SecItemDelete([
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrApplicationTag as String: applicationTag
        ] as CFDictionary)
        try Data("installed".utf8).write(to: marker, options: .atomic)
    }

    private func loadPrivateKey() throws -> SecKey? {
        let query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            kSecAttrApplicationTag as String: applicationTag,
            kSecReturnRef as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne
        ]
        var result: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &result)
        if status == errSecItemNotFound { return nil }
        guard status == errSecSuccess,
              let result,
              CFGetTypeID(result) == SecKeyGetTypeID() else {
            throw DeviceKeyStoreError.keyGenerationFailed("Keychain lookup failed (\(status)).")
        }
        return result as! SecKey
    }

    private func createPrivateKey(useSecureEnclave: Bool) throws -> SecKey {
        var accessError: Unmanaged<CFError>?
        guard let access = SecAccessControlCreateWithFlags(
            kCFAllocatorDefault,
            kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            [.privateKeyUsage, .userPresence],
            &accessError
        ) else {
            throw DeviceKeyStoreError.keyGenerationFailed(
                accessError?.takeRetainedValue().localizedDescription ?? "Keychain access control unavailable."
            )
        }

        var privateAttributes: [String: Any] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: applicationTag,
            kSecAttrAccessControl as String: access
        ]
        var attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: privateAttributes
        ]
        if useSecureEnclave {
            attributes[kSecAttrTokenID as String] = kSecAttrTokenIDSecureEnclave
        }

        var error: Unmanaged<CFError>?
        if let key = SecKeyCreateRandomKey(attributes as CFDictionary, &error) {
            return key
        }

        // A failed Secure Enclave attempt may leave no item, but remove a stale
        // item with this application tag before attempting the software fallback.
        if useSecureEnclave {
            SecItemDelete([
                kSecClass as String: kSecClassKey,
                kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
                kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
                kSecAttrApplicationTag as String: applicationTag
            ] as CFDictionary)
            privateAttributes.removeValue(forKey: kSecAttrAccessControl as String)
            privateAttributes[kSecAttrAccessControl as String] = access
            attributes[kSecPrivateKeyAttrs as String] = privateAttributes
            return try createFallbackKey(attributes: attributes)
        }

        throw DeviceKeyStoreError.keyGenerationFailed(
            error?.takeRetainedValue().localizedDescription ?? "Unknown Security framework error."
        )
    }

    private func createFallbackKey(attributes: [String: Any]) throws -> SecKey {
        var fallback = attributes
        fallback.removeValue(forKey: kSecAttrTokenID as String)
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(fallback as CFDictionary, &error) else {
            throw DeviceKeyStoreError.keyGenerationFailed(
                error?.takeRetainedValue().localizedDescription ?? "Secure Enclave and Keychain key generation failed."
            )
        }
        return key
    }

    private func material(for privateKey: SecKey) throws -> DeviceKeyMaterial {
        guard let publicKey = SecKeyCopyPublicKey(privateKey),
              let publicData = SecKeyCopyExternalRepresentation(publicKey, nil) as Data? else {
            throw DeviceKeyStoreError.publicKeyUnavailable
        }
        let credentialID = SHA256.hash(data: publicData)
            .map { String(format: "%02x", $0) }.joined()
        let attributes = SecKeyCopyAttributes(privateKey) as? [String: Any] ?? [:]
        let token = attributes[kSecAttrTokenID as String]
        let isSecureEnclave = String(describing: token ?? "") == String(describing: kSecAttrTokenIDSecureEnclave)
        return DeviceKeyMaterial(
            credentialID: credentialID,
            publicKey: Self.base64URL(publicData),
            credentialType: isSecureEnclave ? "ios_secure_enclave" : "ios_keychain"
        )
    }

    static func base64URL(_ data: Data) -> String {
        data.base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    static func registrationMessage(
        challenge: String,
        userID: UUID,
        clientType: String,
        material: DeviceKeyMaterial
    ) -> Data {
        lengthPrefixed([
            "AuthPlatform.DeviceRegistration.v1", "1", challenge,
            userID.uuidString.lowercased(), clientType,
            material.credentialID, material.publicKey
        ])
    }

    static func proofMessage(
        challenge: String,
        userID: UUID,
        material: DeviceKeyMaterial,
        issuedAt: Int64,
        challengeID: UUID
    ) -> Data {
        lengthPrefixed([
            "AuthPlatform.DeviceProof.v1", "1", challenge,
            userID.uuidString.lowercased(), material.credentialID,
            "POST", "/v1/auth/refresh", String(issuedAt),
            challengeID.uuidString.lowercased()
        ])
    }

    private static func lengthPrefixed(_ fields: [String]) -> Data {
        var data = Data()
        for field in fields {
            let bytes = Data(field.utf8)
            var length = UInt32(bytes.count).bigEndian
            withUnsafeBytes(of: &length) { data.append(contentsOf: $0) }
            data.append(bytes)
        }
        return data
    }
}
