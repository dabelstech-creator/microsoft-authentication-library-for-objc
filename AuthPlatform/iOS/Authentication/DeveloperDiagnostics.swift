import CoreSpotlight
import Foundation
import Security
import UniformTypeIdentifiers

enum DeveloperDiagnostics {
    static let spotlightDomain = "com.dabelstech.authplatform.developer"

    static func runDeviceKeySelfTest() throws -> String {
        let material = try DeviceKeyStore.shared.loadOrCreate()
        let message = Data("AuthPlatform.DeviceKeySelfTest.v1".utf8)
        let signatureString = try DeviceKeyStore.shared.sign(message: message)
        let signature = try decodeBase64URL(signatureString)
        let publicKeyData = try decodeBase64URL(material.publicKey)

        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
            kSecAttrKeySizeInBits as String: 256
        ]
        var keyError: Unmanaged<CFError>?
        guard let publicKey = SecKeyCreateWithData(
            publicKeyData as CFData,
            attributes as CFDictionary,
            &keyError
        ) else {
            if let error = keyError?.takeRetainedValue() { throw error }
            throw DeveloperDiagnosticsError.invalidPublicKey
        }

        var verificationError: Unmanaged<CFError>?
        let verified = SecKeyVerifySignature(
            publicKey,
            .ecdsaSignatureMessageX962SHA256,
            message as CFData,
            signature as CFData,
            &verificationError
        )
        guard verified else {
            if let error = verificationError?.takeRetainedValue() { throw error }
            throw DeveloperDiagnosticsError.signatureVerificationFailed
        }

        return "Device key self-test passed. Credential type: \(material.credentialType). The private key remained in the device Keychain/Secure Enclave."
    }

    static func indexSafeDeveloperItems() async throws {
        let attributes = CSSearchableItemAttributeSet(contentType: .text)
        attributes.title = "AuthPlatform device security"
        attributes.contentDescription = "Open AuthPlatform to review device enrollment, sign-in, and security diagnostics."
        attributes.keywords = ["AuthPlatform", "device security", "passkeys", "device binding"]

        let item = CSSearchableItem(
            uniqueIdentifier: "authplatform.developer.device-security",
            domainIdentifier: spotlightDomain,
            attributeSet: attributes
        )

        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            CSSearchableIndex.default().indexSearchableItems([item]) { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume()
                }
            }
        }
    }

    static func deleteSafeDeveloperItems() async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            CSSearchableIndex.default().deleteSearchableItems(
                withIdentifiers: ["authplatform.developer.device-security"],
                completionHandler: { error in
                    if let error {
                        continuation.resume(throwing: error)
                    } else {
                        continuation.resume()
                    }
                }
            )
        }
    }

    private static func decodeBase64URL(_ value: String) throws -> Data {
        var base64 = value
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = base64.count % 4
        if remainder != 0 {
            base64 += String(repeating: "=", count: 4 - remainder)
        }
        guard let data = Data(base64Encoded: base64) else {
            throw DeveloperDiagnosticsError.invalidBase64
        }
        return data
    }
}

private enum DeveloperDiagnosticsError: Error {
    case invalidBase64
    case invalidPublicKey
    case signatureVerificationFailed
}
