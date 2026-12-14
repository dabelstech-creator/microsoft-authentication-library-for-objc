import Foundation
import LocalAuthentication
import Security
import PlaygroundSupport

// AuthPlatform device smoke test for Swift Playgrounds on iPhone/iPad.
// This deliberately uses a disposable, Playground-local Keychain service.
// It does NOT claim to test the signed app's shared Keychain access group.

PlaygroundPage.current.needsIndefiniteExecution = true

private func report(_ name: String, _ passed: Bool, _ detail: String = "") {
    let status = passed ? "PASS" : "FAIL"
    print("[\(status)] \(name)\(detail.isEmpty ? "" : ": " + detail)")
}

private func runKeychainSmokeTest() {
    let service = "com.dabelstech.authplatform.playground-validation"
    let account = UUID().uuidString
    let expected = Data("authplatform-playground-probe".utf8)

    let addQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecAttrSynchronizable as String: false,
        kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
        kSecValueData as String: expected
    ]

    let addStatus = SecItemAdd(addQuery as CFDictionary, nil)
    guard addStatus == errSecSuccess else {
        report("Keychain add", false, "OSStatus \(addStatus)")
        PlaygroundPage.current.finishExecution()
        return
    }
    report("Keychain add", true)

    let readQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecAttrSynchronizable as String: false,
        kSecReturnData as String: true,
        kSecMatchLimit as String: kSecMatchLimitOne
    ]

    var result: CFTypeRef?
    let readStatus = SecItemCopyMatching(readQuery as CFDictionary, &result)
    let readPassed = readStatus == errSecSuccess && (result as? Data) == expected
    report("Keychain read-back", readPassed, "OSStatus \(readStatus)")

    let deleteQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecAttrSynchronizable as String: false
    ]
    let deleteStatus = SecItemDelete(deleteQuery as CFDictionary)
    report(
        "Keychain cleanup",
        deleteStatus == errSecSuccess || deleteStatus == errSecItemNotFound,
        "OSStatus \(deleteStatus)"
    )

    report(
        "Host/extension shared access group",
        false,
        "NOT TESTED: Swift Playgrounds does not carry AuthPlatform's signed Keychain Sharing entitlement"
    )
    print("DEVICE CHECK COMPLETE — Playground-local smoke test only; do not treat this as app/extension sign-off.")
    PlaygroundPage.current.finishExecution()
}

let context = LAContext()
context.localizedCancelTitle = "Cancel"

var policyError: NSError?
guard context.canEvaluatePolicy(.deviceOwnerAuthentication, error: &policyError) else {
    report("Device-owner authentication availability", false, policyError?.localizedDescription ?? "Unavailable")
    print("Enable a device passcode and retry on a physical iPhone/iPad.")
    PlaygroundPage.current.finishExecution()
    fatalError("Device-owner authentication is unavailable")
}

print("AuthPlatform iOS device smoke test")
print("Authenticate with Face ID, Touch ID, or device passcode when prompted.")

context.evaluatePolicy(
    .deviceOwnerAuthentication,
    localizedReason: "Verify device-owner authentication for the AuthPlatform credential flow"
) { success, error in
    DispatchQueue.main.async {
        report("Device-owner authentication", success, error?.localizedDescription ?? "")
        guard success else {
            print("STOP: no Keychain probe was attempted because authentication did not succeed.")
            PlaygroundPage.current.finishExecution()
            return
        }
        runKeychainSmokeTest()
    }
}
