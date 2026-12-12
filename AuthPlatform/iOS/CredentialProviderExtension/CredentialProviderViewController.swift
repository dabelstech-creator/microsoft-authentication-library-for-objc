import AuthenticationServices
import LocalAuthentication
import UIKit

/// Credential Provider extension. User presence is verified before any password
/// is read from the shared Keychain or returned to the requesting app.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        authenticateUserPresence { [weak self] success, error in
            guard let self else { return }
            guard success else {
                self.extensionContext.cancelRequest(withError: error ?? ASExtensionError(.userCanceled))
                return
            }

            let domains = serviceIdentifiers
                .filter { $0.type == .domain }
                .map(\.identifier)
            let candidateDomains = Set(domains.flatMap { domain in
                [domain] + ApplePasswordManagerResources.shared.relatedCredentialDomains(for: domain)
            })
            let matches = candidateDomains.sorted().flatMap { domain -> [StoredPasswordCredential] in
                (try? SharedCredentialVault.credentials(for: domain)) ?? []
            }
            guard !matches.isEmpty else {
                self.extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
                return
            }

            let picker = UIAlertController(title: "Choose a sign-in", message: nil, preferredStyle: .alert)
            for item in matches {
                picker.addAction(UIAlertAction(title: "\(item.username) · \(item.service)", style: .default) { [weak self] _ in
                    self?.provide(item)
                })
            }
            picker.addAction(UIAlertAction(title: "Cancel", style: .cancel) { [weak self] _ in
                self?.extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
            })
            self.present(picker, animated: true)
        }
    }

    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        authenticateUserPresence { [weak self] success, error in
            guard let self else { return }
            guard success else {
                self.extensionContext.cancelRequest(withError: error ?? ASExtensionError(.userCanceled))
                return
            }
            do {
                guard let item = try SharedCredentialVault.credential(
                    service: credentialIdentity.serviceIdentifier.identifier,
                    username: credentialIdentity.user
                ) else {
                    self.extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
                    return
                }
                self.provide(item)
            } catch {
                self.extensionContext.cancelRequest(withError: error)
            }
        }
    }

    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        // Passwords are never returned silently, even when iOS requests a non-UI fill.
        extensionContext.cancelRequest(withError: ASExtensionError(.userInteractionRequired))
    }

    private func authenticateUserPresence(completion: @escaping (Bool, Error?) -> Void) {
        let context = LAContext()
        context.localizedCancelTitle = "Cancel"
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Unlock a saved sign-in") { success, error in
            DispatchQueue.main.async {
                completion(success, error)
            }
        }
    }

    private func provide(_ item: StoredPasswordCredential) {
        let credential = ASPasswordCredential(user: item.username, password: item.password)
        extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
    }
}
