import AuthenticationServices
import LocalAuthentication
import UIKit

/// Add this source to a separate iOS Credential Provider Extension target.
/// The containing app and extension must share a Keychain access group.
final class CredentialProviderViewController: ASCredentialProviderViewController {
    private var activeAuthenticationContext: LAContext?

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        let domains = serviceIdentifiers
            .filter { $0.type == .domain }
            .map(\.identifier)
        let candidateDomains = Set(domains.flatMap { domain in
            [domain] + ApplePasswordManagerResources.shared.relatedCredentialDomains(for: domain)
        })

        // Do not query Keychain until the user has authenticated.
        authenticateUser { [weak self] success, error in
            DispatchQueue.main.async {
                guard let self else { return }
                guard success else {
                    self.extensionContext.cancelRequest(
                        withError: error ?? ASExtensionError(.userCanceled)
                    )
                    return
                }

                do {
                    let matches = try candidateDomains.sorted().flatMap {
                        try SharedCredentialVault.credentials(for: $0)
                    }
                    guard !matches.isEmpty else {
                        self.extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
                        return
                    }
                    self.presentCredentialPicker(matches)
                } catch {
                    self.extensionContext.cancelRequest(withError: error)
                }
            }
        }
    }

    override func prepareInterfaceToProvideCredential(for credentialIdentity: ASPasswordCredentialIdentity) {
        // Authenticate before reading even the selected password from Keychain.
        authenticateUser { [weak self] success, error in
            DispatchQueue.main.async {
                guard let self else { return }
                guard success else {
                    self.extensionContext.cancelRequest(
                        withError: error ?? ASExtensionError(.userCanceled)
                    )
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
                    self.completeRequest(with: item)
                } catch {
                    self.extensionContext.cancelRequest(withError: error)
                }
            }
        }
    }

    override func provideCredentialWithoutUserInteraction(for credentialIdentity: ASPasswordCredentialIdentity) {
        // Never release a password without an explicit user-presence check.
        extensionContext.cancelRequest(withError: ASExtensionError(.userInteractionRequired))
    }

    private func authenticateUser(completion: @escaping (Bool, Error?) -> Void) {
        let context = LAContext()
        context.localizedCancelTitle = "Cancel"
        activeAuthenticationContext = context
        context.evaluatePolicy(
            .deviceOwnerAuthentication,
            localizedReason: "Unlock a saved sign-in"
        ) { [weak self] success, error in
            DispatchQueue.main.async {
                self?.activeAuthenticationContext = nil
                completion(success, error)
            }
        }
    }

    private func presentCredentialPicker(_ credentials: [StoredPasswordCredential]) {
        let picker = UIAlertController(title: "Choose a sign-in", message: nil, preferredStyle: .alert)
        for item in credentials {
            picker.addAction(UIAlertAction(title: "\(item.username) · \(item.service)", style: .default) { [weak self] _ in
                self?.completeRequest(with: item)
            })
        }
        picker.addAction(UIAlertAction(title: "Cancel", style: .cancel) { [weak self] _ in
            self?.extensionContext.cancelRequest(withError: ASExtensionError(.userCanceled))
        })
        present(picker, animated: true)
    }

    private func completeRequest(with item: StoredPasswordCredential) {
        let credential = ASPasswordCredential(user: item.username, password: item.password)
        extensionContext.completeRequest(withSelectedCredential: credential, completionHandler: nil)
    }
}
