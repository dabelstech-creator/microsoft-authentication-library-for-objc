import Foundation
import Observation
import AppKit

enum AppSection: String, CaseIterable, Identifiable {
    case overview = "Overview"
    case vault = "Password Vault"
    case security = "Security"
    case settings = "Settings"
    var id: String { rawValue }
    var symbol: String {
        switch self {
        case .overview: "square.grid.2x2"
        case .vault: "key.horizontal"
        case .security: "shield.lefthalf.filled"
        case .settings: "gearshape"
        }
    }
}

@MainActor
@Observable
final class AuthPlatformModel {
    var apiBaseURL = UserDefaults.standard.string(forKey: "authplatform.apiBaseURL") ?? "https://auth.moredesa.com"
    var email = ""
    var password = ""
    var profile: UserProfile?
    var isBusy = false
    var statusMessage = "Sign in to your AuthPlatform account."
    var statusIsError = false
    var selectedSection: AppSection = .overview
    var vaultUnlocked = false
    var credentials: [VaultCredential] = []
    private var accessToken: String?
    var isAuthenticated: Bool { profile != nil && accessToken != nil }

    func signIn() async {
        guard !isBusy else { return }
        isBusy = true
        defer { isBusy = false }
        do {
            let client = try makeClient()
            let result = try await client.login(email: email.trimmingCharacters(in: .whitespacesAndNewlines), password: password)
            try SessionVault.save(refreshToken: result.refreshToken)
            accessToken = result.accessToken
            password = ""
            profile = try await client.profile(accessToken: result.accessToken)
            statusMessage = "Signed in. Your session is protected by the macOS Keychain."
            statusIsError = false
            AuthPlatformLog.auth.info("Account sign-in succeeded")
        } catch {
            accessToken = nil; profile = nil
            statusMessage = error.localizedDescription; statusIsError = true
            AuthPlatformLog.auth.error("Account sign-in failed: \(error.localizedDescription, privacy: .public)")
        }
    }
    func restoreSession() async {
        guard !isAuthenticated else { return }
        do {
            guard let token = try SessionVault.refreshToken() else { return }
            let client = try makeClient()
            let result = try await client.refresh(refreshToken: token)
            try SessionVault.save(refreshToken: result.refreshToken)
            accessToken = result.accessToken
            profile = try await client.profile(accessToken: result.accessToken)
            statusMessage = "Your previous session was restored."; statusIsError = false
        } catch {
            accessToken = nil; profile = nil; try? SessionVault.delete()
            statusMessage = "Your saved session expired. Sign in again."; statusIsError = true
            AuthPlatformLog.auth.error("Session restoration failed: \(error.localizedDescription, privacy: .public)")
        }
    }
    func signOut() async {
        let token = try? SessionVault.refreshToken()
        do { if let token { try await makeClient().logout(refreshToken: token) } }
        catch {
            statusMessage = "Server sign-out could not be confirmed. The local session was still cleared."
            statusIsError = true
        }
        try? SessionVault.delete()
        accessToken = nil; profile = nil; password = ""; lockVault()
        if !statusIsError { statusMessage = "You have been signed out." }
        AuthPlatformLog.auth.info("Local account session cleared")
    }
    func unlockVault() async {
        guard isAuthenticated else { statusMessage = "Sign in before opening the password vault."; statusIsError = true; return }
        do {
            credentials = try await CredentialVault.unlockAndLoad()
            vaultUnlocked = true
            statusMessage = credentials.isEmpty ? "Vault unlocked. Add your first password." : "Vault unlocked."
            statusIsError = false
            AuthPlatformLog.vault.info("Vault unlocked; \(self.credentials.count, privacy: .public) records loaded")
        } catch {
            lockVault(); statusMessage = error.localizedDescription; statusIsError = true
            AuthPlatformLog.vault.error("Vault unlock failed: \(error.localizedDescription, privacy: .public)")
        }
    }
    func lockVault() { credentials.removeAll(); vaultUnlocked = false }
    func saveCredential(title: String, website: String, username: String, password: String) {
        guard vaultUnlocked else { return }
        do {
            let item = VaultCredential(title: title, website: website, username: username, password: password)
            try CredentialVault.save(item)
            credentials.append(item)
            credentials.sort { $0.title.localizedCaseInsensitiveCompare($1.title) == .orderedAscending }
            statusMessage = "Password saved to this Mac's protected Keychain."; statusIsError = false
        } catch { statusMessage = error.localizedDescription; statusIsError = true }
    }
    func deleteCredential(_ item: VaultCredential) {
        do {
            try CredentialVault.delete(item); credentials.removeAll { $0.id == item.id }
            statusMessage = "Password deleted."; statusIsError = false
        } catch { statusMessage = error.localizedDescription; statusIsError = true }
    }
    func copyPassword(for item: VaultCredential) {
        guard vaultUnlocked else { return }
        NSPasteboard.general.clearContents()
        NSPasteboard.general.setString(item.password, forType: .string)
        statusMessage = "Password copied. Clear the clipboard when you finish."; statusIsError = false
    }
    func updateAPIBaseURL(_ value: String) {
        do {
            let url = try APIEndpointValidator.validate(value)
            apiBaseURL = url.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/"))
            UserDefaults.standard.set(apiBaseURL, forKey: "authplatform.apiBaseURL")
            statusMessage = "API endpoint saved for this Mac."; statusIsError = false
        } catch { statusMessage = error.localizedDescription; statusIsError = true }
    }
    private func makeClient() throws -> APIClient { APIClient(baseURL: try APIEndpointValidator.validate(apiBaseURL)) }
}
