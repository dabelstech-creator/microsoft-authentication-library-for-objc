import LocalAuthentication
import SwiftUI
import UIKit
import WidgetKit

@main
struct AuthPlatformApp: App {
    var body: some Scene {
        WindowGroup {
            AuthenticationDemoView()
        }
    }
}

@MainActor
private struct AuthenticationDemoView: View {
    @State private var username = ""
    @State private var password = ""
    @State private var newPassword = ""
    @State private var verificationCode = ""
    @State private var signedIn = false
    @State private var currentAccessToken = ""
    @State private var currentUserID: UUID?
    @State private var registeredDevices: [DeviceSummaryResponse] = []
    @State private var renameTargetID: UUID?
    @State private var renameDisplayName = ""
    @State private var isRenameAlertPresented = false
    @State private var workosSignedIn = false
    @State private var deviceCodePrompt: EntraDeviceCodePrompt?
    @State private var deviceCodeTask: Task<Void, Never>?
    @State private var status = "Sign in to your AuthPlatform account."
    @State private var isBusy = false

    private var service: String {
        Bundle.main.object(forInfoDictionaryKey: "AUTH_CREDENTIAL_SERVICE") as? String ?? "auth.example.com"
    }

    var body: some View {
        NavigationStack {
            Form {
                Section("Sign in to AuthPlatform") {
                    TextField("Email address", text: $username)
                        .textContentType(.username)
                        .keyboardType(.emailAddress)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                    SecureField("Password", text: $password)
                        .textContentType(.password)
                    Button {
                        Task { await signIn() }
                    } label: {
                        if isBusy { ProgressView() } else { Text("Sign in securely") }
                    }
                    .disabled(isBusy || username.isEmpty || password.isEmpty)
                }

                Section("Microsoft Entra External ID") {
                    Button {
                        startMicrosoftDeviceCodeSignIn()
                    } label: {
                        if isBusy && deviceCodeTask != nil {
                            ProgressView()
                        } else {
                            Text("Continue with Microsoft (device code)")
                        }
                    }
                    .disabled(isBusy || signedIn)

                    if let prompt = deviceCodePrompt {
                        VStack(alignment: .leading, spacing: 10) {
                            Text("Enter this code")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Text(prompt.userCode)
                                .font(.system(size: 28, weight: .bold, design: .monospaced))
                                .textSelection(.enabled)
                                .accessibilityLabel("Microsoft sign-in code \(prompt.userCode)")
                            Button("Copy code") {
                                UIPasteboard.general.string = prompt.userCode
                                status = "Code copied. Complete Microsoft sign-in in the browser, then return to this app."
                            }
                            Link("Open Microsoft verification page", destination: prompt.verificationURL)
                            Text(prompt.message)
                                .font(.footnote)
                            Text("Expires at \(prompt.expiresAt.formatted(date: .omitted, time: .shortened))")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                            Button("Cancel Microsoft sign-in", role: .cancel) {
                                deviceCodeTask?.cancel()
                                deviceCodeTask = nil
                                deviceCodePrompt = nil
                                isBusy = false
                                status = "Microsoft sign-in cancelled."
                            }
                        }
                    }
                }

                Section("WorkOS AuthKit") {
                    Button {
                        Task { await signInWithWorkOS() }
                    } label: {
                        if isBusy { ProgressView() } else { Text("Continue with WorkOS") }
                    }
                    .disabled(isBusy || workosSignedIn)
                    if workosSignedIn {
                        Text("WorkOS authentication completed. The WorkOS-to-Vapor session bridge is not enabled yet.")
                            .font(.footnote)
                    }
                }

                if signedIn && !workosSignedIn {
                    Section("Link an existing WorkOS identity") {
                        Button("Link WorkOS to this account") {
                            Task { await linkWorkOS() }
                        }
                        .disabled(isBusy || currentAccessToken.isEmpty)
                    }
                }

                if signedIn {
                    Section("Device binding") {
                        Text("Register this iPhone's non-exportable P-256 signing key. The private key stays in Keychain/Secure Enclave.")
                            .font(.footnote)
                        Button("Enroll this iPhone") {
                            Task { await enrollThisDevice() }
                        }
                        .disabled(isBusy || currentAccessToken.isEmpty || currentUserID == nil)

                        ForEach(registeredDevices, id: \.id) { device in
                            VStack(alignment: .leading, spacing: 6) {
                                Text(device.displayName ?? "Registered device")
                                    .font(.headline)
                                Text("\(device.credentialType) · \(device.attestationLevel)")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Button("Rename device") {
                                    renameTargetID = device.id
                                    renameDisplayName = device.displayName ?? ""
                                    isRenameAlertPresented = true
                                }
                                .disabled(isBusy)
                                Button("Revoke device", role: .destructive) {
                                    Task { await revokeDevice(device.id) }
                                }
                                .disabled(isBusy)
                            }
                        }
                    }

                    Section("Apple Password AutoFill") {
                        Text("Your server login succeeded. Saving the password below is optional and requires your explicit action.")
                            .font(.footnote)
                        Button("Save this sign-in to this iPhone") {
                            saveCredential()
                        }
                        .disabled(isBusy)
                    }
                }

                Section("Unlock saved sign-in") {
                    Button("Unlock with Face ID / device passcode") {
                        Task { await unlockCredential() }
                    }
                    .disabled(isBusy || username.isEmpty)
                }

                Section("Password and verification fields") {
                    SecureField("New password", text: $newPassword)
                        .textContentType(.newPassword)
                    TextField("One-time code", text: $verificationCode)
                        .textContentType(.oneTimeCode)
                        .keyboardType(.numberPad)
                }

                #if DEBUG
                Section("Enrollment SSO readiness") {
                    Label("Not provisioned", systemImage: "exclamationmark.shield")
                        .foregroundStyle(.orange)
                    Text("Enrollment SSO requires Apple's enrollment-sso-capable entitlement and an MDM account-driven enrollment service. This app/backend does not claim Enrollment SSO support yet.")
                        .font(.footnote)
                    Link("Apple Enrollment SSO implementation requirements", destination: URL(string: "https://developer.apple.com/documentation/devicemanagement/implementing-the-enrollment-sso-flow")!)
                        .font(.footnote)
                }

                Section("Developer test console") {
                    Text("Development-only checks. These actions never send private keys, passwords, or access tokens to the server.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)

                    Button("Run device-key self-test") {
                        do {
                            status = try DeveloperDiagnostics.runDeviceKeySelfTest()
                        } catch {
                            status = "Device-key self-test failed: \(error.localizedDescription)"
                        }
                    }
                    .disabled(isBusy)

                    Button("Index safe AuthPlatform test item in Spotlight") {
                        Task {
                            do {
                                try await DeveloperDiagnostics.indexSafeDeveloperItems()
                                status = "Safe AuthPlatform developer item indexed. No account or credential data was indexed."
                            } catch {
                                status = "Spotlight indexing failed: \(error.localizedDescription)"
                            }
                        }
                    }

                    Button("Remove AuthPlatform test item from Spotlight", role: .destructive) {
                        Task {
                            do {
                                try await DeveloperDiagnostics.deleteSafeDeveloperItems()
                                status = "AuthPlatform developer test item removed from Spotlight."
                            } catch {
                                status = "Spotlight cleanup failed: \(error.localizedDescription)"
                            }
                        }
                    }
                }
                #endif

                Section("Status") {
                    Text(status)
                        .font(.footnote)
                        .textSelection(.enabled)
                }
            }
            .navigationTitle("AuthPlatform")
            .alert("Rename device", isPresented: $isRenameAlertPresented) {
                TextField("Device name", text: $renameDisplayName)
                    .textInputAutocapitalization(.words)
                Button("Cancel", role: .cancel) {
                    renameTargetID = nil
                    renameDisplayName = ""
                }
                Button("Save") {
                    guard let deviceID = renameTargetID else { return }
                    Task { await renameDevice(deviceID, displayName: renameDisplayName) }
                }
                .disabled(renameDisplayName.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty)
            } message: {
                Text("Choose a recognizable name for this registered device.")
            }
            .onChange(of: signedIn) { _, isSignedIn in
                if isSignedIn {
                    WidgetCenter.shared.reloadAllTimelines()
                    Task { await loadRegisteredDevices() }
                }
            }
        }
    }

    private func signIn() async {
        isBusy = true
        defer { isBusy = false }
        do {
            let api = try AuthPlatformAPI()
            let tokens = try await api.login(email: username, password: password)
            guard tokens.emailVerified else {
                status = "Verify your email before using this account."
                return
            }
            try AuthSessionVault.save(refreshToken: tokens.refreshToken)
            currentAccessToken = tokens.accessToken
            currentUserID = tokens.userID
            signedIn = true
            status = "Signed in. Your refresh token is stored in the shared Keychain."
        } catch {
            status = error.localizedDescription
        }
    }

    private func startMicrosoftDeviceCodeSignIn() {
        guard deviceCodeTask == nil else { return }
        isBusy = true
        status = "Requesting a Microsoft device sign-in code…"
        deviceCodePrompt = nil

        deviceCodeTask = Task {
            defer {
                isBusy = false
                deviceCodeTask = nil
            }
            do {
                let service = EntraDeviceCodeAuthService()
                let microsoftTokens = try await service.signIn { prompt in
                    deviceCodePrompt = prompt
                    status = "Enter the displayed code on Microsoft's verification page. Return here after authentication."
                }

                let api = try AuthPlatformAPI()
                let appSession = try await api.exchangeMicrosoft(
                    accessToken: microsoftTokens.accessToken,
                    idToken: microsoftTokens.idToken
                )
                guard appSession.emailVerified else {
                    status = "Your Microsoft identity must have a verified email address."
                    deviceCodePrompt = nil
                    return
                }

                try AuthSessionVault.save(refreshToken: appSession.refreshToken)
                currentAccessToken = appSession.accessToken
                currentUserID = appSession.userID
                signedIn = true
                deviceCodePrompt = nil
                status = "Microsoft sign-in completed. AuthPlatform session stored securely in Keychain."
            } catch is CancellationError {
                status = "Microsoft sign-in cancelled."
            } catch {
                status = error.localizedDescription
            }
        }
    }

    private func signInWithWorkOS() async {
        isBusy = true
        defer { isBusy = false }
        do {
            let workOS = try await WorkOSAuthKitService().signIn()
            let api = try AuthPlatformAPI()
            let appSession = try await api.exchangeWorkOS(accessToken: workOS.accessToken)
            guard appSession.emailVerified else {
                status = "Your WorkOS identity must have a verified email address."
                return
            }
            try AuthSessionVault.save(refreshToken: appSession.refreshToken)
            currentAccessToken = appSession.accessToken
            currentUserID = appSession.userID
            signedIn = true
            workosSignedIn = true
            status = "WorkOS sign-in completed and exchanged for a protected AuthPlatform session. Refresh token saved in Keychain."
        } catch {
            status = error.localizedDescription
        }
    }

    private func linkWorkOS() async {
        isBusy = true
        defer { isBusy = false }
        do {
            let workOS = try await WorkOSAuthKitService().signIn()
            let api = try AuthPlatformAPI()
            try await api.linkWorkOS(
                localAccessToken: currentAccessToken,
                workOSAccessToken: workOS.accessToken
            )
            workosSignedIn = true
            status = "WorkOS identity securely linked to your signed-in AuthPlatform account."
        } catch {
            status = error.localizedDescription
        }
    }

    private func loadRegisteredDevices() async {
        guard signedIn, !currentAccessToken.isEmpty else { return }
        do {
            registeredDevices = try await AuthPlatformAPI().listDevices(accessToken: currentAccessToken)
        } catch {
            status = "Could not load registered devices: \(error.localizedDescription)"
        }
    }

    private func enrollThisDevice() async {
        isBusy = true
        defer { isBusy = false }
        do {
            guard let userID = currentUserID else { throw AuthPlatformAPIError.invalidResponse }
            let api = try AuthPlatformAPI()
            let device = try await api.enrollDevice(
                accessToken: currentAccessToken,
                userID: userID,
                displayName: UIDevice.current.name
            )
            registeredDevices = try await api.listDevices(accessToken: currentAccessToken)
            WidgetCenter.shared.reloadAllTimelines()
            try? await OpenAuthPlatformSecurityIntent().donate()
            status = "This iPhone is enrolled. Key assurance: \(device.attestationLevel). Hardware backing is not asserted without attestation. A device-security shortcut suggestion was donated."
        } catch {
            status = "Device enrollment failed: \(error.localizedDescription)"
        }
    }

    private func renameDevice(_ id: UUID, displayName: String) async {
        let normalizedName = displayName.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !normalizedName.isEmpty, normalizedName.count <= 80 else {
            status = "Device names must contain 1 to 80 characters."
            return
        }
        isBusy = true
        defer {
            isBusy = false
            renameTargetID = nil
            renameDisplayName = ""
        }
        do {
            let api = try AuthPlatformAPI()
            _ = try await api.renameDevice(id: id, displayName: normalizedName, accessToken: currentAccessToken)
            registeredDevices = try await api.listDevices(accessToken: currentAccessToken)
            status = "Device name updated."
        } catch {
            status = "Device rename failed: \(error.localizedDescription)"
        }
    }

    private func revokeDevice(_ id: UUID) async {
        isBusy = true
        defer { isBusy = false }
        do {
            let api = try AuthPlatformAPI()
            try await api.revokeDevice(id: id, accessToken: currentAccessToken)
            registeredDevices = try await api.listDevices(accessToken: currentAccessToken)
            status = "Device revoked. Sessions bound to that credential have also been revoked."
        } catch {
            status = "Device revocation failed: \(error.localizedDescription)"
        }
    }

    private func saveCredential() {
        do {
            _ = try SharedCredentialVault.save(
                StoredPasswordCredential(service: service, username: username, password: password)
            )
            status = "Saved on this iPhone. The system AutoFill identity index is being refreshed."
        } catch {
            status = "Could not save this credential: \(error.localizedDescription)"
        }
    }

    private func unlockCredential() async {
        isBusy = true
        defer { isBusy = false }
        do {
            let context = LAContext()
            try await context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: "Unlock your saved AuthPlatform sign-in")
            guard let credential = try SharedCredentialVault.credential(service: service, username: username) else {
                status = "No saved credential was found for this email and domain."
                return
            }
            status = "Unlocked \(credential.username) for \(credential.service). The Credential Provider can now offer it to AutoFill."
        } catch {
            status = "Unlock failed: \(error.localizedDescription)"
        }
    }
}
