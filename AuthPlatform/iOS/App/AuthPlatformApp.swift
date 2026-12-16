import LocalAuthentication
import SwiftUI
import UniformTypeIdentifiers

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
    private enum JSONEncoder {
        static var prettyPrinted: Foundation.JSONEncoder {
            let encoder = Foundation.JSONEncoder()
            encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
            return encoder
        }
    }
    @State private var username = ""
    @State private var password = ""
    @State private var newPassword = ""
    @State private var verificationCode = ""
    @State private var signedIn = false
    @State private var currentAccessToken = ""
    @State private var workosSignedIn = false
    @State private var status = "Sign in to your AuthPlatform account."
    @State private var isBusy = false
    @State private var recoveryCode = ""
    @State private var recoveryPackageJSON = ""
    @State private var recoveryCodeInput = ""
    @State private var showRecoveryImporter = false
    @State private var showRecoveryExporter = false
    @AppStorage("authplatform.vaultRecoveryAcknowledged") private var recoveryAcknowledged = false

    private var savedCredentials: [StoredPasswordCredential] {
        (try? SharedCredentialVault.allCredentials()) ?? []
    }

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

                Section("WorkOS AuthKit") {
                    Button {
                        Task { await signInWithWorkOS() }
                    } label: {
                        if isBusy { ProgressView() } else { Text("Continue with WorkOS") }
                    }
                    .disabled(isBusy || workosSignedIn)
                    if workosSignedIn {
                        Text("WorkOS sign-in is active and exchanged for an AuthPlatform session.")
                            .font(.footnote)
                    }
                }

                if signedIn {
                    Section("Account session") {
                        Button("Sign out of AuthPlatform", role: .destructive) {
                            Task { await signOut() }
                        }
                        .disabled(isBusy)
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
                    Section("Apple Password AutoFill") {
                        Text("Your server login succeeded. Saving the password below is optional and requires your explicit action.")
                            .font(.footnote)
                        Button("Save this sign-in to this iPhone") {
                            saveCredential()
                        }
                        .disabled(isBusy)
                    }
                }

                if signedIn {
                    Section("Manage saved credentials") {
                        if savedCredentials.isEmpty {
                            Text("No credentials are saved on this iPhone.")
                                .font(.footnote)
                        } else {
                            ForEach(savedCredentials) { credential in
                                HStack {
                                    VStack(alignment: .leading) {
                                        Text(credential.username)
                                        Text(credential.service)
                                            .font(.caption)
                                            .foregroundStyle(.secondary)
                                    }
                                    Spacer()
                                    Button("Delete", role: .destructive) {
                                        Task { await deleteSavedCredential(credential) }
                                    }
                                    .disabled(isBusy)
                                }
                            }
                        }
                    }
                }

                if signedIn {
                    Section("Encrypted cloud vault") {
                        if VaultCryptography.hasVaultKey() {
                            Label("Vault encryption key is available in this iPhone's Keychain", systemImage: "lock.shield")
                                .font(.footnote)
                            Button("Synchronize encrypted vault") {
                                Task { await synchronizeEncryptedVault() }
                            }
                            .disabled(isBusy || currentAccessToken.isEmpty || !recoveryAcknowledged)
                        } else {
                            Text("Create a vault key before enabling encrypted cloud synchronization. The server will receive ciphertext only.")
                                .font(.footnote)
                            Button("Create encrypted vault and recovery code") {
                                createEncryptedVault()
                            }
                            .disabled(isBusy)
                        }

                        if !recoveryCode.isEmpty {
                            Text("Save this recovery code offline. It is shown only during this setup session.")
                                .font(.footnote)
                                .foregroundStyle(.orange)
                            Text(recoveryCode)
                                .font(.system(.footnote, design: .monospaced))
                                .textSelection(.enabled)
                            if !recoveryPackageJSON.isEmpty {
                                Button {
                                    showRecoveryExporter = true
                                } label: {
                                    Label("Export recovery package as JSON", systemImage: "square.and.arrow.up")
                                }
                            }
                        }
                        if !recoveryAcknowledged {
                            Toggle("I have securely stored the recovery code and JSON recovery package", isOn: $recoveryAcknowledged)
                        }
                    }

                    Section("Restore vault on this iPhone") {
                        SecureField("Recovery code", text: $recoveryCodeInput)
                            .textInputAutocapitalization(.never)
                            .autocorrectionDisabled()
                        Button("Choose recovery package") {
                            showRecoveryImporter = true
                        }
                        .disabled(isBusy || recoveryCodeInput.isEmpty || VaultCryptography.hasVaultKey())
 