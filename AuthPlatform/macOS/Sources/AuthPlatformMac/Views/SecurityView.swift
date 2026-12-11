import SwiftUI
struct SecurityView: View {
    @Environment(AuthPlatformModel.self) private var model
    var body: some View {
        Form {
            Section("AuthPlatform account") {
                LabeledContent("Email", value: model.profile?.email ?? "—")
                LabeledContent("Email verification", value: model.profile?.emailVerified == true ? "Verified" : "Not verified")
                LabeledContent("API transport", value: "HTTPS")
            }
            Section("This Mac") {
                LabeledContent("Session storage", value: "macOS Keychain")
                LabeledContent("Password vault", value: model.vaultUnlocked ? "Unlocked" : "Locked")
                LabeledContent("Credential protection", value: "Keychain user presence")
                Text("Vault records use device-only Keychain accessibility and user-presence access control. Vault data is cleared from app memory when the app becomes inactive or the vault is locked.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            Section("Sync and connected providers") {
                Label("Cloud vault sync is not enabled in this macOS target yet.", systemImage: "icloud.slash").foregroundStyle(.secondary)
                Text("Dropbox sync requires a reviewed OAuth flow and a server-supported sync API before it can be enabled.")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }.formStyle(.grouped).padding(18).navigationTitle("Security")
    }
}
