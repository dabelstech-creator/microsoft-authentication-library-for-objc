import SwiftUI
import OSLog

@main
struct AuthPlatformApp: App {
    @State private var model = AuthPlatformModel()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environment(model)
                .frame(minWidth: 980, minHeight: 680)
                .task { await model.restoreSession() }
                .onChange(of: scenePhase) { _, phase in
                    if phase != .active { model.lockVault() }
                }
        }
        .commands {
            CommandGroup(replacing: .newItem) {}
            CommandMenu("Vault") {
                Button("Lock Vault") { model.lockVault() }
                    .keyboardShortcut("L", modifiers: [.command, .shift])
                    .disabled(!model.vaultUnlocked)
            }
        }
        Settings {
            SettingsView()
                .environment(model)
                .frame(width: 560, height: 420)
        }
    }
}

enum AuthPlatformLog {
    static let app = Logger(subsystem: "com.moredesa.authplatform.macOS", category: "app")
    static let auth = Logger(subsystem: "com.moredesa.authplatform.macOS", category: "authentication")
    static let vault = Logger(subsystem: "com.moredesa.authplatform.macOS", category: "vault")
}
