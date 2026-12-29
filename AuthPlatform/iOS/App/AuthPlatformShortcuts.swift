import AppIntents

struct AuthPlatformShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(
            intent: OpenAuthPlatformSecurityIntent(),
            phrases: ["Open device security in \(.applicationName)"],
            shortTitle: "Device Security",
            systemImageName: "lock.shield"
        )
    }
}
