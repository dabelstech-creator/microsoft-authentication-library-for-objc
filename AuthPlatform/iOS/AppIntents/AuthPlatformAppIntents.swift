import AppIntents

struct OpenAuthPlatformSecurityIntent: AppIntent {
    static let title: LocalizedStringResource = "Open AuthPlatform Security"
    static let description = IntentDescription("Open AuthPlatform to review device security and enrollment.")
    static let openAppWhenRun = true

    func perform() async throws -> some IntentResult {
        .result()
    }
}
