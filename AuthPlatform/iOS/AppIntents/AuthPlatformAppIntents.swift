import AppIntents

struct OpenAuthPlatformSecurityIntent: AppIntent {
    static var title: LocalizedStringResource = "Open AuthPlatform Security"
    static var description = IntentDescription("Open AuthPlatform to review device security and enrollment.")
    static var openAppWhenRun = true

    func perform() async throws -> some IntentResult {
        .result()
    }
}
