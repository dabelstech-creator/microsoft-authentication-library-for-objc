import AppIntents
import SwiftUI
import WidgetKit

private struct AuthPlatformWidgetEntry: TimelineEntry {
    let date: Date
}

private struct AuthPlatformWidgetProvider: TimelineProvider {
    func placeholder(in context: Context) -> AuthPlatformWidgetEntry {
        AuthPlatformWidgetEntry(date: .now)
    }

    func getSnapshot(in context: Context, completion: @escaping (AuthPlatformWidgetEntry) -> Void) {
        completion(AuthPlatformWidgetEntry(date: .now))
    }

    func getTimeline(in context: Context, completion: @escaping (Timeline<AuthPlatformWidgetEntry>) -> Void) {
        let entry = AuthPlatformWidgetEntry(date: .now)
        completion(Timeline(entries: [entry], policy: .after(.now.addingTimeInterval(60 * 60))))
    }
}

private struct AuthPlatformWidgetView: View {
    let entry: AuthPlatformWidgetEntry

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            Image(systemName: "lock.shield.fill")
                .font(.title2)
                .foregroundStyle(.tint)
            Text("AuthPlatform")
                .font(.headline)
            Text("Review device security")
                .font(.caption)
                .foregroundStyle(.secondary)
            Spacer(minLength: 0)
            Button(intent: OpenAuthPlatformSecurityIntent()) {
                Label("Open", systemImage: "arrow.up.right")
                    .font(.caption.weight(.semibold))
            }
        }
        .padding()
    }
}

@main
struct AuthPlatformWidget: Widget {
    private let kind = "AuthPlatformDeviceSecurityWidget"

    var body: some WidgetConfiguration {
        StaticConfiguration(kind: kind, provider: AuthPlatformWidgetProvider()) { entry in
            AuthPlatformWidgetView(entry: entry)
        }
        .configurationDisplayName("AuthPlatform Security")
        .description("A quick link to device enrollment and security checks.")
        .supportedFamilies([.systemSmall, .systemMedium])
    }
}
