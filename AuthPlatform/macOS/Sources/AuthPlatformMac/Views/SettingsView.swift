import SwiftUI
struct SettingsView: View {
    @Environment(AuthPlatformModel.self) private var model
    @State private var endpointDraft = ""
    var body: some View {
        Form {
            Section("Connection") {
                TextField("AuthPlatform API URL", text: $endpointDraft).textFieldStyle(.roundedBorder)
                Text("HTTPS is required. HTTP is accepted only for localhost development.")
                    .font(.caption).foregroundStyle(.secondary)
                HStack {
                    Spacer()
                    Button("Save API URL") { model.updateAPIBaseURL(endpointDraft) }.buttonStyle(.borderedProminent)
                }
            }
            Section("About") {
                LabeledContent("Application", value: "AuthPlatform for macOS")
                LabeledContent("Minimum system", value: "macOS 14")
                LabeledContent("Architecture", value: "Native SwiftUI + existing Vapor API")
            }
        }.formStyle(.grouped).padding(22).navigationTitle("Settings")
            .onAppear { endpointDraft = model.apiBaseURL }
    }
}
