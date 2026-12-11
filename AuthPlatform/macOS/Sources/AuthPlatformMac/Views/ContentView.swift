import SwiftUI

struct ContentView: View {
    @Environment(AuthPlatformModel.self) private var model
    var body: some View {
        Group {
            if model.isAuthenticated { authenticatedLayout } else { SignInView() }
        }
        .safeAreaInset(edge: .bottom, spacing: 0) {
            HStack(spacing: 8) {
                Image(systemName: model.statusIsError ? "exclamationmark.circle" : "checkmark.circle")
                    .foregroundStyle(model.statusIsError ? .red : .secondary)
                Text(model.statusMessage).font(.footnote).foregroundStyle(.secondary).lineLimit(1)
                Spacer()
            }
            .padding(.horizontal, 18).padding(.vertical, 10).background(.bar)
        }
    }
    private var authenticatedLayout: some View {
        NavigationSplitView {
            List(selection: Binding<AppSection?>(
                get: { model.selectedSection },
                set: { if let value = $0 { model.selectedSection = value } }
            )) {
                Section("WORKSPACE") {
                    ForEach([AppSection.overview, .vault, .security], id: \.self) { section in
                        Label(section.rawValue, systemImage: section.symbol).tag(section)
                    }
                }
                Section("PREFERENCES") {
                    Label(AppSection.settings.rawValue, systemImage: AppSection.settings.symbol).tag(AppSection.settings)
                    Button { Task { await model.signOut() } } label: {
                        Label("Sign Out", systemImage: "rectangle.portrait.and.arrow.right")
                    }.buttonStyle(.plain)
                }
            }
            .listStyle(.sidebar).navigationTitle("AuthPlatform")
            .safeAreaInset(edge: .bottom) {
                HStack(spacing: 10) {
                    Image(systemName: "person.crop.circle.fill").font(.title2).foregroundStyle(.secondary)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(model.profile?.email ?? "Account").font(.caption.weight(.semibold)).lineLimit(1)
                        Text("Personal workspace").font(.caption2).foregroundStyle(.secondary)
                    }
                    Spacer(minLength: 0)
                }.padding(14)
            }
        } detail: {
            Group {
                switch model.selectedSection {
                case .overview: DashboardView()
                case .vault: VaultView()
                case .security: SecurityView()
                case .settings: SettingsView()
                }
            }.frame(maxWidth: .infinity, maxHeight: .infinity)
        }
        .navigationSplitViewStyle(.balanced)
        .toolbar {
            ToolbarItem(placement: .automatic) {
                if model.vaultUnlocked {
                    Button("Lock Vault", systemImage: "lock.fill") { model.lockVault() }
                        .help("Lock and clear vault data from memory")
                }
            }
        }
    }
}
