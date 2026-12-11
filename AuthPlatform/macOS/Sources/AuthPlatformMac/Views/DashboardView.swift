import SwiftUI

struct DashboardView: View {
    @Environment(AuthPlatformModel.self) private var model
    var body: some View {
        ScrollView {
            VStack(alignment: .leading, spacing: 26) {
                VStack(alignment: .leading, spacing: 6) {
                    Text("Good to see you").font(.largeTitle.weight(.semibold))
                    Text(model.profile?.email ?? "Your secure workspace").font(.title3).foregroundStyle(.secondary)
                }
                HStack(spacing: 14) {
                    summaryCard(title: "Account", value: model.profile?.emailVerified == true ? "Verified" : "Active",
                                detail: "AuthPlatform identity", symbol: "person.crop.circle.badge.checkmark")
                    summaryCard(title: "Password vault", value: model.vaultUnlocked ? "\(model.credentials.count) items" : "Locked",
                                detail: model.vaultUnlocked ? "Available on this Mac" : "Unlock with device authentication", symbol: "key.horizontal")
                    summaryCard(title: "Session", value: "Protected", detail: "Refresh token in Keychain", symbol: "lock.shield")
                }
                VStack(alignment: .leading, spacing: 14) {
                    Text("Your workspace").font(.title2.weight(.semibold))
                    actionRow(title: "Open Password Vault", subtitle: "Access passwords protected in this Mac's Keychain.",
                              symbol: "key.horizontal") { model.selectedSection = .vault }
                    actionRow(title: "Review Security", subtitle: "Check account verification and local protection status.",
                              symbol: "shield.lefthalf.filled") { model.selectedSection = .security }
                }
            }.padding(30).frame(maxWidth: 1100, alignment: .leading)
        }.navigationTitle("Overview")
    }
    private func summaryCard(title: String, value: String, detail: String, symbol: String) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Image(systemName: symbol).font(.title2).foregroundStyle(.tint)
            Text(title).font(.subheadline).foregroundStyle(.secondary)
            Text(value).font(.title2.weight(.semibold)).lineLimit(1).minimumScaleFactor(0.8)
            Text(detail).font(.caption).foregroundStyle(.secondary).lineLimit(2)
        }
        .padding(18).frame(maxWidth: .infinity, minHeight: 150, alignment: .leading)
        .background(.regularMaterial, in: RoundedRectangle(cornerRadius: 16))
        .overlay { RoundedRectangle(cornerRadius: 16).strokeBorder(.quaternary) }
    }
    private func actionRow(title: String, subtitle: String, symbol: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            HStack(spacing: 14) {
                Image(systemName: symbol).font(.title2).frame(width: 42, height: 42)
                    .background(.quaternary, in: RoundedRectangle(cornerRadius: 11))
                VStack(alignment: .leading, spacing: 4) {
                    Text(title).font(.headline)
                    Text(subtitle).font(.subheadline).foregroundStyle(.secondary)
                }
                Spacer()
                Image(systemName: "chevron.right").foregroundStyle(.tertiary)
            }.padding(14).contentShape(Rectangle())
        }.buttonStyle(.plain).background(.regularMaterial, in: RoundedRectangle(cornerRadius: 14))
            .overlay { RoundedRectangle(cornerRadius: 14).strokeBorder(.quaternary) }
    }
}
