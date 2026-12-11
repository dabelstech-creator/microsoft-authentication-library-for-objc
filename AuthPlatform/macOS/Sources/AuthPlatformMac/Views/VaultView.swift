import SwiftUI

struct VaultView: View {
    @Environment(AuthPlatformModel.self) private var model
    @State private var searchText = ""
    @State private var showingAddSheet = false
    private var filtered: [VaultCredential] {
        guard !searchText.isEmpty else { return model.credentials }
        return model.credentials.filter {
            $0.title.localizedCaseInsensitiveContains(searchText) ||
            $0.website.localizedCaseInsensitiveContains(searchText) ||
            $0.username.localizedCaseInsensitiveContains(searchText)
        }
    }
    var body: some View {
        VStack(spacing: 0) {
            if !model.vaultUnlocked {
                ContentUnavailableView {
                    Label("Your vault is locked", systemImage: "lock.fill")
                } description: {
                    Text("Authenticate with Touch ID, your Mac password, or another supported device-owner method to access saved credentials.")
                } actions: {
                    Button("Unlock Vault") { Task { await model.unlockVault() } }.buttonStyle(.borderedProminent)
                }.frame(maxWidth: .infinity, maxHeight: .infinity)
            } else {
                HStack {
                    TextField("Search passwords", text: $searchText).textFieldStyle(.roundedBorder).frame(maxWidth: 320)
                    Spacer()
                    Button("Add Password", systemImage: "plus") { showingAddSheet = true }.buttonStyle(.borderedProminent)
                    Button("Lock", systemImage: "lock.fill") { model.lockVault() }
                }.padding(18)
                if filtered.isEmpty {
                    ContentUnavailableView(searchText.isEmpty ? "No passwords yet" : "No matches",
                        systemImage: searchText.isEmpty ? "key" : "magnifyingglass",
                        description: Text(searchText.isEmpty ? "Add a login to keep it protected in this Mac's Keychain." : "Try another website, title, or username."))
                        .frame(maxWidth: .infinity, maxHeight: .infinity)
                } else {
                    List {
                        ForEach(filtered) { item in
                            HStack(spacing: 12) {
                                Image(systemName: "globe").font(.title3).foregroundStyle(.secondary)
                                    .frame(width: 34, height: 34).background(.quaternary, in: RoundedRectangle(cornerRadius: 9))
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(item.title).font(.headline)
                                    Text("\(item.username) · \(item.website)").font(.caption).foregroundStyle(.secondary)
                                }
                                Spacer()
                                Button("Copy", systemImage: "doc.on.doc") { model.copyPassword(for: item) }
                                    .labelStyle(.iconOnly).help("Copy password")
                                Button(role: .destructive) { model.deleteCredential(item) } label: {
                                    Image(systemName: "trash")
                                }.labelStyle(.iconOnly).help("Delete password")
                            }.padding(.vertical, 5)
                            .contextMenu {
                                Button("Copy Password") { model.copyPassword(for: item) }
                                Button("Delete Password", role: .destructive) { model.deleteCredential(item) }
                            }
                        }
                    }.listStyle(.inset)
                }
            }
        }
        .navigationTitle("Password Vault")
        .sheet(isPresented: $showingAddSheet) { AddCredentialView().environment(model) }
    }
}

private struct AddCredentialView: View {
    @Environment(AuthPlatformModel.self) private var model
    @Environment(\.dismiss) private var dismiss
    @State private var title = ""
    @State private var website = ""
    @State private var username = ""
    @State private var password = ""
    var body: some View {
        VStack(alignment: .leading, spacing: 18) {
            Text("Save a password").font(.title2.weight(.semibold))
            Form {
                TextField("Name", text: $title, prompt: Text("Example: Work email"))
                TextField("Website domain", text: $website, prompt: Text("example.com"))
                TextField("Username or email", text: $username)
                SecureField("Password", text: $password)
            }
            HStack {
                Spacer()
                Button("Cancel") { dismiss() }.keyboardShortcut(.cancelAction)
                Button("Save to Keychain") {
                    model.saveCredential(title: title, website: website, username: username, password: password)
                    dismiss()
                }.buttonStyle(.borderedProminent).keyboardShortcut(.defaultAction)
                    .disabled(title.isEmpty || website.isEmpty || username.isEmpty || password.isEmpty)
            }
        }.padding(24).frame(width: 440, height: 340)
    }
}
