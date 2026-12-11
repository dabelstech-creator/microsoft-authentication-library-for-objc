import SwiftUI

struct SignInView: View {
    @Environment(AuthPlatformModel.self) private var model
    var body: some View {
        VStack(spacing: 0) {
            Spacer()
            VStack(spacing: 22) {
                Image(systemName: "lock.shield.fill").font(.system(size: 42, weight: .medium))
                    .symbolRenderingMode(.hierarchical).foregroundStyle(.tint)
                VStack(spacing: 8) {
                    Text("AuthPlatform").font(.largeTitle.weight(.semibold))
                    Text("One secure place for your digital identity.").font(.title3).foregroundStyle(.secondary)
                }.multilineTextAlignment(.center)
                VStack(alignment: .leading, spacing: 14) {
                    TextField("Email address", text: Binding(get: { model.email }, set: { model.email = $0 }))
                        .textContentType(.username).textFieldStyle(.roundedBorder)
                        .onSubmit { Task { await model.signIn() } }
                    SecureField("Password", text: Binding(get: { model.password }, set: { model.password = $0 }))
                        .textContentType(.password).textFieldStyle(.roundedBorder)
                        .onSubmit { Task { await model.signIn() } }
                    Button { Task { await model.signIn() } } label: {
                        HStack { if model.isBusy { ProgressView().controlSize(.small) }; Text(model.isBusy ? "Signing In…" : "Sign In Securely") }
                            .frame(maxWidth: .infinity)
                    }
                    .buttonStyle(.borderedProminent).controlSize(.large)
                    .disabled(model.isBusy || model.email.isEmpty || model.password.isEmpty)
                }.frame(width: 340)
                Text("Authentication uses your existing AuthPlatform API. The refresh session is stored in the macOS Keychain.")
                    .font(.footnote).foregroundStyle(.secondary).multilineTextAlignment(.center).frame(maxWidth: 360)
            }
            .padding(36).background(.regularMaterial, in: RoundedRectangle(cornerRadius: 22))
            .overlay { RoundedRectangle(cornerRadius: 22).strokeBorder(.quaternary, lineWidth: 1) }
            Spacer()
            Text("HTTPS only · Keychain-backed session").font(.caption).foregroundStyle(.tertiary).padding(.bottom, 24)
        }.padding(28).frame(maxWidth: .infinity, maxHeight: .infinity)
    }
}
