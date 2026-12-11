# AuthPlatform

A separate Swift/Vapor identity application alongside the upstream MSAL SDK. The application lives under AuthPlatform/ and does not alter MSAL SDK source files.

## Components

- Server/: Vapor API, PostgreSQL/Fluent persistence, password and session endpoints.
- iOS/: native iOS app and Credential Provider extension.
- macOS/: native SwiftUI companion for macOS 14+, with Keychain-backed sessions and a device-authenticated local password vault.
- Web/: Safari-compatible responsive portal.
- Documentation/SECURITY.md: security boundaries and deployment requirements.

See the macOS companion guide at macOS/README.md for setup, build, scope, and security boundaries.

## Local setup

1. Install Swift 6.2+ and PostgreSQL 15+.
2. Create a PostgreSQL database and set DATABASE_URL.
3. Configure the required email, WorkOS, and relying-party variables from Server/.env.example.
4. Set WORKOS_API_KEY only in your server secret store. Never commit it or include it in a native client.
5. Run migrations: cd Server && swift run App migrate --yes.
6. Start the API: swift run App.
7. Check GET /health.

## Native clients

The iOS and macOS apps are separate targets. They share the existing AuthPlatform API contract but keep platform-specific credential storage isolated. The macOS companion currently stores its local vault in the Mac Keychain; Dropbox and cross-device vault synchronization remain disabled until a server-backed OAuth/sync implementation is reviewed and tested.

Do not deploy placeholder URLs, client IDs, or secrets.
