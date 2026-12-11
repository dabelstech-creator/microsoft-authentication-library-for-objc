# AuthPlatform for macOS

Native macOS companion for the AuthPlatform identity and password-management platform.

## Architecture

- Native SwiftUI NavigationSplitView with Overview, Password Vault, Security, and Settings.
- Existing Vapor API for email/password sign-in, profile retrieval, refresh-token rotation, and server-side logout.
- Refresh tokens are stored in the macOS Keychain; access tokens remain in process memory.
- Password entries are stored as device-only Keychain generic-password items protected by Keychain user-presence access control.
- LocalAuthentication requests Touch ID, Mac password, or another supported device-owner policy before vault retrieval.
- AppKit is limited to clipboard integration; navigation and views remain SwiftUI.

## Build and run

Requirements: macOS 14+, Xcode command-line tools, and Swift 6.2+.

From the repository root:

    cd AuthPlatform/macOS
    swift test
    ./script/build_and_run.sh

The root script builds this SwiftPM GUI target, stages a real AuthPlatform.app bundle under AuthPlatform/macOS/dist, and launches it. The app uses https://auth.moredesa.com by default; change the API URL in Settings for local development. Only HTTPS is accepted for remote hosts.

## Current scope and security boundaries

- Email/password authentication uses POST /v1/auth/login.
- Session restoration rotates the refresh token through POST /v1/auth/refresh; logout calls POST /v1/auth/logout and clears the local session regardless of server availability.
- The authenticated account profile is read from GET /v1/users/me.
- Password vault entries are local to this Mac. They are not written to UserDefaults, files, logs, or the server.
- Cloud sync, Dropbox OAuth, passkey enrollment, Microsoft/OpenAI OIDC, and iOS/macOS shared-Keychain access are not enabled in this initial target. Do not imply that local vault records are synced across devices.
- The iOS app and Vapor server are not modified by this target.
- No production service, database, secret, or deployment configuration is changed.

## Validation

Run swift test and ./script/build_and_run.sh --verify on a Mac. A GitHub Actions macOS runner validates compilation and unit tests; Touch ID and Keychain authorization still need local Mac testing.

Never log passwords, refresh tokens, access tokens, or credential payloads.
