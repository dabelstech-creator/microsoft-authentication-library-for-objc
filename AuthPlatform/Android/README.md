# AuthPlatform for Android

Native Android companion built with Kotlin and Jetpack Compose.

## Current vertical slice

- Native Compose sign-in, registration, and password-reset request screens.
- Password sign-in through the existing Vapor endpoint: `POST /v1/auth/login`.
- Authenticated profile retrieval through `GET /v1/users/me`.
- Server-side session logout through `POST /v1/auth/logout`, sending the refresh token in the JSON request body.
- Password-reset requests through `POST /v1/auth/password/forgot`; reset links are completed by the shared HTTPS web portal.
- Access token held in process memory only and used for authenticated profile requests.
- Refresh token encrypted with an AES-256/GCM key held by Android Keystore; ciphertext is stored in private app preferences. The rotating refresh token is persisted after login and refresh, and the app attempts session restoration on launch.
- HTTPS-only API requests, bounded connection timeouts, no redirects, and no cleartext traffic.
- No provider secrets or credentials are embedded in the client.

The configured API origin is currently `https://auth.moredesa.com` in the app Gradle configuration. Change it only through a reviewed environment/build configuration update when a different origin is required.

## Build

Requires JDK 17, Android SDK 35, and Gradle 8.9.

```sh
cd AuthPlatform/Android
gradle :app:testDebugUnitTest :app:assembleDebug
```

## Deliberate platform boundaries

Android Keystore is independent of the iOS Keychain and browser WebCrypto key stores. Credentials are not directly shared across those platform stores. The Android app currently implements the local email/password, registration, and password-reset-request vertical slice; Microsoft/OpenAI/WorkOS browser authorization, passkey ceremonies, device binding, profile and linked-provider management, and cross-device vault synchronization are not yet implemented in this Android target. Add each capability only against a verified server contract and platform-appropriate secure flow.

The Android target is a new companion; it does not replace or modify the existing iOS Credential Provider, Safari PWA, Vapor API, or upstream MSAL SDK.
