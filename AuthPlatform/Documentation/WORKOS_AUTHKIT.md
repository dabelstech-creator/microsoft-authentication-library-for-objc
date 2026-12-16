# WorkOS AuthKit integration

## Native iOS flow

The app uses the official WorkOS iOS Swift package and PublicClient for AuthKit authorization-code + PKCE in iOS/Authentication/WorkOSAuthKitService.swift.

1. In the WorkOS Dashboard, open Applications, select the application matching the configured Client ID, then open Redirects.
2. Register the exact native callback `authplatform://auth/callback` in the native app redirect configuration.
3. Confirm the Client ID in iOS/App/Info.plist matches the selected WorkOS application.
4. Build with Xcode 26+ and Swift 6.2+.
5. Invoke WorkOSAuthKitService().signIn() only from an explicit user action.

The service validates OAuth state and uses the original PKCE verifier for code exchange. It does not embed or accept a WorkOS API key. WorkOS's iOS SDK requires Xcode 26+ and Swift 6.2+.

## Browser callback configuration

The browser PWA uses a separate HTTPS callback. Set `WORKOS_WEB_REDIRECT_URI` to the exact HTTPS URI registered in the WorkOS application (for example, `https://authplatform-web.onrender.com/`). The API returns this public redirect URI from `/v1/auth/capabilities`, and the browser SDK uses it for the AuthKit authorization-code + PKCE flow. Never set this variable to the iOS custom URL scheme. The native app continues to use `AUTH_WORKOS_REDIRECT_URI=authplatform://auth/callback` in its own Info.plist.

## Vapor access-token verification and session exchange

POST /v1/auth/workos/exchange accepts a WorkOS access token in the Bearer Authorization header. The Vapor service:

- discovers the AuthKit issuer and JWKS URI from `https://api.workos.com/user_management/<client-id>/.well-known/openid-configuration`, then downloads the discovered HTTPS JWKS and verifies the JWT signature with JWTKit;
- checks the exact discovered/configured issuer, `client_id`, expiration, not-before and issued-at times, WorkOS user subject shape, and session ID;
- fetches the corresponding WorkOS user profile using the server-only WORKOS_API_KEY;
- requires the WorkOS profile email to be verified;
- maps an existing external identity only by the unique WorkOS issuer + subject pair;
- refuses automatic linking to an existing local account based only on an email match;\n- provides POST /v1/auth/workos/link, which requires the existing AuthPlatform bearer session plus a separately verified WorkOS bearer token and records an audit event;
- creates a new local identity for a previously unseen WorkOS user only if the verified email is not already in use;
- issues the existing AuthPlatform access and refresh tokens, so the mobile app stores only its own refresh token in Keychain.

The WorkOS access token is not an AuthPlatform bearer token. WorkOS refresh tokens are not accepted by the AuthPlatform refresh endpoint. The native app exchanges its WorkOS access token through this route before storing the AuthPlatform refresh token in Keychain.

## Server environment

Required server-side values:

- WORKOS_CLIENT_ID: public WorkOS application Client ID.
- WORKOS_API_KEY: secret WorkOS API key; use 1Password or the deployment platform's secret manager.
- WORKOS_WEB_REDIRECT_URI: exact HTTPS callback for the browser PWA; do not use the native custom URL scheme.
- WORKOS_ISSUER: optional exact issuer override for a documented alternate/legacy issuer mode. Normally leave unset; OIDC discovery supplies the issuer.
- WORKOS_JWKS_URL: optional JWKS URL override for a documented alternate/legacy issuer mode. Normally leave unset; OIDC discovery supplies the JWKS URI.

Never put WORKOS_API_KEY in the iOS app, GitHub source, a checked-in .env file, build settings, or client logs. Do not send it in chat.

## Remaining production work

This bridge is a first implementation and is not a production security certification. Before production:

- add signed-JWT positive and negative test vectors (wrong signature, issuer, expiry, not-before, subject, key rotation, malformed token);
- add PostgreSQL integration tests for first login, repeated login, concurrent first login, duplicate-email conflict, disabled user, and refresh-token replay;
- implement authenticated account unlinking and re-authentication controls, and add tests for the explicit link flow;
- integrate WorkOS refresh-token rotation and WorkOS session revocation/sign-out semantics;
- add bounded JWKS caching with safe key-rotation refresh and resilience policies;
- verify app bundle identifiers, keychain groups, entitlements, App Store signing, and the actual callback scheme;
- complete threat modeling, rate-limit/IP proxy review, observability, incident response, backups, and deployment rollback drills.

Do not mark the service production-ready until the listed controls are implemented and CI plus staging end-to-end tests pass.
