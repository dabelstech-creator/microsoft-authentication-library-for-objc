# AuthPlatform Safari Web Conversion

## Objective
Make the browser application the primary user-facing AuthPlatform experience, optimized for iPhone Safari and installable as a Progressive Web App (PWA). Preserve the Swift/Vapor API and PostgreSQL identity store. Keep the native iOS app and Credential Provider source intact during migration; do not modify upstream MSAL SDK files.

## Working branch and safety boundary
- Base: `ci/iphone-cloud-xcode-setup-20261209`
- Work branch: `feature/authplatform-safari-web-conversion-20261210`
- No production database, Render service, secret, DNS, or provider configuration is changed by this work.
- Do not enable OneDrive or alter production auth settings as part of frontend conversion.
- All releases require review, CI, staging validation, and an explicit deployment decision.

## Existing browser functionality confirmed
| Capability | Current implementation | Status |
|---|---|---|
| Responsive sign-in | `AuthPlatform/web/index.html`, `app.css` | Existing; improve UX and test |
| Registration / password sign-in | `POST /v1/auth/register`, `/v1/auth/login` | Browser wired |
| Email verification / recovery | Verification and password endpoints | Browser wired |
| Microsoft / OpenAI OIDC | Server authorization-code + PKCE routes | Popup wired; Safari callback/state need device tests |
| WebAuthn passkeys | Registration and authentication ceremonies | Browser wired; physical iPhone test required |
| Profile | `GET /v1/users/me` | Browser wired |
| Refresh / logout | Refresh rotation and server-side revocation | Browser wired; currently memory-only token handling |
| PWA install shell | Manifest, service worker, GitHub Pages workflow | Existing; deployment-domain/RP configuration remains |

## Native and platform features requiring web equivalents
1. WorkOS AuthKit: native SDK is not a browser integration. Implement a server-owned OIDC/AuthKit flow with PKCE and callback allowlisting; never put a WorkOS API key or client secret in browser code.
2. Keychain/shared credential vault: browsers cannot access the iOS app's Keychain access group. Use WebAuthn/passkeys and Safari Password AutoFill semantics; do not claim direct Keychain sharing.
3. Credential Provider extension: remains an iOS extension. Keep it as an optional companion; expose account and credential-management web workflows only where supported by server APIs.
4. Device binding and session/device management: inventory the existing server data model and endpoints first. Add explicit authenticated API contracts before rendering management controls.
5. OneDrive / Microsoft Graph: use the existing delegated server integration only after routes, encryption, tenant isolation, refresh rotation, and tests are verified. Keep feature disabled until the security gate passes.
6. Other native-only capabilities: map each screen/service to an existing API or reviewed server contract before porting. UI must not simulate unavailable operations.

## Target architecture
- Safari-first responsive PWA hosted on the intended AuthPlatform HTTPS origin.
- Swift/Vapor remains authoritative for identity, password hashing, OIDC code exchange, WebAuthn verification, authorization, and persistence.
- PostgreSQL remains the identity/session source of truth.
- Prefer a same-origin web/API deployment with Secure, HttpOnly, SameSite cookies and CSRF protection for browser sessions. The present cross-origin GitHub Pages client uses bearer tokens in page memory and is transitional; never move tokens to localStorage, sessionStorage, IndexedDB, or service-worker caches.
- OIDC uses authorization code + PKCE, one-time state, nonce where applicable, strict redirect URI validation, and exact postMessage origin validation if popup handoff remains.
- CORS remains exact-origin only. No wildcard origins and no browser-held provider secrets.
- Service worker caches only static application-shell assets. Never cache API, identity, profile, or token responses.

## Execution phases and acceptance gates
### Phase 1 — Baseline and inventory
- [x] Confirm repository and working branch.
- [x] Confirm existing PWA assets, current auth routes, CORS policy, and native/web feature gaps.
- [ ] Complete file-by-file native screen/service mapping and API contract inventory.
- [ ] Resolve the distinct roles of `AuthPlatform/Web` (portal contract/resources) and `AuthPlatform/web` (PWA) without deleting either.

### Phase 2 — Browser foundation
- [x] Preserve a separate feature branch.
- [x] Add automated static smoke tests to the PWA workflow.
- [ ] Obtain a successful GitHub Actions run; device-binding changes are committed, but compilation and integration validation are not yet confirmed.
- [x] Fix signed-in session status visibility/accessibility.
- [ ] Add browser tests for registration, login, recovery, verification, OIDC callback, and passkey flows.

### Phase 3 — Account portal
- [ ] Build overview, profile, security, sessions, linked identity providers, and preferences screens only against verified API contracts.
- [x] Add device enrollment, proof verification, device listing/revocation, session association, replay protection, and audit events.\n- [ ] Add remaining server endpoints for profile changes, preferences, and broader account-management operations.
- [ ] Implement cookie-backed browser sessions before treating the portal as production-ready.

### Phase 4 — Integrations
- [ ] Browser WorkOS/AuthKit flow with server-side secrets.
- [ ] Microsoft and OpenAI OIDC physical Safari testing.
- [ ] OneDrive delegated Graph web workflows after security review; feature remains off until then.
- [ ] Define web-safe replacements for native-only device and credential-provider features.

### Phase 5 — Verification and release
- [ ] Node/static tests, Swift server tests, PostgreSQL integration tests, and browser E2E tests.
- [ ] Physical iPhone Safari tests for passkeys, OIDC redirects, installability, cookies, and session lifecycle.
- [ ] Verify production domain, CORS/origin, WebAuthn RP ID/origin, email action links, CSP/security headers, and monitoring in staging.
- [ ] Review and merge via PR only after all gates pass. Do not auto-deploy or change production configuration from this branch.

## Current known limitations
- The current PWA is an authentication client, not yet a complete account-management portal.
- Browser tokens are held in JavaScript memory and cleared on reload; the non-exportable P-256 device private key is stored in IndexedDB separately from tokens. This avoids persistent browser token storage but is not the desired final same-origin cookie architecture.\n- Device-bound sessions require signed API requests with a 60-second timestamp window and single-use nonce. Device enrollment is currently available after password, passkey, or OIDC sign-in; a separate step-up reauthentication gate before enrollment remains a hardening item.
- Current backend CORS allows only GET/POST/OPTIONS and disables credentialed CORS; cookie-session work needs a separately designed server deployment and CSRF policy.
- A simulator build cannot validate Safari WebAuthn, IndexedDB CryptoKey persistence, iCloud Keychain, OAuth cookies, or Universal Links.\n- Device key storage uses a non-extractable WebCrypto key in IndexedDB; this is browser-origin-bound but is not a claim of Secure Enclave hardware backing. The native iOS Keychain remains separate.
