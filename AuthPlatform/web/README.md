# AuthPlatform iPhone Web App (PWA)

This is an installable development client for iPhone Safari. It does not require Xcode, a Mac, Apple signing, TestFlight, or paid Apple Developer enrollment.

## Implemented UI and flows

- Responsive sign-in and account-registration screens.
- Forgot-password request, password-reset form, and email-verification form.
- Safari WebAuthn passkey sign-in and authenticated passkey enrollment.
- WorkOS AuthKit browser sign-in using the official `@workos-inc/authkit-js` SDK, authorization-code + PKCE, a public client ID returned by the API capabilities endpoint, and server-side access-token verification/exchange.
- Authenticated profile retrieval, access-token refresh with refresh-token rotation, and server-side logout/revocation.
- AuthPlatform access and refresh tokens remain in JavaScript memory only. They are not written to localStorage, IndexedDB, or the service-worker cache. Reloading/closing the page clears the AuthPlatform session. WorkOS AuthKit manages its own PKCE verifier and session using the official SDK's browser storage/cookie behavior; the WorkOS API key never reaches the browser.
- Service worker caches only static application-shell assets. API requests are never cached or intercepted.
- API origin defaults to `https://authplatform-api.onrender.com` and can be changed in Connection settings for development.

## Publish with GitHub Pages

1. Open repository **Settings → Pages**.
2. Under Build and deployment, select **GitHub Actions** as the source.
3. Review and merge this branch into the intended deployment branch. The separate workflow `.github/workflows/authplatform-web-pwa.yml` publishes `AuthPlatform/web`.
4. The expected URL is `https://dabelstech-creator.github.io/microsoft-authentication-library-for-objc/`.

The Pages workflow is separate from `.github/workflows/authplatform-ios.yml`; it does not replace or modify the iOS simulator build.

## Backend environment configuration

After deploying the reviewed backend changes to a test/staging API, configure:

```text
AUTH_WEB_ORIGIN=https://dabelstech-creator.github.io
AUTH_WEB_APP_URL=https://dabelstech-creator.github.io/microsoft-authentication-library-for-objc/
AUTH_PUBLIC_URL=https://YOUR_AUTHPLATFORM_API_HOST
WEBAUTHN_RP_ID=dabelstech-creator.github.io
WEBAUTHN_RP_NAME=Moredesa AuthPlatform
WEBAUTHN_ORIGIN=https://dabelstech-creator.github.io
```

- `AUTH_WEB_ORIGIN` is the exact browser origin for CORS; do not include the repository path.
- `AUTH_WEB_APP_URL` is the full HTTPS PWA URL including its repository path. The API's email-action redirect routes preserve this path and append a one-time token query.
- `AUTH_PUBLIC_URL` remains the API host. Email verification and password-reset emails first reach the API's `/verify-email` or `/reset-password` redirect routes.
- `WEBAUTHN_RP_ID` must be the PWA host or a valid registrable parent domain. `WEBAUTHN_ORIGIN` must exactly match the browser origin.
- A custom domain is preferable for a long-lived passkey relying-party ID. Changing the RP ID later can make existing passkeys unavailable to the new origin.

The Vapor CORS middleware is opt-in and allows only the configured exact HTTPS origin, GET/POST/OPTIONS/DELETE, and the required request headers. Credentialed CORS and wildcard origins are disabled. No production environment values are changed by this PR.

For WorkOS browser sign-in, register the exact deployed PWA origin as an allowed Redirect URI and Sign-out URI in the WorkOS application. The API must have both `WORKOS_CLIENT_ID` and the server-only `WORKOS_API_KEY` configured. The public client ID is returned by `/v1/auth/capabilities`; the API key is never returned. The current production API has not yet advertised WorkOS in its capabilities response, so this branch's WorkOS button will remain hidden until the reviewed backend deployment and server-side WorkOS configuration are active.

## iPhone installation

1. Open the published HTTPS URL in Safari.
2. Tap **Share → Add to Home Screen**.
3. Enable **Open as Web App** if offered, then tap **Add**.
4. Launch AuthPlatform from the Home Screen.

## Current scope and validation

This PWA implements email/password, account recovery, email verification, WebAuthn passkey enrollment/sign-in, Microsoft/OpenAI OIDC browser sign-in, WorkOS AuthKit browser sign-in (when configured), profile refresh, refresh-token rotation, and server-side logout. Device binding is available in the browser through a separate non-extractable WebCrypto key and fresh passkey step-up. Native Keychain and Credential Provider management remain iOS-only; the browser uses Safari Password AutoFill and passkeys instead. Password-vault CRUD and cross-device credential synchronization still require a reviewed server-side vault API and are not represented as completed by this authentication client.

Passkeys require HTTPS, a correctly configured relying-party ID and origin, and a supported Safari/iOS version. Test enrollment and sign-in on a physical iPhone with the intended iCloud Keychain/passkey settings. A successful simulator build does not validate WebAuthn or iCloud Keychain behavior.

Never enter production credentials into an unverified development deployment.


## Preview deployment

The review preview is hosted at `https://authplatform-safari-preview.onrender.com` from the owned repository's Safari feature branch. It is manually deployed with auto-deploy disabled; production API CORS and WorkOS provider configuration are deliberately not changed by the preview deployment.
