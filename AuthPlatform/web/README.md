# AuthPlatform iPhone Web App (PWA)

This is a static, installable development client. It does not require Xcode, a Mac, Apple signing, TestFlight, or an Apple Developer Program membership.

## Features
- iPhone-sized responsive sign-in and account-registration UI.
- Uses the existing API routes: `GET /health`, `GET /v1/auth/capabilities`, `POST /v1/auth/login`, and `POST /v1/auth/register`.
- Registration tells the user to verify email before sign-in.
- Access and refresh tokens are held in JavaScript memory only. They are not written to localStorage, IndexedDB, cookies, or the service-worker cache. Reloading/closing the page clears them.
- Service worker caches only the static application shell. API requests are never cached or intercepted.
- API origin can be changed in Connection settings for development.

## Publish with GitHub Pages
1. In the repository, open **Settings → Pages**.
2. Under Build and deployment, select **GitHub Actions** as the source.
3. Merge this branch into the desired deployment branch after review. The workflow `.github/workflows/authplatform-web-pwa.yml` publishes `AuthPlatform/web`.
4. The project URL will be `https://dabelstech-creator.github.io/microsoft-authentication-library-for-objc/`.

The Pages workflow is separate from `.github/workflows/authplatform-ios.yml`; it does not modify or replace the simulator build.

## API CORS configuration
The current Vapor configuration did not register CORS middleware. A browser-hosted PWA cannot call the API cross-origin until the API is configured with an exact allowed origin.

Set these server environment variables after reviewing and deploying the backend changes. Do not change production until the staging/test deployment is ready:\n\n```text\nAUTH_WEB_ORIGIN=https://dabelstech-creator.github.io\nAUTH_WEB_APP_URL=https://dabelstech-creator.github.io/microsoft-authentication-library-for-objc/\nAUTH_PUBLIC_URL=https://YOUR_AUTHPLATFORM_API_HOST\nWEBAUTHN_RP_ID=dabelstech-creator.github.io\nWEBAUTHN_RP_NAME=Moredesa AuthPlatform\nWEBAUTHN_ORIGIN=https://dabelstech-creator.github.io\n```\n\n- `AUTH_WEB_ORIGIN` is the exact browser origin for CORS (origin only, no repository path).\n- `AUTH_WEB_APP_URL` is the HTTPS PWA URL including its GitHub Pages repository path; email-action redirects preserve this path and append a one-time token query.\n- `AUTH_PUBLIC_URL` remains the API host because verification and password-reset email links first reach the API redirect routes.\n- `WEBAUTHN_RP_ID` must be the exact relying-party domain or a valid parent domain of the PWA host. `WEBAUTHN_ORIGIN` must match the PWA origin exactly. A custom domain is preferable for a stable production passkey identity.\n\nSet the server environment variable `AUTH_WEB_ORIGIN` to the exact Pages origin:

```text
AUTH_WEB_ORIGIN=https://dabelstech-creator.github.io
```

The server change in this branch registers CORS only when this variable is present. It allows only that origin, GET/POST/OPTIONS, and Accept/Authorization/Content-Type/Origin headers; cookies/credentialed CORS are disabled. If the site is later moved to a custom domain, update the variable to that exact origin. Do not use wildcard origins.

This code change does not deploy itself or change any production environment. Apply the server branch through your normal review/deployment process, then set the environment variable on the API host. Verify `/health` and the browser login flow before using real accounts.

## iPhone installation
1. Open the published HTTPS URL in Safari.
2. Tap **Share → Add to Home Screen**.
3. Enable **Open as Web App** if offered, then tap **Add**.
4. Launch AuthPlatform from the Home Screen.

## Security notes
- Never enter production credentials into an unverified development deployment.
- HTTPS is required except for localhost development.
- No secrets or API keys are embedded in this frontend.
- This PWA now implements email/password, account recovery, email verification, WebAuthn passkey enrollment/sign-in, profile refresh, refresh-token rotation, and server-side logout. Microsoft/OpenAI OIDC browser sign-in, WorkOS AuthKit, device binding, and credential-provider/AutoFill management are not yet wired into this web client; the native iOS app remains a separate target for those platform-specific features. Passkey behavior must be tested on a real iPhone in Safari over HTTPS; simulator build success does not validate iCloud Keychain/passkey behavior.
