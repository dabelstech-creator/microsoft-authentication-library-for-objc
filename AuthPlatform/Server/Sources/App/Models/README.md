# AuthPlatform identity models and lifecycle

This directory contains the Fluent models used by the AuthPlatform API. The schema is created through explicit migrations in `Sources/App/Migrations`; migrations are not run automatically during normal server startup.

## Persisted identity data

- `User`: normalized email, password hash, verification timestamp, and account-disable timestamp.
- `PasskeyCredential`: WebAuthn credential identifiers, public keys, counters, authenticator metadata, and revocation state.
- `AuthSession`: hashed access and refresh token values, session-family metadata, expiry, rotation, and revocation state.
- `RefreshTokenRecord`: one record per refresh-token generation, including consumption and revocation timestamps for replay detection.
- `OAuthIdentity`: federated issuer/subject identity associations.
- `OneTimeAuthToken`: hashed, purpose-bound email-verification and password-reset tokens with expiry and consumption state.
- `DeviceBinding` and `DeviceBindingNonce`: registered device public-key metadata and one-time request-proof nonces.
- `EncryptedVaultItem`: opaque encrypted vault payloads associated with an authenticated user.
- `AuditEvent` and `AuthRateLimit`: security event and rate-limit persistence.

## Authentication lifecycle

- `POST /v1/auth/register` creates an account and sends an email-verification link. Registration does not issue a usable session until the email is verified.
- `POST /v1/auth/login` verifies the configured Vapor password hash and issues a bearer access token plus a refresh token.
- `POST /v1/auth/verification/request` and `POST /v1/auth/verify-email` handle verification requests and one-time verification. Verification links expire after 24 hours.
- `POST /v1/auth/password/forgot` and `POST /v1/auth/password/reset` implement one-time password-reset links. Reset links expire after 30 minutes; a successful reset revokes the user's existing sessions.
- `POST /v1/auth/refresh` rotates refresh tokens transactionally. Reuse of a consumed refresh token revokes the associated session family.
- `POST /v1/auth/logout` revokes the session associated with the presented refresh token.
- Access tokens expire after 15 minutes; refresh sessions expire after 30 days. Persisted bearer-token values are digests, not plaintext tokens.
- Passkey registration/assertion, Microsoft MSAL challenge/exchange, and WorkOS exchange routes are implemented in `routes.swift`. Device-bound sessions require signed device proof for protected lifecycle operations.
- `GET /v1/users/me` returns the authenticated user's profile. Encrypted-vault endpoints accept authenticated opaque encrypted payloads; encryption/decryption remains a client responsibility.

## Migrations and local execution

The configured migration sequence is:

1. `CreateIdentitySchema`
2. `AddRefreshTokenHistory`
3. `AddAuthSecurityTables`
4. `CreateEncryptedVaultItems`
5. `AddDeviceBindings`

Set `DATABASE_URL` to a disposable PostgreSQL database for local integration testing. Set `AUTH_WEB_ORIGIN` to the exact HTTPS browser origin when enabling browser CORS. Microsoft SPA routes additionally require the matching Microsoft SPA client ID and HTTPS redirect URI configuration.

Run migrations deliberately with `swift run App migrate`, then start the API with `swift run App`. Do not point local tests or migration commands at production data.

## Security and operational notes

- Passwords are processed through Vapor's configured password hasher; never store plaintext or reversible passwords. Review the deployed hasher configuration and cost parameters before production.
- Refresh/access tokens and one-time tokens are persisted as digests. Never log raw bearer tokens, verification links, password-reset links, or device proofs.
- WebAuthn verification must enforce challenge, origin, RP ID, signature, and counter checks before updating credentials.
- Keep browser origins exact; do not replace the CORS allow-list with a wildcard.
- Run PostgreSQL-backed integration tests against a disposable database. A successful test run without `DATABASE_URL` skips those integration cases and is not evidence of database correctness.
