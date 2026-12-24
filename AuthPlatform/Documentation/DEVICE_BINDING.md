# AuthPlatform device binding

## Current implementation scope

This change adds native P-256 device enrollment to the existing AuthPlatform Vapor service and iOS app. It is additive: existing sessions remain unbound unless the authenticated client explicitly enrolls a device.

- DeviceCredential stores a public key and non-secret metadata only.
- DeviceBindingChallenge stores one-use, short-lived server challenges.
- AuthSession.device_credential_id binds the enrolled credential to the current session.
- iOS creates a P-256 key in Secure Enclave when available, with a Keychain-backed fallback.
- Private key material is non-exportable and is never sent to the server.
- The server verifies ES256 signatures over a length-prefixed, domain-separated message.
- A device-bound refresh requires a fresh proof challenge and a valid signature. Proof challenges expire after two minutes and signatures must be within a 60-second clock-skew window.
- Device revocation revokes all sessions bound to that credential in the same database transaction.
- Registration and proof endpoints have dedicated rate limits.

## API

- POST /v1/devices/registration-challenge — authenticated access-token session; returns a five-minute challenge.
- POST /v1/devices/register — verifies the registration signature and binds the current AuthSession.
- GET /v1/devices — lists the current user's active devices without public-key material.
- PATCH /v1/devices/{id} — changes the display name for an owned device.
- DELETE /v1/devices/{id} — revokes an owned device and its bound sessions.
- POST /v1/devices/proof-challenge — accepts the refresh token and issues a challenge for /v1/auth/refresh.
- POST /v1/auth/refresh — requires the one-use device proof when the refresh session is bound.

Registration signature fields, in order, are length-prefixed UTF-8 strings:
AuthPlatform.DeviceRegistration.v1, 1, challenge, lower-case user UUID, client type, credential ID, base64url X9.63 public key.

Refresh proof fields, in order, are:
AuthPlatform.DeviceProof.v1, 1, challenge, lower-case user UUID, credential ID, POST, /v1/auth/refresh, Unix issue time, lower-case challenge UUID.

Each field is encoded as a 4-byte unsigned big-endian length followed by its UTF-8 bytes. The signature is ECDSA P-256 / SHA-256 in ASN.1 DER form.

## Assurance and rollout boundaries

The server currently records attestation_level=unattested for every native enrollment. The client-reported key type is descriptive only; the server does not claim Secure Enclave, TPM, or hardware assurance without a separately verified attestation policy.

This implementation covers native iOS P-256 registration and device-bound refresh. Browser WebAuthn device binding and macOS/Windows/Linux provider implementations remain follow-up work. Existing passkey authentication is not automatically treated as a device-binding credential.

The migration is registered in Vapor but has NOT been run against any production database. Keep the change in a review branch until it has passed Swift tests, iOS simulator/device builds, PostgreSQL integration tests, and independent security review.
