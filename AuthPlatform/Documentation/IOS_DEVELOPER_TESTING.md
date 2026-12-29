# AuthPlatform iOS developer testing

This guide maps the iOS Developer settings shown in the AuthPlatform test-device screenshots to supported app and backend behavior. It does not attempt to toggle private iOS Developer settings or access diagnostic logs owned by the operating system.

## Implemented in the development build

- **Device key self-test:** creates or loads the app's non-exportable P-256 device key, signs a fixed local test message, and verifies the signature using the exported public key. The test does not send key material or credentials to the server.
- **Core Spotlight testing:** the app can index and remove one generic AuthPlatform security item. The embedded Core Spotlight index extension responds to iOS Developer > CoreSpotlight Testing > Re-Index All Items and Re-Index All Items with Identifiers. It indexes only generic app information; no user, account, token, device identifier, or credential data is included.
- **WidgetKit:** an embedded WidgetKit extension provides a static device-security launcher. It contains no account state, access token, or other sensitive data. The app requests timeline refresh after sign-in and enrollment.
- **Shortcuts / App Intents:** the app exposes an “Open AuthPlatform Security” shortcut and donates it after successful device enrollment. It does not fabricate recent actions or include identity data in the donation.
- **Managed app configuration inspection:** managed settings remain controlled by the MDM service. Never display raw managed configuration values in diagnostics because they may contain sensitive organization data.

The test console is compiled only in Debug builds.

## Enrollment SSO — prerequisites and current boundary

The iOS **Enrolment SSO** developer switch is an Apple Device Management test facility. It is not a general-purpose switch that an app or OAuth backend can activate. Apple requires all of the following before an Enrollment SSO test can complete:

1. An Enrollment SSO app containing an Extensible SSO app extension.
2. Apple's `com.apple.developer.enrollment-sso-capable` entitlement, which must be requested and granted by Apple.
3. An account-driven device-enrollment MDM service that returns the `X-Apple-MDM-ESSO-Developer` response header during the enrollment flow. The header points to an Enrollment SSO test JSON document.
4. The test JSON document must include a valid `AppIDs` entry and the managed app configuration, plus a configuration profile or declarations that configure the SSO extension.
5. A test device with the Enrolment SSO option enabled in Settings > Developer.

The current AuthPlatform Vapor service is an OAuth/device-binding API, not an Apple account-driven enrollment MDM service. The repository does not currently contain the required Enrollment SSO extension, granted entitlement, MDM enrollment endpoints, Apple Team ID, or managed enrollment configuration. Therefore this build must report Enrollment SSO as **not provisioned**, not claim it is working. Do not add the entitlement to signing settings until Apple grants it and the correct Team ID is available.

Apple references:

- [Implementing the Enrollment SSO flow](https://developer.apple.com/documentation/devicemanagement/implementing-the-enrollment-sso-flow)
- [Enrollment Single Sign-on for iPhone, iPad, and Apple Vision Pro](https://support.apple.com/guide/deployment/dep267836bdc/web)
- [Extensible Single Sign-On device-management payload](https://developer.apple.com/documentation/devicemanagement/extensiblesinglesignon)

## Other screenshot settings

| iOS Developer setting | AuthPlatform treatment |
|---|---|
| WidgetKit Developer Mode | AuthPlatform now includes a safe static WidgetKit launcher. The switch itself is controlled by iOS Settings and relaxes Smart Stack suggestion limits during development. |
| Shortcuts Testing | AuthPlatform exposes an App Shortcut and donates the device-security action only after a successful enrollment. |
| App-Managed Features | Requires a managed app configuration delivered by an MDM service. |
| Bluetooth HID / Heart Rate logging | OS-owned packet diagnostics; not required for device binding and must not be treated as authentication evidence. |
| MIDI-CI | Not an AuthPlatform authentication capability. |
| AirPods beta firmware | OS/device firmware testing, unrelated to AuthPlatform. |
| Metal HUD | OS graphics diagnostics, unrelated to authentication. |

## Test sequence

1. Install a Debug build on the iPhone.
2. Open **Developer test console** and run **device-key self-test**. If user presence is configured for the key, approve the system prompt.
3. Run the safe Spotlight indexing action, then use iOS Settings > Developer > CoreSpotlight Testing to exercise both re-index actions.
4. Sign in to a non-production AuthPlatform environment and enroll the iPhone. Verify device listing, refresh proof, and revocation against the development database only.
5. Keep Enrollment SSO blocked until the Apple entitlement and an MDM test service are available.

## Safety boundary

Never enable device binding as a production requirement based only on a successful local self-test. Complete simulator/device builds, server integration tests, PostgreSQL migration review, and independent security review first. Do not use production credentials or run the device-binding migration against production as part of this test workflow.
