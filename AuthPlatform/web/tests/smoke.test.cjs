const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const root = path.resolve(__dirname, "..");
const read = (name) => fs.readFileSync(path.join(root, name), "utf8");

test("PWA entry point references files that exist", () => {
  const html = read("index.html");
  for (const asset of [
    "./manifest.json",
    "./icon.svg",
    "./icon-180.png",
    "./app.css",
    "./workos.bundle.js",
    "./vault-crypto.js",
    "./app.js",
  ]) {
    assert.ok(
      fs.existsSync(path.join(root, asset.slice(2))),
      `missing asset: ${asset}`,
    );
    assert.ok(html.includes(asset), `index.html does not reference ${asset}`);
  }
  assert.ok(html.includes('name="apple-mobile-web-app-capable"'));
  assert.ok(html.includes('rel="apple-touch-icon"'));
});

test("static-host fallback page matches the PWA entry point", () => {
  assert.equal(read("404.html"), read("index.html"));
});

test("authentication controls have matching DOM elements", () => {
  const html = read("index.html");
  const js = read("app.js");
  const ids = new Set(
    [...html.matchAll(/\bid="([^"]+)"/g)].map((match) => match[1]),
  );
  const referenced = [...js.matchAll(/\$\("([^"]+)"\)/g)].map(
    (match) => match[1],
  );
  const missing = [...new Set(referenced)].filter((id) => !ids.has(id));
  assert.deepEqual(missing, []);
});

test("browser client references the expected server authentication routes", () => {
  const js = read("app.js");
  for (const route of [
    "/v1/auth/register",
    "/v1/auth/login",
    "/v1/auth/verification/request",
    "/v1/auth/verify-email",
    "/v1/auth/password/forgot",
    "/v1/auth/password/reset",
    "/v1/auth/refresh",
    "/v1/auth/logout",
    "/v1/users/me",
    "/v1/passkeys/registration/options",
    "/v1/passkeys/registration/verify",
    "/v1/passkeys/authentication/options",
    "/v1/passkeys/authentication/verify",
    "/v1/devices/binding/challenge",
    "/v1/devices/binding/verify",
    "/v1/devices",
    "/v1/auth/workos/exchange",
  ])
    assert.ok(js.includes(route), `missing client route: ${route}`);
});

test("tokens stay out of persistent storage while the device key is stored separately", () => {
  const js = read("app.js");
  const worker = read("sw.js");
  for (const forbidden of ["localStorage", "sessionStorage"]) {
    assert.ok(
      !js.includes(forbidden),
      `persistent token storage API found: ${forbidden}`,
    );
  }
  assert.ok(js.includes("indexedDB.open(DEVICE_DB"));
  assert.ok(js.includes("privateKey"));
  assert.ok(js.includes('namedCurve:"P-256"},false,["sign","verify"]'));
  assert.ok(js.includes('credentials:"omit"'));
  assert.ok(worker.includes("/v1/"));
  assert.ok(worker.includes("/health"));
  assert.ok(worker.includes('request.method !== "GET"'));
});

test("device-bound sessions sign authenticated requests and support enrollment/revocation", () => {
  const js = read("app.js");
  const html = read("index.html");
  const routes = read("../Server/Sources/App/routes.swift");
  const migration = read(
    "../Server/Sources/App/Migrations/AddDeviceBindings.swift",
  );
  assert.ok(js.includes("X-AuthPlatform-Device-Signature"));
  assert.ok(js.includes("crypto.subtle.sign"));
  assert.ok(
    js.includes(
      'generateKey({name:"ECDSA",namedCurve:"P-256"},false,["sign","verify"])',
    ),
    "the Safari private key must be generated non-extractable",
  );
  assert.ok(js.includes("verifyPasskeyForDeviceBinding"));
  assert.ok(js.includes("ephemeralDeviceRecord"));
  assert.ok(js.includes("DataCloneError"));
  assert.ok(js.includes("keyPersisted"));
  assert.ok(js.includes('generateKey({name:"ECDSA",namedCurve:"P-256"},false'));
  assert.ok(!js.includes('exportKey("pkcs8"'));
  assert.ok(js.includes("device-bind"));
  assert.ok(html.includes('id="device-list"'));
  assert.ok(routes.includes('devices", "binding", "challenge"'));
  assert.ok(routes.includes('devices", "binding", "verify"'));
  assert.ok(routes.includes('devices", "binding", "passkey", "options"'));
  assert.ok(routes.includes('devices", "binding", "passkey", "verify'));
  assert.ok(routes.includes("DeviceRequestNonce"));
  assert.ok(routes.includes("revokedAt"));
  assert.ok(migration.includes("DeviceRequestNonce.schema"));
  const integration = read(
    "../Server/Tests/AppTests/DeviceBindingIntegrationTests.swift",
  );
  assert.ok(integration.includes("P256.Signing.PrivateKey"));
  assert.ok(
    integration.includes("previously used device nonce must be rejected"),
  );
  assert.ok(integration.includes("persistedSession?.revokedAt"));
});

test("manifest is valid JSON and service worker caches the static shell", () => {
  const manifest = JSON.parse(read("manifest.json"));
  assert.equal(manifest.display, "standalone");
  assert.ok(
    manifest.icons.some(
      (icon) => icon.src === "./icon-180.png" && icon.sizes === "180x180",
    ),
  );
  const worker = read("sw.js");
  assert.match(worker, /\.\/index\.html/);
  assert.match(worker, /\.\/app\.js/);
  assert.match(worker, /\.\/manifest\.json/);
  assert.match(worker, /\.\/icon-180\.png/);
  assert.match(worker, /authplatform-shell-v8/);
  assert.doesNotMatch(worker, /caches\.put\([^)]*response/i);
});

test("WorkOS AuthKit uses the public client ID and exchanges only verified access tokens", () => {
  const html = read("index.html");
  const js = read("app.js");
  const entry = read("workos-entry.js");
  const bundle = read("workos.bundle.js");
  const routes = read("../Server/Sources/App/routes.swift");
  const verifier = read(
    "../Server/Sources/App/Services/WorkOSAuthService.swift",
  );
  assert.ok(html.includes('id="workos-sign-in"'));
  assert.ok(html.includes("./workos.bundle.js"));
  assert.ok(entry.includes("@workos-inc/authkit-js"));
  assert.ok(js.includes("workosClient.signIn()"));
  assert.ok(js.includes("getAccessToken()"));
  assert.ok(js.includes("workosClientID"));
  assert.ok(
    js.includes("redirectUri: redirectURI || window.location.origin"),
    "AuthKit must use the registered WORKOS_WEB_REDIRECT_URI when configured",
  );
  assert.ok(
    js.includes("if (isLoginRoute() && !session) await startWorkOSSignIn();"),
    "/login must start AuthKit sign-in without a click",
  );
  assert.ok(routes.includes('Environment.get("WORKOS_WEB_REDIRECT_URI")'));
  assert.ok(routes.includes("workosRedirectURI: workosRedirectURI"));
  assert.ok(
    js.includes(
      'catch (error) {\n          $("workos-sign-in").hidden = true;',
    ),
  );
  assert.ok(
    !js.includes("AuthPlatformMSAL"),
    "the browser must use WorkOS as its single external identity broker",
  );
  assert.ok(
    !js.includes("microsoftSpaClientID"),
    "the browser must not initialize a parallel Microsoft SPA client",
  );
  assert.ok(routes.includes('Environment.get("WORKOS_CLIENT_ID")'));
  assert.ok(routes.includes("workosClientID: workosClientID"));
  assert.ok(routes.includes('"workos-authkit"'));
  assert.ok(routes.includes('"v1", "auth", "workos", "exchange"'));
  assert.ok(
    verifier.includes("/.well-known/openid-configuration"),
    "AuthKit tokens must use the issuer and JWKS URI from OIDC discovery",
  );
  assert.ok(verifier.includes('jwksURI = "jwks_uri"'));
  assert.ok(verifier.includes("claims.clientID == clientID"));
  assert.ok(!entry.includes("WORKOS_API_KEY"));
  assert.ok(
    !bundle.includes("WORKOS_API_KEY"),
    "server-only WorkOS key must not enter the browser bundle",
  );
});

test("browser and native WorkOS callbacks are isolated", () => {
  const env = read("../Server/.env.example");
  const routes = read("../Server/Sources/App/routes.swift");
  const plist = read("../iOS/App/Info.plist");
  const app = read("../iOS/App/AuthPlatformApp.swift");
  const api = read("../iOS/Authentication/AuthPlatformAPI.swift");
  assert.match(
    env,
    /^WORKOS_WEB_REDIRECT_URI=https:\/\//m,
    "the server example must configure an HTTPS callback for the browser PWA",
  );
  assert.ok(routes.includes('Environment.get("WORKOS_WEB_REDIRECT_URI")'));
  assert.ok(
    !env.includes("WORKOS_REDIRECT_URI=authplatform://"),
    "the native callback must not be reused as the browser redirect",
  );
  assert.ok(
    plist.includes("authplatform://auth/callback"),
    "the iOS app keeps its own custom-scheme callback",
  );
  assert.ok(
    app.includes("api.exchangeWorkOS(accessToken: workOS.accessToken)"),
    "native WorkOS identity must be exchanged for an AuthPlatform session",
  );
  assert.ok(
    app.includes("await restoreSession()"),
    "the iOS app must restore the rotated refresh token on launch",
  );
  assert.ok(
    app.includes("await signOut()"),
    "the iOS app must expose an explicit sign-out action",
  );
  const restoreStart = app.indexOf("private func restoreSession() async {");
  const restoreEnd = app.indexOf(
    "private func signOut() async {",
    restoreStart,
  );
  const restoreFlow = app.slice(restoreStart, restoreEnd);
  assert.ok(
    restoreFlow.indexOf("evaluatePolicy(") <
      restoreFlow.indexOf("AuthSessionVault.refreshToken()"),
    "device-owner authentication must precede the shared Keychain refresh-token read",
  );
  assert.ok(
    api.includes("hasSavedSessionHint"),
    "only a non-secret UserDefaults hint may be checked before device-owner authentication",
  );
  assert.ok(api.includes("func logout(refreshToken: String) async throws"));
  assert.ok(
    api.includes("static func clear() throws"),
    "sign-out must clear the shared Keychain refresh token",
  );
});

test("browser vault is client-encrypted and interoperable with the native iOS vault format", () => {
  const crypto = read("vault-crypto.js");
  const js = read("app.js");
  const html = read("index.html");
  const worker = read("sw.js");
  const server = read("../Server/Sources/App/routes.swift");
  assert.ok(crypto.includes("AuthPlatform vault recovery v1"));
  assert.ok(crypto.includes("AuthPlatform.vault.item.v1:"));
  assert.ok(crypto.includes('name:"HKDF", hash:"SHA-256"'));
  assert.ok(crypto.includes('name:"AES-GCM"'));
  assert.ok(crypto.includes("indexedDB.open(DB_NAME"));
  assert.ok(
    !crypto.includes("localStorage") && !crypto.includes("sessionStorage"),
  );
  assert.ok(js.includes("sealCredential"));
  assert.ok(js.includes("openCredential"));
  assert.ok(js.includes('"/v1/vault/items"'));
  assert.ok(html.includes('id="vault-create-key"'));
  assert.ok(html.includes('id="vault-restore-form"'));
  assert.ok(html.includes('id="vault-list"'));
  assert.ok(worker.includes("vault-crypto.js"));
  assert.ok(server.includes('"v1", "vault", "items"'));
  assert.ok(server.includes("EncryptedVaultItemWriteRequest"));
});

test("WorkOS is the single browser identity broker for Microsoft and enterprise sign-in", () => {
  const html = read("index.html");
  const js = read("app.js");
  const packageJSON = JSON.parse(read("package.json"));
  const worker = read("sw.js");
  assert.ok(html.includes('id="workos-sign-in"'));
  assert.ok(html.includes("./workos.bundle.js"));
  assert.ok(!html.includes("microsoft-sign-in"));
  assert.ok(!html.includes("msal.bundle.js"));
  assert.ok(!packageJSON.dependencies["@azure/msal-browser"]);
  assert.ok(packageJSON.dependencies["@workos-inc/authkit-js"]);
  assert.ok(js.includes("workosClient.signIn()"));
  assert.ok(js.includes("getAccessToken()"));
  assert.ok(js.includes("/v1/auth/workos/exchange"));
  assert.ok(!js.includes("AuthPlatformMSAL"));
  assert.ok(!js.includes("microsoftSpaClientID"));
  assert.ok(!worker.includes("msal.bundle.js"));
  assert.ok(worker.includes("authplatform-shell-v8"));
});
