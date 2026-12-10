const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");

const root = path.resolve(__dirname, "..");
const read = (name) => fs.readFileSync(path.join(root, name), "utf8");

test("PWA entry point references files that exist", () => {
  const html = read("index.html");
  for (const asset of ["./manifest.webmanifest", "./icon.svg", "./app.css", "./app.js"]) {
    assert.ok(fs.existsSync(path.join(root, asset.slice(2))), `missing asset: ${asset}`);
    assert.ok(html.includes(asset), `index.html does not reference ${asset}`);
  }
});

test("authentication controls have matching DOM elements", () => {
  const html = read("index.html");
  const js = read("app.js");
  const ids = new Set([...html.matchAll(/\bid="([^"]+)"/g)].map((match) => match[1]));
  const referenced = [...js.matchAll(/\$\("([^"]+)"\)/g)].map((match) => match[1]);
  const missing = [...new Set(referenced)].filter((id) => !ids.has(id));
  assert.deepEqual(missing, []);
});

test("browser client references the expected server authentication routes", () => {
  const js = read("app.js");
  for (const route of [
    "/v1/auth/register", "/v1/auth/login", "/v1/auth/verification/request",
    "/v1/auth/verify-email", "/v1/auth/password/forgot", "/v1/auth/password/reset",
    "/v1/auth/refresh", "/v1/auth/logout", "/v1/users/me",
    "/v1/passkeys/registration/options", "/v1/passkeys/registration/verify",
    "/v1/passkeys/authentication/options", "/v1/passkeys/authentication/verify"
  ]) assert.ok(js.includes(route), `missing client route: ${route}`);
});

test("tokens stay out of persistent storage while the device key is stored separately", () => {
  const js = read("app.js");
  const worker = read("sw.js");
  for (const forbidden of ["localStorage", "sessionStorage"]) {
    assert.ok(!js.includes(forbidden), `persistent token storage API found: ${forbidden}`);
  }
  assert.match(js, /indexedDB\\.open\\(DEVICE_DB/);
  assert.match(js, /privateKey/);
  assert.match(js, /credentials:"omit"/);
  assert.match(worker, /\\/v1\\//);
  assert.match(worker, /\\/health/);
  assert.match(worker, /request\\.method !== "GET"/);
});

test("device-bound sessions sign authenticated requests and support enrollment/revocation", () => {
  const js = read("app.js");
  const html = read("index.html");
  const routes = read("../Server/Sources/App/routes.swift");
  const migration = read("../Server/Sources/App/Migrations/AddDeviceBindings.swift");
  assert.match(js, /X-AuthPlatform-Device-Signature/);
  assert.match(js, /crypto\\.subtle\\.sign/);
  assert.match(js, /device-bind/);
  assert.match(html, /id="device-list"/);
  assert.match(routes, /devices", "binding", "challenge"/);
  assert.match(routes, /devices", "binding", "verify"/);
  assert.match(routes, /DeviceRequestNonce/);
  assert.match(routes, /revokedAt/);
  assert.match(migration, /device_request_nonces/);
});

test("manifest is valid JSON and service worker caches the static shell", () => {
  const manifest = JSON.parse(read("manifest.webmanifest"));
  assert.equal(manifest.display, "standalone");
  assert.ok(Array.isArray(manifest.icons) && manifest.icons.length > 0);
  const worker = read("sw.js");
  assert.match(worker, /\.\/index\.html/);
  assert.match(worker, /\.\/app\.js/);
  assert.doesNotMatch(worker, /caches\.put\([^)]*response/i);
});
