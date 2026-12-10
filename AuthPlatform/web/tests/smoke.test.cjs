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

test("tokens are not persisted in browser storage or service-worker cache", () => {
  const js = read("app.js");
  const worker = read("sw.js");
  for (const forbidden of ["localStorage", "sessionStorage", "indexedDB"]) {
    assert.ok(!js.includes(forbidden), `persistent storage API found: ${forbidden}`);
  }
  assert.match(worker, /\/v1\//);
  assert.match(worker, /\/health/);
  assert.match(worker, /request\.method !== "GET"/);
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
