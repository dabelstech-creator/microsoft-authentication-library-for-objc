(() => {
  "use strict";
  const DEFAULT_API = "https://auth.moredesa.com";
  const $ = (id) => document.getElementById(id);
  const status = $("status");
  const apiInput = $("api-base");
  let apiBase = DEFAULT_API;
  let session = null;

  function show(message, kind = "") {
    status.textContent = message;
    status.className = "status" + (kind ? " " + kind : "");
  }
  function normalizedBase(value) {
    const url = new URL(value);
    if (url.protocol !== "https:" && !["localhost", "127.0.0.1"].includes(url.hostname)) {
      throw new Error("The API URL must use HTTPS.");
    }
    if (url.username || url.password || url.search || url.hash) throw new Error("Enter an API origin/path without credentials, query, or fragment.");
    return url.href.replace(/\/$/, "");
  }
  function endpoint(path) { return apiBase + path; }
  async function request(path, options = {}) {
    const response = await fetch(endpoint(path), {
      ...options,
      headers: { Accept: "application/json", ...(options.body ? {"Content-Type":"application/json"} : {}), ...(options.headers || {}) },
      cache: "no-store",
      credentials: "omit",
      redirect: "error"
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) throw new Error(body.reason || body.message || ("Request failed (HTTP " + response.status + ")."));
    return body;
  }
  async function checkService() {
    try {
      await request("/health");
      const capabilities = await request("/v1/auth/capabilities");
      show("Connected · " + ((capabilities.methods || []).join(", ") || "authentication service"), "success");
    } catch (error) {
      show("API connection unavailable: " + error.message + " Check the API URL and its exact-origin CORS setting.", "error");
    }
  }
  function setBusy(form, busy) {
    form.querySelectorAll("button").forEach(button => button.disabled = busy);
  }
  $("login-form").addEventListener("submit", async event => {
    event.preventDefault();
    const form = event.currentTarget;
    setBusy(form, true);
    show("Signing in…");
    try {
      const result = await request("/v1/auth/login", {
        method: "POST",
        body: JSON.stringify({email: $("email").value.trim(), password: $("password").value})
      });
      session = {accessToken: result.accessToken, refreshToken: result.refreshToken, userID: result.userID, emailVerified: result.emailVerified};
      $("password").value = "";
      $("session-info").textContent = "Account ID: " + result.userID + " · Email verified: " + (result.emailVerified ? "yes" : "no");
      $("session-panel").hidden = false;
      form.hidden = true;
      show("Sign-in successful.", "success");
    } catch (error) {
      show(error.message, "error");
    } finally { setBusy(form, false); }
  });
  $("register-form").addEventListener("submit", async event => {
    event.preventDefault();
    const form = event.currentTarget;
    setBusy(form, true);
    show("Creating account…");
    try {
      await request("/v1/auth/register", {
        method: "POST",
        body: JSON.stringify({email: $("new-email").value.trim(), password: $("new-password").value})
      });
      $("new-password").value = "";
      show("Account created. Check your email for the verification link before signing in.", "success");
    } catch (error) { show(error.message, "error"); }
    finally { setBusy(form, false); }
  });
  $("sign-out").addEventListener("click", () => {
    session = null;
    $("session-panel").hidden = true;
    $("login-form").hidden = false;
    show("Signed out. Session tokens cleared from memory.");
  });
  $("save-api").addEventListener("click", async () => {
    try {
      apiBase = normalizedBase(apiInput.value.trim());
      apiInput.value = apiBase;
      show("API URL updated for this page session. Checking service…");
      await checkService();
    } catch (error) { show(error.message, "error"); }
  });
  apiInput.value = apiBase;
  checkService();
  if ("serviceWorker" in navigator && location.protocol === "https:") {
    window.addEventListener("load", () => navigator.serviceWorker.register("./sw.js").catch(() => {}));
  }
})();