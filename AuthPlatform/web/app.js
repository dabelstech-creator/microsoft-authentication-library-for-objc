(() => {
  "use strict";
  const DEFAULT_API = "https://authplatform-api.onrender.com";
  const $ = id => document.getElementById(id);
  const status = $("status");
  const sessionStatus = $("session-status");
  const apiInput = $("api-base");
  let apiBase = DEFAULT_API;
  let session = null;
  let resetToken = null;
  let oidcPopup = null;
  let workosClient = null;
  let workosAuthenticated = false;
  let serviceReady = false;
  let ephemeralDeviceRecord = null;
  let deviceKeyPersistent = false;
  let vaultCrypto = null;
  let editingVaultID = null;
  try { vaultCrypto = window.AuthPlatformVaultCrypto?.createVaultCrypto() || null; } catch {}

  function show(message, kind = "") {
    status.textContent = message;
    status.className = "status" + (kind ? " " + kind : "");
    if (sessionStatus) {
      sessionStatus.textContent = message;
      sessionStatus.className = "status" + (kind ? " " + kind : "");
    }
  }
  function normalizedBase(value) {
    const url = new URL(value);
    if (url.protocol !== "https:" && !["localhost", "127.0.0.1"].includes(url.hostname)) throw new Error("The API URL must use HTTPS.");
    if (url.username || url.password || url.search || url.hash) throw new Error("Enter an API URL without credentials, query, or fragment.");
    return url.href.replace(/\/$/, "");
  }
  const endpoint = path => apiBase + path;
  const DEVICE_DB = "authplatform-device-v1";
  const DEVICE_STORE = "keys";
  function openDeviceDB() {
    return new Promise((resolve,reject) => {
      const opening = indexedDB.open(DEVICE_DB,1);
      opening.onupgradeneeded = () => opening.result.createObjectStore(DEVICE_STORE);
      opening.onsuccess = () => resolve(opening.result);
      opening.onerror = () => reject(opening.error);
    });
  }
  async function deviceRecord() {
    if (!window.indexedDB) return ephemeralDeviceRecord;
    let db;
    try {
      db = await openDeviceDB();
      const stored = await new Promise((resolve,reject) => {
        const tx = db.transaction(DEVICE_STORE,"readonly");
        const get = tx.objectStore(DEVICE_STORE).get("current");
        get.onsuccess = () => resolve(get.result || null);
        get.onerror = () => reject(get.error);
        tx.onabort = () => reject(tx.error || new Error("Device-key storage was unavailable."));
      });
      if (stored) {
        deviceKeyPersistent = true;
        return stored;
      }
      return ephemeralDeviceRecord;
    } catch (error) {
      if (ephemeralDeviceRecord) return ephemeralDeviceRecord;
      throw error;
    } finally {
      db?.close();
    }
  }
  async function saveDeviceRecord(record) {
    // Keep the non-extractable CryptoKey live for this page even when browser storage is blocked.
    ephemeralDeviceRecord = record;
    if (!window.indexedDB) {
      deviceKeyPersistent = false;
      return false;
    }
    let db;
    try {
      db = await openDeviceDB();
      await new Promise((resolve,reject) => {
        const tx = db.transaction(DEVICE_STORE,"readwrite");
        try {
          tx.objectStore(DEVICE_STORE).put(record,"current");
        } catch (error) {
          reject(error);
          return;
        }
        tx.oncomplete = resolve;
        tx.onerror = () => reject(tx.error);
        tx.onabort = () => reject(tx.error || new Error("Device-key storage was aborted."));
      });
      deviceKeyPersistent = true;
      return true;
    } catch (error) {
      if (["DataCloneError","SecurityError","InvalidStateError","QuotaExceededError","NotAllowedError","UnknownError","AbortError"].includes(error?.name)) {
        deviceKeyPersistent = false;
        return false;
      }
      throw error;
    } finally {
      db?.close();
    }
  }
  async function signDeviceRequest(path, method, body, record) {
    const timestamp = String(Math.floor(Date.now()/1000));
    const nonceBytes = crypto.getRandomValues(new Uint8Array(24));
    const nonce = base64URLFromBuffer(nonceBytes);
    const requestURL = new URL(endpoint(path));
    const pathname = requestURL.pathname + (requestURL.search || "");
    const bodyDigest = await crypto.subtle.digest("SHA-256",new TextEncoder().encode(body || ""));
    const bodyHash = Array.from(new Uint8Array(bodyDigest),byte=>byte.toString(16).padStart(2,"0")).join("");
    const payload = method.toUpperCase() + "\n" + pathname.split("?")[0] + "\n" + (requestURL.search ? requestURL.search.slice(1) : "") + "\n" + timestamp + "\n" + nonce + "\n" + bodyHash;
    const signature = await crypto.subtle.sign({name:"ECDSA",hash:"SHA-256"},record.privateKey,new TextEncoder().encode(payload));
    return {
      "X-AuthPlatform-Device-Nonce":nonce,
      "X-AuthPlatform-Device-Timestamp":timestamp,
      "X-AuthPlatform-Device-Signature":base64URLFromBuffer(signature)
    };
  }
  async function request(path, options = {}) {
    const method = (options.method || "GET").toUpperCase();
    let deviceHeaders = {};
    if (session?.deviceBindingID) {
      const record = await deviceRecord();
      if (!record?.privateKey) throw new Error("This session is device-bound, but its private key is unavailable. Sign out and re-enroll this device.");
      deviceHeaders = await signDeviceRequest(path,method,options.body || "",record);
    }
    const response = await fetch(endpoint(path), {
      ...options,
      method,
      headers: {Accept:"application/json", ...(options.body ? {"Content-Type":"application/json"} : {}), ...(session?.accessToken ? {Authorization:"Bearer " + session.accessToken} : {}), ...deviceHeaders, ...(options.headers || {})},
      cache:"no-store", credentials:"omit", redirect:"error"
    });
    const body = await response.json().catch(() => ({}));
    if (!response.ok) { const error = new Error(body.reason || body.message || ("Request failed (HTTP " + response.status + ").")); error.status = response.status; throw error; }
    return body;
  }
  async function authenticatedRequest(path, options = {}) {
    try { return await request(path, options); }
    catch (error) {
      if (!session?.refreshToken || error.status !== 401) throw error;
      const rotated = await request("/v1/auth/refresh", {method:"POST", body:JSON.stringify({refreshToken:session.refreshToken})});
      session = {...session, ...rotated};
      return await request(path, options);
    }
  }
  async function checkService() {
    try {
      await request("/health");
      const capabilities = await request("/v1/auth/capabilities");
      serviceReady = true;
      const methods = capabilities.methods || [];
      show("Connected · " + methods.join(" · "), "success");
      $("passkey-sign-in").disabled = !methods.includes("webauthn-passkey") || !window.PublicKeyCredential || !navigator.credentials;
      $("oidc-actions").hidden = !methods.includes("workos-authkit") && !methods.includes("openai-oidc");
      // WorkOS is the single browser identity broker. Microsoft sign-in is
      // enabled as a connection in the WorkOS environment, not via a second
      // browser-side MSAL implementation.
      $("workos-sign-in").hidden = !capabilities.workosClientID || !methods.includes("workos-authkit");
      $("openai-sign-in").hidden = !methods.includes("openai-oidc");
      if (capabilities.workosClientID && methods.includes("workos-authkit")) {
        try {
          await initializeWorkOS(capabilities.workosClientID, capabilities.workosRedirectURI);
          // AuthKit's Initiate login URI (password reset, invitations, …) lands
          // on /login; start hosted sign-in immediately without a click.
          if (isLoginRoute() && !session) await startWorkOSSignIn();
        } catch (error) {
          $("workos-sign-in").hidden = true;
          show("WorkOS sign-in is temporarily unavailable: " + error.message, "error");
        }
      }
    } catch (error) {
      serviceReady = false;
      $("passkey-sign-in").disabled = true;
      show("API unavailable: " + error.message + " Check API URL and exact-origin CORS.", "e