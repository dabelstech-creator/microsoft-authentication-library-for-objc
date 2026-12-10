(() => {
  "use strict";
  const DEFAULT_API = "https://auth.moredesa.com";
  const $ = id => document.getElementById(id);
  const status = $("status");
  const sessionStatus = $("session-status");
  const apiInput = $("api-base");
  let apiBase = DEFAULT_API;
  let session = null;
  let resetToken = null;
  let oidcPopup = null;
  let serviceReady = false;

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
  async function request(path, options = {}) {
    const response = await fetch(endpoint(path), {
      ...options,
      headers: {Accept:"application/json", ...(options.body ? {"Content-Type":"application/json"} : {}), ...(session?.accessToken ? {Authorization:"Bearer " + session.accessToken} : {}), ...(options.headers || {})},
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
      $("oidc-actions").hidden = !(methods.includes("microsoft-oidc") || methods.includes("openai-oidc"));
      $("microsoft-sign-in").hidden = !methods.includes("microsoft-oidc");
      $("openai-sign-in").hidden = !methods.includes("openai-oidc");
    } catch (error) {
      serviceReady = false;
      $("passkey-sign-in").disabled = true;
      show("API unavailable: " + error.message + " Check API URL and exact-origin CORS.", "error");
    }
  }
  function setBusy(form, busy) { form.querySelectorAll("button").forEach(button => button.disabled = busy); }
  function view(name) {
    ["login","register","forgot","reset","verify"].forEach(key => $(key+"-form").hidden = key !== name);
    $("register-switch").hidden = name !== "login";
  }
  document.querySelectorAll("[data-view]").forEach(button => button.addEventListener("click", () => view(button.dataset.view)));
  function bytesFromBase64URL(value) {
    const base64 = value.replace(/-/g,"+").replace(/_/g,"/") + "=".repeat((4 - value.length % 4) % 4);
    const raw = atob(base64);
    return Uint8Array.from(raw, char => char.charCodeAt(0));
  }
  function base64URLFromBuffer(buffer) {
    const bytes = new Uint8Array(buffer);
    let binary = "";
    bytes.forEach(byte => binary += String.fromCharCode(byte));
    return btoa(binary).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
  }
  function credentialDescriptor(item) {
    return {...item, id:bytesFromBase64URL(item.id)};
  }
  function creationOptions(publicKey) {
    return {
      ...publicKey,
      challenge:bytesFromBase64URL(publicKey.challenge),
      user:{...publicKey.user, id:bytesFromBase64URL(publicKey.user.id)},
      excludeCredentials:(publicKey.excludeCredentials || []).map(credentialDescriptor)
    };
  }
  function requestOptions(publicKey) {
    return {...publicKey, challenge:bytesFromBase64URL(publicKey.challenge), allowCredentials:(publicKey.allowCredentials || []).map(credentialDescriptor)};
  }
  function serializeCredential(credential, ceremony) {
    const response = credential.response;
    const result = {
      id:credential.id,
      rawId:base64URLFromBuffer(credential.rawId),
      type:credential.type,
      response:{clientDataJSON:base64URLFromBuffer(response.clientDataJSON)}
    };
    if (ceremony === "registration") result.response.attestationObject = base64URLFromBuffer(response.attestationObject);
    else {
      result.response.authenticatorData = base64URLFromBuffer(response.authenticatorData);
      result.response.signature = base64URLFromBuffer(response.signature);
      result.response.userHandle = response.userHandle ? base64URLFromBuffer(response.userHandle) : null;
    }
    return result;
  }
  async function acceptSession(result) {
    session = {...result};
    $("password").value = "";
    $("auth-panel").hidden = true;
    $("session-panel").hidden = false;
    await loadProfile();
    show("Signed in successfully.", "success");
  }
  async function loadProfile() {
    const profile = await authenticatedRequest("/v1/users/me");
    $("session-info").textContent = profile.email + " · " + (profile.emailVerified ? "Verified email" : "Email not verified");
  }

  $("login-form").addEventListener("submit", async event => {
    event.preventDefault();
    const form = event.currentTarget; setBusy(form,true); show("Signing in…");
    try {
      const result = await request("/v1/auth/login",{method:"POST",body:JSON.stringify({email:$("email").value.trim(),password:$("password").value})});
      await acceptSession(result);
    } catch(error) { show(error.message,"error"); }
    finally { setBusy(form,false); }
  });
  $("register-form").addEventListener("submit", async event => {
    event.preventDefault(); const form=event.currentTarget; setBusy(form,true); show("Creating account…");
    try {
      const result=await request("/v1/auth/register",{method:"POST",body:JSON.stringify({email:$("new-email").value.trim(),password:$("new-password").value})});
      $("new-password").value="";
      show(result.emailVerificationRequired ? "Account created. Check your email to verify the account before signing in." : "Account created. You can now sign in.","success");
      view("login");
    } catch(error){show(error.message,"error");} finally{setBusy(form,false);}
  });
  $("resend-verification").addEventListener("click",async()=>{
    const email=$("email").value.trim();
    if(!email){show("Enter your email address first.","error");$("email").focus();return;}
    $("resend-verification").disabled=true;show("Requesting verification email…");
    try{const result=await request("/v1/auth/verification/request",{method:"POST",body:JSON.stringify({email})});show(result.message || "If the account exists and needs verification, an email will be sent.","success");}
    catch(error){show(error.message,"error");}
    finally{$("resend-verification").disabled=false;}
  });
  $("forgot-open").addEventListener("click",()=>view("forgot"));
  $("forgot-form").addEventListener("submit",async event=>{
    event.preventDefault();const form=event.currentTarget;setBusy(form,true);show("Requesting password reset…");
    try{const result=await request("/v1/auth/password/forgot",{method:"POST",body:JSON.stringify({email:$("forgot-email").value.trim()})});show(result.message || "If the account exists, reset instructions will be sent.","success");}
    catch(error){show(error.message,"error");}finally{setBusy(form,false);}
  });
  $("reset-form").addEventListener("submit",async event=>{
    event.preventDefault();if(!resetToken){show("Reset link token is missing. Open the complete link from your email.","error");return;}
    const form=event.currentTarget;setBusy(form,true);show("Updating password…");
    try{const result=await request("/v1/auth/password/reset",{method:"POST",body:JSON.stringify({token:resetToken,newPassword:$("reset-password").value})});$("reset-password").value="";resetToken=null;history.replaceState(null,"",location.pathname);view("login");show(result.message || "Password updated. Sign in again.","success");}
    catch(error){show(error.message,"error");}finally{setBusy(form,false);}
  });
  $("verify-form").addEventListener("submit",async event=>{
    event.preventDefault();const form=event.currentTarget;setBusy(form,true);show("Verifying email…");
    try{const result=await request("/v1/auth/verify-email",{method:"POST",body:JSON.stringify({token:$("verify-token").value.trim()})});history.replaceState(null,"",location.pathname);$("verify-token").value="";show(result.message || "Email verified. You can now sign in.","success");view("login");}
    catch(error){show(error.message,"error");}finally{setBusy(form,false);}
  });

  function startOIDC(provider) {
    const popup = window.open(endpoint("/v1/oidc/" + provider + "/start"), "authplatform-" + provider, "popup,width=520,height=700");
    if (!popup) {
      show("Safari blocked the sign-in window. Allow pop-ups for this site and try again.", "error");
      return;
    }
    oidcPopup = popup;
    show("Continue sign-in in the " + (provider === "microsoft" ? "Microsoft" : "OpenAI") + " window…");
  }
  $("microsoft-sign-in").addEventListener("click", () => startOIDC("microsoft"));
  $("openai-sign-in").addEventListener("click", () => startOIDC("openai"));
  window.addEventListener("message", async event => {
    if (!oidcPopup || event.origin !== new URL(apiBase).origin || event.source !== oidcPopup) return;
    if (event.data?.type !== "authplatform:oidc-success" || !event.data.payload?.accessToken || !event.data.payload?.refreshToken) return;
    oidcPopup = null;
    try { await acceptSession(event.data.payload); }
    catch (error) { show("Identity sign-in completed, but profile loading failed: " + error.message, "error"); }
  });

  $("passkey-register").addEventListener("click",async()=>{
    if(!window.PublicKeyCredential || !navigator.credentials){show("Passkeys are not supported by this browser context.","error");return;}
    $("passkey-register").disabled=true;show("Preparing passkey registration…");
    try{
      const options=await authenticatedRequest("/v1/passkeys/registration/options",{method:"POST",body:"{}"});
      const credential=await navigator.credentials.create({publicKey:creationOptions(options.publicKey)});
      if(!credential) throw new Error("Passkey registration was cancelled.");
      await authenticatedRequest("/v1/passkeys/registration/verify",{method:"POST",body:JSON.stringify({challengeID:options.challengeID,credential:serializeCredential(credential,"registration")})});
      show("Passkey registered. You can now use it to sign in on this device or a synced device.","success");
    }catch(error){show(error.name==="NotAllowedError"?"Passkey setup was cancelled or timed out.":error.message,"error");}
    finally{$("passkey-register").disabled=false;}
  });
  $("passkey-sign-in").addEventListener("click",async()=>{
    if(!window.PublicKeyCredential || !navigator.credentials){show("Passkeys require Safari on a supported device and a secure HTTPS origin.","error");return;}
    const email=$("email").value.trim();
    if(!email){show("Enter your email address first so AuthPlatform can find your registered passkeys.","error");$("email").focus();return;}
    $("passkey-sign-in").disabled=true;show("Looking up your passkey…");
    try{
      const options=await request("/v1/passkeys/authentication/options",{method:"POST",body:JSON.stringify({email})});
      const credential=await navigator.credentials.get({publicKey:requestOptions(options.publicKey)});
      if(!credential) throw new Error("Passkey sign-in was cancelled.");
      const result=await request("/v1/passkeys/authentication/verify",{method:"POST",body:JSON.stringify({challengeID:options.challengeID,credential:serializeCredential(credential,"authentication")})});
      await acceptSession(result);
    }catch(error){show(error.name==="NotAllowedError"?"Passkey sign-in was cancelled or timed out.":error.message,"error");}
    finally{$("passkey-sign-in").disabled=false;}
  });
  $("profile-refresh").addEventListener("click",async()=>{try{await loadProfile();show("Profile refreshed.","success");}catch(error){show(error.message,"error");}});
  $("sign-out").addEventListener("click",async()=>{
    const current=session; $("sign-out").disabled=true;
    try{if(current?.refreshToken) await request("/v1/auth/logout",{method:"POST",body:JSON.stringify({refreshToken:current.refreshToken})});}
    catch(error){show("Server sign-out could not be confirmed: "+error.message,"error");}
    finally{session=null;$("session-panel").hidden=true;$("auth-panel").hidden=false;$("login-form").reset();$("password").value="";$("sign-out").disabled=false;show("Local session cleared. Sign in again when ready.");}
  });
  $("save-api").addEventListener("click",async()=>{
    try{apiBase=normalizedBase(apiInput.value.trim());apiInput.value=apiBase;session=null;$("session-panel").hidden=true;$("auth-panel").hidden=false;show("API URL updated for this page session. Checking service…");await checkService();}
    catch(error){show(error.message,"error");}
  });

  apiInput.value=apiBase;
  const params=new URLSearchParams(location.search);
  const reset=params.get("token");
  if(params.get("flow")==="reset" && reset){resetToken=reset;view("reset");}
  else if(params.get("flow")==="verify" && params.get("token")){$("verify-token").value=params.get("token");view("verify");}
  checkService();
  if("serviceWorker" in navigator && location.protocol==="https:") window.addEventListener("load",()=>navigator.serviceWorker.register("./sw.js").catch(()=>{}));
})();