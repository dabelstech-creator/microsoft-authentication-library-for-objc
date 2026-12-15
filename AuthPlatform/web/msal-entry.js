import { PublicClientApplication, BrowserCacheLocation } from "@azure/msal-browser";

// Redirect-based MSAL flows must retain their transaction state across the full-page
// navigation to Microsoft and back. SessionStorage is tab-scoped and is cleared when
// the tab closes; AuthPlatform's own server-issued session remains page-memory only.
window.AuthPlatformMSAL = Object.freeze({
  createClient: config => new PublicClientApplication({
    auth: config,
    cache: { cacheLocation: BrowserCacheLocation.SessionStorage, storeAuthStateInCookie: false },
    system: { allowRedirectInIframe: false }
  })
});
