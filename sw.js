/**
 * ==========================================================================
 * SHREE SWAMINARAYAN GURUKUL INTERNATIONAL SCHOOL • BHARUCH
 * Upasthiti (उपस्थिति) — SmartGuard Hardened PWA Service Worker (sw.js)
 * ==========================================================================
 * Multi-Layer Caching & Security Architecture (100% Pure English):
 *  - Layer 1 (Navigation / HTML): Network-First with Cached Shell & Built-in
 *            Offline Fallback Page
 *  - Layer 2 (Core JS / CSS / Manifest): Stale-While-Revalidate + Strict
 *            MIME-Type Guard (blocks caching HTML 404/500 pages as scripts)
 *  - Layer 3 (Icons / Static Media): Cache-First with Bounded Quota Pruning
 *  - Security Shield: Strict Origin & Hostname Allowlist, Never Caches
 *    Google Apps Script / Drive / Auth API Calls, Safe Resilient Precaching
 *  - Enterprise Controls: Message Bus (GET_SW_STATUS, SKIP_WAITING,
 *    CLEAR_ALL_CACHES) & Background Sync Event Bridge
 * ==========================================================================
 */

const SW_VERSION = "upasthiti-smartguard-v10";
const STATIC_CACHE = `${SW_VERSION}-static`;
const RUNTIME_CACHE = `${SW_VERSION}-runtime`;
const MAX_RUNTIME_ENTRIES = 60;

// Core application shell & modules (precached resiliently without failing on optional missing files)
const CORE_ASSETS = [
  "./",
  "./index.html",
  "./style.css",
  "./api.js",
  "./admin.js",
  "./employee.js",
  "./kiosk.js",
  "./manifest.json",
  "./icons/gurukul-logo.jpg",
  "./icons/gurukul-emblem.png",
  "./icons/icon.svg"
];

// External API hosts that must NEVER be cached by the Service Worker
const BYPASS_HOSTS = new Set([
  "script.google.com",
  "script.googleusercontent.com",
  "drive.google.com",
  "docs.google.com"
]);

// --------------------------------------------------------------------------
// 1. INSTALL — RESILIENT PER-ASSET PRECACHING
// --------------------------------------------------------------------------
self.addEventListener("install", event => {
  event.waitUntil(
    (async () => {
      const cache = await caches.open(STATIC_CACHE);
      await Promise.allSettled(
        CORE_ASSETS.map(async assetUrl => {
          try {
            const req = new Request(assetUrl, { cache: "reload" });
            const res = await fetch(req);
            if (res && res.ok && res.type === "basic") {
              await cache.put(assetUrl, res);
            }
          } catch (_) {
            // Skip unavailable optional modules (e.g., if standalone GeoAttend lacks admin.js)
          }
        })
      );
      await self.skipWaiting();
    })()
  );
});

// --------------------------------------------------------------------------
// 2. ACTIVATE — CLEAN UP LEGACY CACHES & CLAIM CLIENTS SAFELY
// --------------------------------------------------------------------------
self.addEventListener("activate", event => {
  event.waitUntil(
    (async () => {
      const keys = await caches.keys();
      await Promise.all(
        keys
          .filter(k => k !== STATIC_CACHE && k !== RUNTIME_CACHE)
          .map(k => caches.delete(k))
      );
      await self.clients.claim();
    })()
  );
});

// --------------------------------------------------------------------------
// 3. SECURITY & CACHE VALIDATION HELPERS
// --------------------------------------------------------------------------
function isValidCacheableResponse(req, res) {
  if (!res || !res.ok || res.status !== 200 || res.type !== "basic") {
    return false;
  }
  const ct = (res.headers.get("content-type") || "").toLowerCase();
  const pathname = new URL(req.url).pathname.toLowerCase();

  // Prevent cache-poisoning: never cache HTML error pages under .js / .css / .json URLs
  if (pathname.endsWith(".js") && !ct.includes("javascript") && !ct.includes("ecmascript")) {
    return false;
  }
  if (pathname.endsWith(".css") && !ct.includes("text/css")) {
    return false;
  }
  if (pathname.endsWith(".json") && !ct.includes("json")) {
    return false;
  }
  return true;
}

async function trimCache(cacheName, maxItems) {
  const cache = await caches.open(cacheName);
  const keys = await cache.keys();
  if (keys.length <= maxItems) return;
  const excess = keys.length - maxItems;
  for (let i = 0; i < excess; i++) {
    await cache.delete(keys[i]);
  }
}

function buildOfflineFallbackResponse() {
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>Offline • Upasthiti</title>
  <style>
    body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;font-family:system-ui,sans-serif;background:#0f172a;color:#f8fafc;padding:20px;text-align:center;}
    .box{max-width:380px;padding:28px;border-radius:18px;background:rgba(30,41,59,.9);border:1px solid rgba(6,182,212,.45);}
    h2{margin:0 0 8px;color:#67e8f9;}
    p{font-size:.9rem;color:#cbd5e1;line-height:1.5;}
    button{margin-top:14px;padding:10px 18px;border:none;border-radius:10px;background:#ea580c;color:#fff;font-weight:700;cursor:pointer;}
  </style>
</head>
<body>
  <div class="box">
    <h2>📴 Connection Unavailable</h2>
    <p>Upasthiti could not reach the network and this page is not cached yet. Reconnect to Wi-Fi or mobile data and retry.</p>
    <button onclick="location.reload()">🔄 Retry Connection</button>
  </div>
</body>
</html>`;
  return new Response(html, {
    status: 503,
    headers: { "Content-Type": "text/html; charset=utf-8" }
  });
}

// --------------------------------------------------------------------------
// 4. MULTI-LAYER FETCH INTERCEPTOR
// --------------------------------------------------------------------------
self.addEventListener("fetch", event => {
  const req = event.request;
  if (req.method !== "GET") return;

  let url;
  try {
    url = new URL(req.url);
  } catch (_) {
    return;
  }

  // Strictly process HTTP/HTTPS same-origin requests; bypass external APIs
  if (url.protocol !== "http:" && url.protocol !== "https:") return;
  if (BYPASS_HOSTS.has(url.hostname)) return;
  if (url.origin !== self.location.origin) return;

  const path = url.pathname.toLowerCase();

  // Layer 1: HTML / Navigation -> Network-First (ensures latest security updates)
  if (req.mode === "navigate" || path.endsWith(".html") || path === "/") {
    event.respondWith(
      (async () => {
        try {
          const networkRes = await fetch(req);
          if (isValidCacheableResponse(req, networkRes)) {
            const cache = await caches.open(STATIC_CACHE);
            cache.put(req, networkRes.clone());
          }
          return networkRes;
        } catch (_) {
          const cached = (await caches.match(req)) || (await caches.match("./index.html"));
          return cached || buildOfflineFallbackResponse();
        }
      })()
    );
    return;
  }

  // Layer 2: JS / CSS / Manifest -> Stale-While-Revalidate (fast load + background update)
  if (path.endsWith(".js") || path.endsWith(".css") || path.endsWith(".json")) {
    event.respondWith(
      (async () => {
        const cached = await caches.match(req);
        const fetchPromise = fetch(req)
          .then(async networkRes => {
            if (isValidCacheableResponse(req, networkRes)) {
              const cache = await caches.open(STATIC_CACHE);
              await cache.put(req, networkRes.clone());
            }
            return networkRes;
          })
          .catch(() => null);

        if (cached) {
          event.waitUntil(fetchPromise);
          return cached;
        }
        const netRes = await fetchPromise;
        return netRes || new Response("Offline asset unavailable", { status: 503 });
      })()
    );
    return;
  }

  // Layer 3: Icons & Static Media -> Cache-First with Bounded Runtime Cache
  event.respondWith(
    (async () => {
      const cached = await caches.match(req);
      if (cached) return cached;
      try {
        const res = await fetch(req);
        if (isValidCacheableResponse(req, res)) {
          const cache = await caches.open(RUNTIME_CACHE);
          await cache.put(req, res.clone());
          event.waitUntil(trimCache(RUNTIME_CACHE, MAX_RUNTIME_ENTRIES));
        }
        return res;
      } catch (_) {
        return new Response("", { status: 504 });
      }
    })()
  );
});

// --------------------------------------------------------------------------
// 5. BACKGROUND SYNC & SECURE CLIENT MESSAGE BUS
// --------------------------------------------------------------------------
self.addEventListener("sync", event => {
  if (event.tag === "gurukul-sync-attendance") {
    event.waitUntil(
      (async () => {
        const clientsList = await self.clients.matchAll({ type: "window" });
        clientsList.forEach(client => client.postMessage({ type: "FLUSH_OFFLINE_QUEUE" }));
      })()
    );
  }
});

self.addEventListener("message", event => {
  const msg = event.data || {};
  if (msg.type === "SKIP_WAITING") {
    self.skipWaiting();
    return;
  }

  if (msg.type === "CLEAR_ALL_CACHES") {
    event.waitUntil(
      (async () => {
        const keys = await caches.keys();
        await Promise.all(keys.map(k => caches.delete(k)));
        if (event.ports && event.ports[0]) {
          event.ports[0].postMessage({ ok: true, cleared: keys.length });
        }
      })()
    );
    return;
  }

  if (msg.type === "GET_SW_STATUS") {
    event.waitUntil(
      (async () => {
        const staticCache = await caches.open(STATIC_CACHE);
        const runtimeCache = await caches.open(RUNTIME_CACHE);
        const staticKeys = await staticCache.keys();
        const runtimeKeys = await runtimeCache.keys();
        if (event.ports && event.ports[0]) {
          event.ports[0].postMessage({
            version: SW_VERSION,
            staticAssetsCached: staticKeys.length,
            runtimeAssetsCached: runtimeKeys.length
          });
        }
      })()
    );
  }
});
