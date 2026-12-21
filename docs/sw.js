/* JANUS-AOT v2.0.0 Content-Addressed Offline WASM & Shell Service Worker.
 *
 * 1. Cache-first for immutable content-addressed `.wasm?v=<8-hex-sha>` assets under
 *    CacheStorage (`janus-wasm-v2.0.0`) so repeat demo loads resolve in <20 ms.
 *    Every cached `.wasm` is still SHA-256 verified fail-closed by WebCrypto inside
 *    `loadWasmModule()` before `WebAssembly.instantiate()`.
 * 2. Network-first with offline cache fallback for same-origin shell assets
 *    (`index.html`, `.css`, `.js`, `.json`, `.txt`) so repeat offline page reloads
 *    succeed cleanly while live visits always receive fresh updates.
 *
 * License: Apache-2.0
 */
"use strict";

const CACHE_NAME = "janus-wasm-v2.0.0";
const VERSIONED_WASM_RE = /\/assets\/wasm\/[A-Za-z0-9_.-]+\.wasm$/;
const SHELL_ASSET_RE = /\/($|index\.html$|(?:styles|handhelds|gba)\.css$|favicon\.ico$|dist\/[A-Za-z0-9_.-]+\.(?:js|css)$|js\/[A-Za-z0-9_.-]+\.js$|data\/[A-Za-z0-9_.-]+\.(?:json|js)$|assets\/(?:janus-hero-die(?:-sm)?\.(?:jpg|webp)|janus-iommu-plate\.(?:jpg|webp)|favicon[^/]*|apple-touch-icon\.png|wasm\/SHA256SUMS\.txt)$)/;
const HEX8_RE = /^[a-f0-9]{8,64}$/i;

self.addEventListener("install", (event) => {
  event.waitUntil(self.skipWaiting());
});

self.addEventListener("activate", (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(
        keys
          .filter((k) => k.startsWith("janus-wasm-") && k !== CACHE_NAME)
          .map((k) => caches.delete(k))
      )
    ).then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (event) => {
  const req = event.request;
  if (!req || req.method !== "GET") return;
  let url;
  try {
    url = new URL(req.url);
  } catch (_) {
    return;
  }
  if (url.origin !== self.location.origin) return;
  const v = url.searchParams.get("v") || "";

  // 1. Content-addressed .wasm?v=<hex>: cache-first
  if (VERSIONED_WASM_RE.test(url.pathname) && HEX8_RE.test(v)) {
    event.respondWith(
      caches.open(CACHE_NAME).then(async (cache) => {
        const hit = await cache.match(req);
        if (hit && hit.ok) return hit;
        const resp = await fetch(req);
        if (resp && resp.ok && resp.status === 200) {
          try {
            await cache.put(req, resp.clone());
          } catch (_) {}
        }
        return resp;
      })
    );
    return;
  }

  // 2. Same-origin app shell & metadata: network-first with offline cache fallback
  if (SHELL_ASSET_RE.test(url.pathname)) {
    event.respondWith(
      caches.open(CACHE_NAME).then(async (cache) => {
        try {
          const resp = await fetch(req);
          if (resp && resp.ok && resp.status === 200) {
            try {
              await cache.put(req, resp.clone());
            } catch (_) {}
          }
          return resp;
        } catch (err) {
          const hit = await cache.match(req) || await cache.match(url.pathname);
          if (hit) return hit;
          throw err;
        }
      })
    );
  }
});
