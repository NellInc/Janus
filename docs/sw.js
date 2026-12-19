/* JANUS-AOT v1.6.0 Content-Addressed Offline WASM Service Worker.
 *
 * Caches ONLY immutable content-addressed `.wasm?v=<8-hex-sha>` assets under
 * CacheStorage (`janus-wasm-v1.6.0`) so repeat demo loads and offline replay
 * resolve in <20 ms while HTML, JS, CSS, JSON, and SHA256SUMS.txt remain live
 * network-first. Every cached response is still SHA-256 verified fail-closed
 * by WebCrypto inside `loadWasmModule()` before `WebAssembly.instantiate()`.
 *
 * License: Apache-2.0
 */
"use strict";

const CACHE_NAME = "janus-wasm-v1.6.0";
const VERSIONED_WASM_RE = /\/assets\/wasm\/[A-Za-z0-9_.-]+\.wasm$/;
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
  if (!VERSIONED_WASM_RE.test(url.pathname) || !HEX8_RE.test(v)) return;

  event.respondWith(
    caches.open(CACHE_NAME).then(async (cache) => {
      const hit = await cache.match(req);
      if (hit && hit.ok) return hit;
      const resp = await fetch(req);
      if (resp && resp.ok && resp.status === 200) {
        try {
          await cache.put(req, resp.clone());
        } catch (_) {
          // Quota or opaque response errors never block live execution.
        }
      }
      return resp;
    })
  );
});
