// SPDX-License-Identifier: Apache-2.0
// Retire the original gallery cache without touching unrelated origin storage.
self.addEventListener("install", event => event.waitUntil(self.skipWaiting()));
self.addEventListener("activate", event => event.waitUntil((async () => {
  await caches.delete("janus-wasm-v2.0.0");
  await self.clients.claim();
  await self.registration.unregister();
})()));
