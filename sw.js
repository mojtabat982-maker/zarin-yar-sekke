// Online-only service worker: no offline cache. Network is required for app data and pricing.
self.addEventListener('install',e=>self.skipWaiting());
self.addEventListener('activate',e=>e.waitUntil(self.clients.claim()));
self.addEventListener('fetch',e=>{ /* let requests use the network normally */ });
