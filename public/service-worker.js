
const CACHE_NAME = "asd-admin-v2";

const APP_FILES = [
  "/admin.html",
  "/admin",
  "/manifest.json",
  "/apni-sasti-dukan-logo.png"
];

self.addEventListener("install", event => {
  event.waitUntil(
    caches.open(CACHE_NAME).then(async cache => {
      for (const file of APP_FILES) {
        try {
          const response = await fetch(file);
          if (response.ok) {
            await cache.put(file, response);
          }
        } catch (error) {
          console.log("Cache file skipped:", file);
        }
      }
    })
  );

  self.skipWaiting();
});

self.addEventListener("activate", event => {
  event.waitUntil(
    caches.keys().then(keys =>
      Promise.all(
        keys
          .filter(key => key !== CACHE_NAME)
          .map(key => caches.delete(key))
      )
    )
  );

  self.clients.claim();
});

self.addEventListener("fetch", event => {
  const request = event.request;
  const url = new URL(request.url);

  if (request.method !== "GET") return;
  if (url.origin !== self.location.origin) return;
  if (url.pathname.startsWith("/api/")) return;

  if (request.mode === "navigate") {
    event.respondWith(
      fetch(request)
        .then(response => {
          if (response.ok) {
            const copy = response.clone();
            caches.open(CACHE_NAME).then(cache =>
              cache.put(request, copy)
            );
          }
          return response;
        })
        .catch(async () => {
          const cached = await caches.match(request);
          if (cached) return cached;

          return caches.match("/admin.html");
        })
    );
    return;
  }

  event.respondWith(
    fetch(request).catch(async () => {
      return await caches.match(request) ||
        new Response("Offline: File not available.", {
          status: 503
        });
    })
  );
});
