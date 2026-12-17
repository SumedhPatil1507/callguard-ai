/**
 * @file Same-origin static app-shell cache. Runtime detector analysis does not
 * use fetch or depend on a network connection.
 */
"use strict";

// Bump this semantic version whenever a deployed app-shell asset changes.
const CACHE_NAME = "callguard-v1.0.0";
const APP_FILES = [
  "/",
  "/index.html",
  "/manifest.json",
  "/css/style.css",
  "/icons/callguard-192.png",
  "/icons/callguard-512.png",
  "/js/scenarios.js",
  "/js/link-inspector.js",
  "/js/detector.js",
  "/js/i18n.js",
  "/js/ui.js"
];
const APP_PATHS = new Set(APP_FILES);

/** Cache all local app modules before activating the worker. */
self.addEventListener("install", function (event) {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then(function (cache) {
        const freshRequests = APP_FILES.map(function (file) {
          return new Request(new URL(file, self.location.origin), { cache: "reload" });
        });
        return cache.addAll(freshRequests);
      })
      .then(function () { return self.skipWaiting(); })
  );
});

/** Remove every prior CallGuard cache and take control of open pages. */
self.addEventListener("activate", function (event) {
  event.waitUntil(
    caches.keys()
      .then(function (names) {
        return Promise.all(names.filter(function (name) {
          return name.indexOf("callguard-") === 0 && name !== CACHE_NAME;
        }).map(function (name) { return caches.delete(name); }));
      })
      .then(function () { return self.clients.claim(); })
  );
});

/**
 * Revalidate allowlisted app files from the network first. Versioned install
 * caches and HTTP cache revalidation prevent a prior deployment's HTML/JS
 * from being used when a new deployment is reachable. The active version's
 * cache remains an offline fallback; missing scripts/styles never get HTML.
 */
self.addEventListener("fetch", function (event) {
  const request = event.request;
  const url = new URL(request.url);
  if (request.method !== "GET" || url.origin !== self.location.origin || !APP_PATHS.has(url.pathname)) return;

  event.respondWith(
    caches.open(CACHE_NAME).catch(function () { return null; }).then(function (cache) {
      return fetch(request, { cache: "no-cache" }).then(function (response) {
        if (!response || !response.ok) return response;
        if (!cache) return response;
        const copy = response.clone();
        return cache.put(request, copy)
          .catch(function () { /* Return the network response even if storage is unavailable. */ })
          .then(function () { return response; });
      }).catch(function () {
        const cachedRequest = cache ? cache.match(request).catch(function () { return null; }) : Promise.resolve(null);
        return cachedRequest.then(function (cached) {
          if (cached) return cached;
          const isDocument = url.pathname === "/" || url.pathname === "/index.html";
          const fallback = isDocument && cache
            ? cache.match("/index.html").catch(function () { return null; })
            : Promise.resolve(null);
          return fallback.then(function (cachedDocument) {
            return cachedDocument || new Response("This CallGuard file is not available offline. Reconnect and reload the app.", {
              status: 503,
              headers: { "Content-Type": "text/plain; charset=utf-8" }
            });
          });
        });
      });
    })
  );
});
