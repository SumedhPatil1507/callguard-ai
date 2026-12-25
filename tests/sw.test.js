"use strict";

const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const vm = require("node:vm");

function createWorker(fetchImplementation, cacheUnavailable) {
  const handlers = Object.create(null);
  const stored = new Map();
  const deletedCaches = [];
  const openedCaches = [];
  let claimCount = 0;
  let precachedFiles = [];
  let networkOptions = null;
  const cache = {
    addAll: async function (files) { precachedFiles = files.slice(); },
    match: async function (request) { return stored.get(typeof request === "string" ? request : request.url) || null; },
    put: async function (request, response) { stored.set(typeof request === "string" ? request : request.url, response); }
  };
  const caches = {
    open: async function () {
      if (cacheUnavailable) throw new Error("cache unavailable");
      openedCaches.push(arguments[0]);
      return cache;
    },
    keys: async function () { return ["callguard-shell-v3", "callguard-shell-v6", "callguard-v0.9.0", "callguard-v1.0.0", "callguard-v1.0.1", "callguard-v1.0.2", "unrelated-cache"]; },
    delete: async function (name) { deletedCaches.push(name); return name.indexOf("callguard-") === 0; }
  };
  const self = {
    location: { origin: "https://callguard.test" },
    clients: { claim: async function () { claimCount += 1; } },
    skipWaiting: async function () {},
    addEventListener: function (name, handler) { handlers[name] = handler; }
  };
  const source = fs.readFileSync(require.resolve("../sw.js"), "utf8");
  vm.runInNewContext(source, {
    self: self,
    caches: caches,
    fetch: function (request, options) {
      networkOptions = options || null;
      return fetchImplementation(request, options);
    },
    Request: Request,
    URL: URL,
    Response: Response,
    Promise: Promise,
    Set: Set
  });
  return {
    handlers: handlers,
    stored: stored,
    deletedCaches: deletedCaches,
    openedCaches: openedCaches,
    get claimCount() { return claimCount; },
    get precachedFiles() { return precachedFiles; },
    get networkOptions() { return networkOptions; }
  };
}

test("service worker precaches only the local app shell and refreshes assets before cache fallback", async function () {
  let online = true;
  const worker = createWorker(async function () {
    if (!online) throw new Error("offline");
    return new Response("fresh HTML", { status: 200 });
  });

  let installPromise;
  worker.handlers.install({ waitUntil: function (promise) { installPromise = promise; } });
  await installPromise;
  assert.equal(worker.openedCaches[0], "callguard-v1.0.2", "the app shell should use its semantic release cache name");
  assert.equal(worker.precachedFiles.map(function (request) { return new URL(request.url).pathname; }).join(","), ["/", "/index.html", "/manifest.json", "/css/style.css", "/icons/callguard-192.png", "/icons/callguard-512.png", "/js/scenarios.js", "/js/link-inspector.js", "/js/detector.js", "/js/i18n.js", "/js/ui.js"].join(","));
  assert.ok(worker.precachedFiles.every(function (request) { return request.cache === "reload"; }), "install should bypass HTTP cache for every shell asset");

  let activationPromise;
  worker.handlers.activate({ waitUntil: function (promise) { activationPromise = promise; } });
  await activationPromise;
  assert.deepEqual(worker.deletedCaches, ["callguard-shell-v3", "callguard-shell-v6", "callguard-v0.9.0", "callguard-v1.0.0", "callguard-v1.0.1"]);
  assert.equal(worker.claimCount, 1, "the activated worker should claim existing clients once");

  let responsePromise;
  worker.handlers.fetch({
    request: { method: "GET", url: "https://callguard.test/index.html" },
    respondWith: function (promise) { responsePromise = promise; }
  });
  assert.equal(await (await responsePromise).text(), "fresh HTML");
  assert.equal(worker.networkOptions.cache, "no-cache", "online app-shell requests should revalidate");

  online = false;
  worker.handlers.fetch({
    request: { method: "GET", url: "https://callguard.test/index.html" },
    respondWith: function (promise) { responsePromise = promise; }
  });
  assert.equal(await (await responsePromise).text(), "fresh HTML");
});

test("service worker ignores non-GET, other-origin, and non-allowlisted requests", function () {
  const worker = createWorker(async function () { throw new Error("must not fetch"); });
  for (const request of [
    { method: "POST", url: "https://callguard.test/index.html" },
    { method: "GET", url: "https://other.test/index.html" },
    { method: "GET", url: "https://cdn.jsdelivr.net/npm/tesseract.js@7.0.0/dist/worker.min.js" },
    { method: "GET", url: "https://tessdata.projectnaptha.com/4.0.0/eng.traineddata.gz" },
    { method: "GET", url: "https://callguard.test/private.json" }
  ]) {
    let intercepted = false;
    worker.handlers.fetch({ request: request, respondWith: function () { intercepted = true; } });
    assert.equal(intercepted, false);
  }
});

test("service worker keeps online assets available when CacheStorage fails", async function () {
  const worker = createWorker(async function () { return new Response("network copy", { status: 200 }); }, true);
  let responsePromise;
  worker.handlers.fetch({
    request: { method: "GET", url: "https://callguard.test/js/ui.js" },
    respondWith: function (promise) { responsePromise = promise; }
  });
  assert.equal(await (await responsePromise).text(), "network copy");
});
