// sw.js — offline app shell for Phishing Forensics Desk.
// Caches the static shell so the UI installs and opens on a phone offline.
// API responses are always network-first (never cache analyses).

const CACHE = "pfd-shell-v7";
const SHELL = [
  "/",
  "/index.html",
  "/style.css",
  "/app.js",
  "/motion.js",
  "/core/analyzer.js",
  "/core/parser.js",
  "/core/links.js",
  "/core/attachments.js",
  "/core/auth.js",
  "/core/scams.js",
  "/core/defang.js",
  "/core/homoglyph.js",
  "/core/ioc.js",
  "/core/summary.js",
  "/core/samples.js",
  "/core/brands.js",
  "/core/netrep.js",
  "/core/transport.js",
  "/core/content.js",
  "/core/knownbad.js",
  "/core/history.js",
  "/manifest.webmanifest",
  "/icons/favicon.svg",
  "/icons/icon-192.png",
  "/icons/icon-512.png",
];

self.addEventListener("install", (e) => {
  e.waitUntil(caches.open(CACHE).then((c) => c.addAll(SHELL)).then(() => self.skipWaiting()));
});

self.addEventListener("activate", (e) => {
  e.waitUntil(
    caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE).map((k) => caches.delete(k)))).then(() => self.clients.claim())
  );
});

self.addEventListener("fetch", (e) => {
  const req = e.request;
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== location.origin) return;

  // API + share reports: network-first, no caching of dynamic data.
  if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/r/")) {
    e.respondWith(fetch(req).catch(() => caches.match("/index.html")));
    return;
  }

  // Static shell: cache-first, fall back to network, then shell for navigations.
  e.respondWith(
    caches.match(req).then((hit) => {
      if (hit) return hit;
      return fetch(req)
        .then((resp) => {
          if (resp.ok && (url.pathname.startsWith("/icons/") || SHELL.includes(url.pathname))) {
            const copy = resp.clone();
            caches.open(CACHE).then((c) => c.put(req, copy));
          }
          return resp;
        })
        .catch(() => (req.mode === "navigate" ? caches.match("/index.html") : Response.error()));
    })
  );
});
