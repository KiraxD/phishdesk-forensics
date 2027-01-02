// sw.js — offline app shell for PhishDesk.
// Caches the static shell so the UI installs and opens on a phone offline.
// API responses are always network-first (never cache analyses).

const CACHE = "pfd-shell-v9";
// The text reader is about 9 MB, so it is kept apart from the shell: it is
// stored the first time somebody checks a screenshot and survives app updates.
const READER = "pfd-reader-v1";
const SHARED = "pfd-shared";
const SHELL = [
  "/",
  "/index.html",
  "/style.css",
  "/app.js",
  "/motion.js",
  "/brand.js",
  "/fonts/anek-latin.woff2",
  "/fonts/anek-devanagari.woff2",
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
  "/core/mime.js",
  "/core/advice.js",
  "/core/disguise.js",
  "/core/qr.js",
  "/core/complaint.js",
  "/features.js",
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
    caches.keys().then((keys) => Promise.all(keys.filter((k) => k !== CACHE && k !== READER && k !== SHARED).map((k) => caches.delete(k)))).then(() => self.clients.claim())
  );
});

// A share from another app arrives as a POST. It is parked in a cache on this
// device, the page reads it once and deletes it.
async function receiveShare(req) {
  const form = await req.formData();
  const cache = await caches.open(SHARED);
  const words = Object.fromEntries(["title", "text", "url"].map((k) => [k, String(form.get(k) || "")]));
  await cache.put("/shared/words", new Response(JSON.stringify(words)));
  const image = form.get("image");
  if (image && image.size) await cache.put("/shared/image", new Response(image));
  else await cache.delete("/shared/image");
  return Response.redirect("/share", 303);
}

self.addEventListener("fetch", (e) => {
  const req = e.request;
  if (req.method === "POST" && new URL(req.url).pathname === "/share") {
    e.respondWith(receiveShare(req));
    return;
  }
  if (req.method !== "GET") return;
  const url = new URL(req.url);
  if (url.origin !== location.origin) return;

  // API + share reports: network-first, no caching of dynamic data.
  if (url.pathname.startsWith("/api/") || url.pathname.startsWith("/r/")) {
    e.respondWith(fetch(req).catch(() => caches.match("/index.html")));
    return;
  }

  if (url.pathname.startsWith("/vendor/")) {
    e.respondWith(
      caches.open(READER).then(async (c) => {
        const hit = await c.match(req);
        if (hit) return hit;
        const resp = await fetch(req);
        if (resp.ok) c.put(req, resp.clone());
        return resp;
      })
    );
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
