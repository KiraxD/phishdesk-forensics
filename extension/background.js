// background.js — service worker for the PhishDesk extension.
//
// One job: take the message fields a content script extracted, post them to
// PhishDesk's /api/quick endpoint, and hand the compact verdict back. The
// request is made here rather than in the page so the page's own network and
// CORS rules never apply, and so the answer can be cached per message while the
// user moves between threads.

const DEFAULT_ENDPOINT = "https://phishdesk-forensics.embarko.app";

async function endpoint() {
  const { phishdeskEndpoint } = await chrome.storage.sync.get({ phishdeskEndpoint: DEFAULT_ENDPOINT });
  return String(phishdeskEndpoint || DEFAULT_ENDPOINT).replace(/\/+$/, "");
}

// Small in-memory cache so re-rendering a thread does not re-post the same
// message. Keyed by a cheap digest of the fields that matter.
const cache = new Map();
const CACHE_MAX = 40;

function keyFor(payload) {
  const basis = [payload.from, payload.subject, (payload.text || "").slice(0, 240), (payload.html || "").slice(0, 240)].join("\u0000");
  let h = 5381;
  for (let i = 0; i < basis.length; i++) h = ((h << 5) + h + basis.charCodeAt(i)) | 0;
  return String(h);
}

async function analyze(payload) {
  const key = keyFor(payload);
  if (cache.has(key)) return cache.get(key);

  const base = await endpoint();
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 20000);
  try {
    const res = await fetch(`${base}/api/quick`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      signal: controller.signal,
      body: JSON.stringify({
        from: payload.from || "",
        to: payload.to || "",
        replyTo: payload.replyTo || "",
        subject: payload.subject || "",
        text: payload.text || "",
        html: payload.html || "",
        headers: payload.headers || undefined,
        source: payload.source || "webmail",
      }),
    });
    if (!res.ok) {
      const detail = await res.text().catch(() => "");
      return { ok: false, error: `PhishDesk answered ${res.status}${detail ? `: ${detail.slice(0, 160)}` : ""}` };
    }
    const data = await res.json();
    if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value);
    cache.set(key, data);
    return data;
  } catch (e) {
    const reason = e?.name === "AbortError" ? "PhishDesk took too long to answer" : `Could not reach PhishDesk (${e?.message || "network error"})`;
    return { ok: false, error: reason };
  } finally {
    clearTimeout(timer);
  }
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.type === "phishdesk:analyze") {
    analyze(msg.payload || {}).then(sendResponse);
    return true; // keep the channel open for the async reply
  }
  if (msg?.type === "phishdesk:endpoint") {
    endpoint().then((base) => sendResponse({ endpoint: base }));
    return true;
  }
  return false;
});

// Clicking the toolbar icon opens the options page, where the endpoint and a
// connection test live. There is no popup: the banner is the whole interface.
chrome.action.onClicked.addListener(() => chrome.runtime.openOptionsPage());
