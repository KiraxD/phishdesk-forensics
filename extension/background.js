// background.js — service worker for the PhishDesk extension.
//
// One job: take the message fields a content script extracted, run the shared
// engine on them here, and hand the compact verdict back. Nothing is sent
// anywhere: the engine is bundled into vendor/core.mjs from core/ at the repo
// root, so the extension runs exactly the rules the web app and the tests use.
// The analysis happens in the worker rather than the page so the page's own
// network and CORS rules never apply, and so the answer can be cached per
// message while the user moves between threads.

import { analyze, narrate, parseEmail, updateRecord, senderKey, findPrior } from "./vendor/core.mjs";

const cache = new Map();
const CACHE_MAX = 40;

function keyFor(payload) {
  const basis = [payload.from, payload.subject, (payload.text || "").slice(0, 240), (payload.html || "").slice(0, 240)].join("\u0000");
  let h = 5381;
  for (let i = 0; i < basis.length; i++) h = ((h << 5) + h + basis.charCodeAt(i)) | 0;
  return String(h);
}

/** Build a raw message from what the content script could read. */
function toRaw(p) {
  const headers = [];
  if (p.from) headers.push(`From: ${p.from}`);
  if (p.to) headers.push(`To: ${p.to}`);
  if (p.replyTo) headers.push(`Reply-To: ${p.replyTo}`);
  if (p.subject) headers.push(`Subject: ${p.subject}`);
  if (p.headers && typeof p.headers === "string" && p.headers.trim()) headers.push(p.headers.trim());
  const body = p.html || p.text || "";            // the HTML already holds the text
  if (!headers.length) return body;               // body only: the parser handles it
  return `${headers.join("\n")}\n\n${body}`;
}

function compact(result, payload) {
  // The banner wants the same shape the server used to send: verdict,
  // confidence, a one-line auth summary, and up to three reasons.
  const top = (result.findings || [])
    .filter((f) => f.weight > 0)
    .sort((a, b) => b.weight - a.weight)
    .slice(0, 3)
    .map((f) => ({ title: f.title || f.id, weight: f.weight }));
  const scam = result.scam?.primary
    ? { name: result.scam.primary.name, hits: (result.scam.primary.hits || []).slice(0, 3) }
    : null;
  const signals = (result.findings || []).filter((f) => f.weight > 0).length;
  return {
    ok: true,
    signals,
    history: result.history ? result.history.isFirst ? "first contact" : "seen before" : "",
    verdict: result.verdict,
    confidence: result.confidence,
    score: result.score,
    auth: {
      spf: result.authSummary?.spf?.result,
      dkim: result.authSummary?.dkim?.result,
      dmarc: result.authSummary?.dmarc?.result,
      known: Boolean(result.authSummary?.any),
    },
    reasons: top,
    scam,
    summary: result.summary?.lines || [],
    reportUrl: null,          // no server copy exists; the check is local
    local: true,
    source: payload.source || "webmail",
  };
}

// The sender's own history lives in extension storage, on this machine, and is
// passed into the engine as evidence. It holds counts and a pressure average
// only: no message bodies, no subjects.
const SENDER_KEY = "phishdesk:senders";
const SENDER_MAX = 200;

async function senderStore() {
  try {
    const got = await chrome.storage.local.get(SENDER_KEY);
    return got[SENDER_KEY] || {};
  } catch {
    return {};
  }
}

async function analyzePayload(payload) {
  const key = keyFor(payload);
  if (cache.has(key)) return cache.get(key);
  try {
    const raw = toRaw(payload);
    let prior = null;
    let parsed = null;
    try {
      parsed = parseEmail(raw);
      const sk = senderKey(parsed.from?.address);
      if (sk) prior = findPrior(await senderStore(), parsed.from.address, parsed.from.display);
    } catch { /* unparseable still gets analysed */ }

    // The mail page does not show transport headers, so their absence says nothing.
    const result = analyze(raw, {}, { quick: true, ...(prior ? { history: prior } : {}) });
    result.summary = narrate(result);
    const out = compact(result, payload);

    // Record the sender for the next message from them.
    try {
      const sk = senderKey(parsed?.from?.address);
      if (sk) {
        const store = await senderStore();
        const linkDomains = [...new Set((result.links || []).map((l) => l.registrable).filter(Boolean))];
        const moneyRequest = (result.findings || []).some((f) =>
          ["content-walletAddress", "content-upiVpa", "content-upiCollect", "content-paymentAccountRequest", "content-bec"].includes(f.id)
        );
        store[sk] = updateRecord(store[sk] || null, {
          fromAddress: parsed?.from?.address,
          fromName: parsed?.from?.display,
          fromDomain: parsed?.from?.domain,
          linkDomains,
          pressureCount: (result.pressureHits || []).length,
          moneyRequest,
          verdict: result.verdict,
        });
        const keys = Object.keys(store);
        if (keys.length > SENDER_MAX) {
          keys.sort((a, b) => (store[a].lastSeen || 0) - (store[b].lastSeen || 0));
          for (const k of keys.slice(0, keys.length - SENDER_MAX)) delete store[k];
        }
        await chrome.storage.local.set({ [SENDER_KEY]: store });
      }
    } catch { /* history is a bonus, never a reason to fail a scan */ }

    if (cache.size >= CACHE_MAX) cache.delete(cache.keys().next().value);
    cache.set(key, out);
    return out;
  } catch (e) {
    return { ok: false, error: `The local check failed (${e?.message || "unknown error"})` };
  }
}

chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg?.type === "phishdesk:analyze") {
    // The engine runs in-process; storage makes the answer asynchronous, so the
    // channel stays open until it is ready.
    analyzePayload(msg.payload || {}).then(sendResponse, (e) =>
      sendResponse({ ok: false, error: `The local check failed (${e?.message || "unknown error"})` })
    );
    return true;
  }
  if (msg?.type === "phishdesk:engine") {
    sendResponse({ local: true, version: chrome.runtime.getManifest().version });
    return false;
  }
  return false;
});

// Clicking the toolbar icon opens the options page, which now just explains
// that the check is local and offers a self-test. There is no popup: the banner
// is the whole interface.
chrome.action.onClicked.addListener(() => chrome.runtime.openOptionsPage());
