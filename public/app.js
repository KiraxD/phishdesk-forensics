// app.js — PhishDesk (presentation layer).
// One router + one component set serve both design directions:
// Light and dark differ only by CSS tokens (a class on #root). The phone's setting
// decides until somebody presses the switch; old "/b" links still open.

import { analyze } from "/core/analyzer.js";
import { parseEmail } from "/core/parser.js";
import { updateRecord, senderKey, findPrior } from "/core/history.js";
import { extractImages } from "/core/mime.js";
import { narrate } from "/core/summary.js";
import { SAMPLES, getSample } from "/core/samples.js";
import { buildIOCs, iocsToCsv } from "/core/ioc.js";
import * as M from "/motion.js";
import { mark } from "/brand.js";
import { readPicture, qrInImages, paidHtml, wirePaid, drawCard } from "/features.js";

const root = document.getElementById("root");
const toastEl = document.getElementById("toast");
const themeMeta = document.getElementById("themeColor");

const state = { report: null, direction: "a", land: false };
// Last numbers rolled, so a re-render only animates the digits that changed.
const lastNums = { confidence: null, score: null };

// ---------- local history (this device only) ----------
const HISTORY_KEY = "pfd:history";
const HISTORY_MAX = 25;
function historyList() {
  try { return JSON.parse(localStorage.getItem(HISTORY_KEY) || "[]"); } catch { return []; }
}
function historySave(rep) {
  const all = historyList().filter((r) => r.id !== rep.id);
  all.unshift(rep);
  try { localStorage.setItem(HISTORY_KEY, JSON.stringify(all.slice(0, HISTORY_MAX))); } catch {}
}
function historyGet(id) { return historyList().find((r) => r.id === id) || null; }

// ---------- sender history (this device only) ----------
// Keyed by From address, holding counts and a pressure average — never message
// text. It is what lets a third message from a known sender be compared with the
// first two; nothing here leaves the browser.
const SENDER_KEY = "pfd:senders";
const SENDER_MAX = 200;
function senderStore() {
  try { return JSON.parse(localStorage.getItem(SENDER_KEY) || "{}"); } catch { return {}; }
}
function senderSave(map) {
  try { localStorage.setItem(SENDER_KEY, JSON.stringify(map)); } catch {}
}
function newLocalId() {
  return (crypto.randomUUID && crypto.randomUUID()) || `r${Date.now().toString(36)}${Math.random().toString(36).slice(2, 8)}`;
}

// ---------- helpers ----------
const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmtDate = (iso) => { try { return new Date(iso).toLocaleDateString(undefined, { month: "short", day: "numeric", year: "numeric" }) + " · " + new Date(iso).toLocaleTimeString(undefined, { hour: "numeric", minute: "2-digit" }); } catch { return iso; } };

function toast(msg) {
  toastEl.textContent = msg;
  toastEl.classList.add("show");
  clearTimeout(toast._t);
  toast._t = setTimeout(() => toastEl.classList.remove("show"), 2200);
}

async function api(path, opts) {
  const r = await fetch(path, opts);
  const ct = r.headers.get("content-type") || "";
  const data = ct.includes("json") ? await r.json() : await r.text();
  if (!r.ok) throw new Error((data && data.error) || `Request failed (${r.status})`);
  return data;
}

// minimal flat line icons (no fills, no glow)
const I = {
  shield: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 3l7 3v5.5c0 4.3-2.9 7.9-7 9-4.1-1.1-7-4.7-7-9V6l7-3z"/><path d="M9.3 12l1.9 1.9 3.5-3.8"/></svg>',
  upload: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M12 15V5M8.5 8.5L12 5l3.5 3.5"/><path d="M5 15v3a1 1 0 001 1h12a1 1 0 001-1v-3"/></svg>',
  arrow: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M5 12h14M13 6l6 6-6 6"/></svg>',
  search: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><circle cx="11" cy="11" r="7"/><path d="M20 20l-3.6-3.6"/></svg>',
  share: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4 12v7a1 1 0 001 1h14a1 1 0 001-1v-7"/><path d="M12 15V4M8.5 7.5L12 4l3.5 3.5"/></svg>',
  mail: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><rect x="3" y="5" width="18" height="14" rx="2"/><path d="M4 7l8 6 8-6"/></svg>',
  image: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.6" stroke-linecap="round" stroke-linejoin="round"><path d="M4 9V6a2 2 0 012-2h3M15 4h3a2 2 0 012 2v3M20 15v3a2 2 0 01-2 2h-3M9 20H6a2 2 0 01-2-2v-3"/><path d="M8 10h8M8 14h5"/></svg>',
  sun: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round"><circle cx="12" cy="12" r="4.2"/><path d="M12 2.8v2.4M12 18.8v2.4M2.8 12h2.4M18.8 12h2.4M5.5 5.5l1.7 1.7M16.8 16.8l1.7 1.7M5.5 18.5l1.7-1.7M16.8 7.2l1.7-1.7"/></svg>',
  moon: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round"><path d="M20 14.2A8.3 8.3 0 1 1 9.8 4a6.6 6.6 0 0 0 10.2 10.2z"/></svg>',
  link: '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round"><path d="M9 15l6-6"/><path d="M11 6l1-1a4 4 0 015.6 5.6l-2 2"/><path d="M13 18l-1 1A4 4 0 016.4 13.4l2-2"/></svg>',
};

const TABS = [
  { key: "intake", route: "/", label: "Check" },
  { key: "verdict", route: "/verdict", label: "Verdict", needsReport: true },
  { key: "headers", route: "/analysis", label: "Headers", needsReport: true },
  { key: "links", route: "/links", label: "Links", needsReport: true },
  { key: "history", route: "/history", label: "History" },
];

// ---------- routing ----------
const THEME_KEY = "pfd:theme";
const systemDark = window.matchMedia("(prefers-color-scheme: dark)");
function theme() {
  let saved = null;
  try { saved = localStorage.getItem(THEME_KEY); } catch { /* follow the system */ }
  return saved === "light" ? "a" : saved === "dark" ? "b" : systemDark.matches ? "b" : "a";
}
systemDark.addEventListener("change", () => render());

function parseLocation() {
  const path = location.pathname.replace(/^\/b(?=\/|$)/, "") || "/";
  return { direction: theme(), inner: path };
}
const base = () => "";

function go(route, replace = false) {
  const target = route === "/" ? base(state.direction) || "/" : base(state.direction) + route;
  if (replace) history.replaceState({}, "", target);
  else history.pushState({}, "", target);
  render();
}

window.addEventListener("popstate", render);
document.addEventListener("click", (e) => {
  const nav = e.target.closest("[data-go]");
  if (nav && !nav.hasAttribute("disabled")) { e.preventDefault(); go(nav.getAttribute("data-go")); return; }
  const sw = e.target.closest("[data-switch]");
  if (sw) {
    e.preventDefault();
    try { localStorage.setItem(THEME_KEY, theme() === "b" ? "light" : "dark"); } catch { /* lasts until reload */ }
    render();
  }
});

document.addEventListener("click", async (e) => {
  const cp = e.target.closest("[data-copy]");
  if (!cp) return;
  e.preventDefault();
  const value = cp.getAttribute("data-copy");
  try {
    await navigator.clipboard.writeText(value);
    toast("Copied");
  } catch {
    toast(value);
  }
});

// ---------- chrome ----------
function chrome(active, { showNav = true } = {}) {
  const dark = state.direction === "b";
  // Verdict, Headers and Links exist once there is a report; before that they
  // would only be three things that do not work.
  const tabs = TABS.filter((t) => !t.needsReport || state.report);
  const navHtml = showNav ? `<nav class="nav">${tabs.map((t) =>
    `<button data-go="${t.route}" class="${active === t.key ? "active" : ""}" ${active === t.key ? 'aria-current="page"' : ""}>${t.label}</button>`
  ).join("")}<span class="nav-pill" aria-hidden="true"></span></nav>` : "";
  return `
    <header class="topbar">
      <a class="logo" href="/" data-go="/" aria-label="PhishDesk, check a message">${mark('aria-hidden="true"')}<span>PhishDesk</span></a>
      <button class="theme" data-switch aria-label="Switch to ${dark ? "light" : "dark"} colours">${dark ? I.sun : I.moon}</button>
    </header>
    ${navHtml}
  `;
}

const foot = () => `<footer class="foot">${mark('aria-hidden="true"')}<span>PhishDesk checks messages on your device. It can be wrong, so when money is involved, call someone you trust.</span></footer>`;

function paint(active, bodyHtml, opts) {
  // The direction class goes on <body> (so its themed background resolves) and
  // on #root (so the token overrides also apply to the subtree + the toast).
  const cls = state.direction === "b" ? "dir-b" : "";
  document.body.className = cls;
  root.className = cls;
  themeMeta.setAttribute("content", state.direction === "b" ? "#191334" : "#dfe9f3");
  root.innerHTML = `<div class="shell">${chrome(active, opts)}<main>${bodyHtml}</main>${foot()}</div>`;
  M.afterPaint();
  window.scrollTo(0, 0);
}

async function render() {
  const { direction, inner } = parseLocation();
  state.direction = direction;

  if (inner === "/share") return renderShared();
  if (inner === "/paid") return renderPaid();

  const reportMatch = inner.match(/^\/r\/(.+)$/);
  if (reportMatch) return renderReport(reportMatch[1]);

  if (!state.report) { try { loadReport(sessionStorage.getItem("pfd:lastId")); } catch { /* nothing checked yet */ } }

  let active = "intake";
  if (inner === "/analysis") active = "headers";
  else if (inner === "/links") active = "links";
  else if (inner === "/verdict") active = "verdict";
  else if (inner === "/history") active = "history";

  if (["verdict", "headers", "links"].includes(active) && !state.report) {
    const stored = sessionStorage.getItem("pfd:lastId");
    if (stored) { try { await loadReport(stored); } catch {} }
    if (!state.report) return go("/", true);
  }

  if (active === "intake") renderIntake();
  else if (active === "verdict") renderVerdict();
  else if (active === "headers") renderHeaders();
  else if (active === "links") renderLinks();
  else if (active === "history") renderHistory();
}

function analyzeLocal(raw, { qr = [] } = {}) {
  // Runs entirely in this page: no request, no upload.
  // The From address has to be read before the analysis so the sender's own
  // history can go in as evidence; parsing twice is cheap and keeps the engine's
  // signature honest (it never reads storage itself).
  let prior = null;
  let parsed = null;
  try {
    parsed = parseEmail(raw);
    prior = findPrior(senderStore(), parsed.from?.address, parsed.from?.display);
  } catch { /* a message that will not parse still gets analysed below */ }

  const result = analyze(raw, {}, { qr, ...(prior ? { history: prior } : {}) });
  result.summary = narrate(result);

  // Fold this message into the sender's record for next time.
  try {
    const key = senderKey(parsed?.from?.address);
    if (key) {
      const store = senderStore();
      const linkDomains = [...new Set((result.links || []).map((l) => l.registrable).filter(Boolean))];
      const moneyRequest = (result.findings || []).some((f) =>
        ["content-walletAddress", "content-upiVpa", "content-upiCollect", "content-paymentAccountRequest", "content-bec"].includes(f.id)
      );
      store[key] = updateRecord(store[key] || null, {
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
      senderSave(store);
    }
  } catch { /* history is a bonus; never fail a scan over it */ }

  return result;
}

function loadReport(id) {
  const rep = historyGet(id);
  if (!rep) throw new Error("That report is not stored on this device.");
  state.report = rep;
  sessionStorage.setItem("pfd:lastId", id);
  return rep;
}

// ---------- shared components ----------
function mdToHtml(md) {
  const lines = String(md || "").split("\n");
  let html = "", inList = false;
  for (let line of lines) {
    line = esc(line).replace(/\*\*(.+?)\*\*/g, "<strong>$1</strong>").replace(/`(.+?)`/g, "<code>$1</code>");
    if (/^\s*-\s+/.test(line)) { if (!inList) { html += "<ul>"; inList = true; } html += `<li>${line.replace(/^\s*-\s+/, "")}</li>`; }
    else { if (inList) { html += "</ul>"; inList = false; } if (line.trim()) html += `<p>${line}</p>`; }
  }
  if (inList) html += "</ul>";
  return html;
}

const upiOnly = (res) => res.verdict === "clean" && (res.qr || []).find((q) => q.kind === "upi");

function verdictLabel(v, res) {
  if (res && upiOnly(res)) return "Asks you to pay";
  if (res && res.scam && res.scam.primary) {
    return v === "phishing" ? "Likely scam" : v === "suspicious" ? "Possible scam" : "Looks clean";
  }
  return v === "phishing" ? "Likely scam" : v === "suspicious" ? "Suspicious" : "Looks clean";
}

// The bar is the score itself, so its bands end where the verdict changes.
const lo = -40, hi = 120, SUSPICIOUS_AT = 18, PHISHING_AT = 40;
const share = (a, b) => ((b - a) / (hi - lo)) * 100;
const SCALE = [["clean", share(lo, SUSPICIOUS_AT)], ["susp", share(SUSPICIOUS_AT, PHISHING_AT)], ["phish", share(PHISHING_AT, hi)]];

/** The one thing to do next, in the plainest words the report has. */
function nextStep(res) {
  if (upiOnly(res)) return "Scanning it and entering your PIN sends money out. Pay only if you know who this is.";
  if (res.scam?.primary && res.verdict !== "clean") return res.scam.primary.nextStep;
  return res.summary?.lines?.[2] || "";
}

function heroBlock(res) {
  const v = res.verdict;
  const tone = upiOnly(res) ? "suspicious" : v;
  const pos = Math.max(3, Math.min(97, ((res.score - lo) / (hi - lo)) * 100));
  return `<section class="hero-card ${tone}">
    <h1 class="stamp ${tone} ${state.land ? "land" : ""}">${verdictLabel(v, res)}</h1>
    ${res.scam && res.scam.primary && v !== "clean" ? `<p class="hero-cat">${esc(res.scam.primary.name)}</p>` : ""}
    <p class="hero-next">${esc(nextStep(res))}</p>
    <div class="scale">
      <div class="scale-track">
        ${SCALE.map(([cls, w]) => `<div class="scale-seg ${cls}" style="width:${w}%"></div>`).join("")}
        <div class="scale-dot" style="left:${pos.toFixed(1)}%"></div>
      </div>
      <div class="scale-labels" aria-hidden="true"><span style="width:${SCALE[0][1]}%">Clean</span><span>Suspicious</span><span>Scam</span></div>
    </div>
    <dl class="hero-nums">
      <div><dt>Confidence</dt><dd><span class="num-roll" data-roll="confidence">${res.confidence}</span>%</dd></div>
      <div><dt>Score</dt><dd><span class="num-roll" data-roll="score">${res.score}</span></dd></div>
      <div><dt>${res.signalCount === 1 ? "Warning sign" : "Warning signs"}</dt><dd>${res.signalCount ?? 0}</dd></div>
    </dl>
  </section>`;
}

function citeHtml(ev) {
  if (!ev) return "";
  let ref = "";
  if (ev.kind === "header") ref = `${esc(ev.header)} · line ${ev.line}${ev.endLine && ev.endLine !== ev.line ? "–" + ev.endLine : ""}`;
  else if (ev.kind === "url") ref = `Extracted URL${ev.note ? " · " + esc(ev.note) : ""}`;
  else if (ev.kind === "attachment") ref = `Attachment${ev.line ? " · line " + ev.line : ""}`;
  else if (ev.kind === "text") ref = "Message body";
  const body = esc(ev.ref && ev.kind === "url" ? ev.text + "\n↳ " + ev.ref : ev.text || ev.ref || "");
  return `<div class="cite"><div class="cite-ref">${ref}</div><code class="cite-code">${body}</code></div>`;
}

function findingHtml(f, idx) {
  const dot = f.weight < 0 ? "good" : (["critical", "high"].includes(f.severity) ? "risk" : "risk med");
  const w = (f.weight > 0 ? "+" : "") + f.weight;
  return `<div class="finding" role="button" tabindex="0" data-finding="${idx ?? ""}">
    <span class="finding-dot ${dot}"></span>
    <div class="finding-body">
      <div class="finding-head"><span class="finding-title">${esc(f.title)}</span><span class="finding-weight">${w}</span></div>
      <div class="finding-detail">${esc(f.detail)}</div>
      ${citeHtml(f.evidence)}
    </div>
  </div>`;
}

function evidenceCard(res) {
  return `<div class="card">
    <div class="sec-row"><h2 class="sec">Evidence</h2><span class="sec-count">${res.findings.length} ${res.findings.length === 1 ? "finding" : "findings"}</span></div>
    <p class="tiny" style="margin:-6px 0 8px">Each sign has a fixed weight, and the weights add up to the score. Tap one for the line behind it.</p>
    <div class="evidence">${res.findings.map(findingHtml).join("")}</div>
  </div>`;
}

function summaryCard(res) {
  const s = res.summary;
  if (!s || !Array.isArray(s.lines) || !s.lines.length) return "";
  const byModel = s.source === "model";
  const provenance = byModel
    ? `Written by a language model (${esc(s.model || "configured model")}) that was given only the findings below — never the raw email.`
    : "Written by the tool's own narrator directly from the findings below, with no model involved.";
  return `<div class="card summary">
    <div class="sec-row"><h2 class="sec">Three-line verdict</h2><span class="sec-count">${byModel ? "model-written" : "evidence narrator"}</span></div>
    <ol class="sum-lines">${s.lines.map((l) => `<li>${esc(l)}</li>`).join("")}</ol>
    <p class="subnote">${provenance}</p>
  </div>`;
}

// What the new checks found outside the finding list: how the message travelled,
// what it carried, and what this device remembers about the sender. Rendered only
// when there is something to say, so a clean message stays short.
function signalsCard(res) {
  const t = res.transport || null;
  const facts = res.contentFacts || {};
  const rep = res.reputation || null;
  const hist = res.history || null;

  const rows = [];
  if (t && t.hopCount) {
    const bits = [`${t.hopCount} hop${t.hopCount === 1 ? "" : "s"}`];
    if (t.spanMinutes != null) bits.push(`${Math.abs(t.spanMinutes)} min end to end`);
    if (t.entryClass && t.entryClass !== "unknown") bits.push(`entered from a ${t.entryClass} address`);
    if (t.entryIp) bits.push(t.entryIp);
    rows.push(["Transport", bits.join(" · ")]);
  }
  const factBits = [];
  if (facts.hasPasswordField) factBits.push("password field");
  if (facts.hasQr) factBits.push("QR code");
  if ((facts.wallets || []).length) factBits.push(`${facts.wallets.length} wallet address${facts.wallets.length === 1 ? "" : "es"}`);
  if ((facts.upiIds || []).length) factBits.push(`${facts.upiIds.length} UPI ID${facts.upiIds.length === 1 ? "" : "s"}`);
  if ((facts.phones || []).length) factBits.push(`${facts.phones.length} phone number${facts.phones.length === 1 ? "" : "s"}`);
  if (factBits.length) rows.push(["In the message", factBits.join(" · ")]);
  if (rep && rep.listVersion) {
    const hits = Object.values(rep.matched || {}).flat().length;
    rows.push(["Indicator list", hits ? `${hits} match${hits === 1 ? "" : "es"} (list ${rep.listVersion})` : `no match (list ${rep.listVersion})`]);
  }
  if (hist) {
    rows.push(["Sender history", hist.isFirst ? "first message from this sender on this device" : `seen before (${(hist.keys || []).length} history signal${(hist.keys || []).length === 1 ? "" : "s"})`]);
  }
  if (!rows.length) return "";

  return `<div class="card">
    <div class="sec-row"><h2 class="sec">What else was checked</h2><span class="sec-count">${res.signalCount ?? ""} signals</span></div>
    <div class="dl">${rows.map(([k, v]) => `<div class="dl-row"><div class="dl-k">${esc(k)}</div><div class="dl-v">${esc(v)}</div></div>`).join("")}</div>
  </div>`;
}

function scamCard(res) {
  const s = res.scam;
  if (!s || !s.primary) return "";
  const p = s.primary;
  const hits = (p.hits || []).slice(0, 4).map((h) => `
    <li><b>${esc(h.label)}</b>${h.quote ? `<span class="scam-quote">“${esc(h.quote)}”</span>` : ""}</li>`).join("");
  return `<div class="card scam-card">
    <h2 class="sec">What gave it away</h2>
    <ul class="scam-hits">${hits}</ul>
    ${s.all.length > 1 ? `<p class="subnote">Other patterns present: ${s.all.slice(1).map((a) => esc(a.name)).join(", ")}.</p>` : ""}
  </div>`;
}

function download(name, text, type) {
  const blob = new Blob([text], { type });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url; a.download = name;
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 4000);
}

function exportCard(rep) {
  const id = esc(rep.id);
  return `<div class="card">
    <h2 class="sec">Export indicators</h2>
    <p class="note" >Every domain, URL (defanged), address, hop IP and attachment in this message, as CSV for a ticket or JSON for a SIEM. Built in this page from the report on screen.</p>
    <div class="row">
      <button class="btn" data-export="csv">${I.arrow}<span>Download CSV</span></button>
      <button class="btn" data-export="json">${I.arrow}<span>Download JSON</span></button>
    </div>
  </div>`;
}

function authHtml(auth, rows) {
  // New reports carry a structured summary with a one-line explanation each.
  if (rows && rows.spf) {
    const items = ["spf", "dkim", "dmarc"].map((k) => rows[k]).filter(Boolean);
    return `<div class="authrows">${items.map((r) => `
      <div class="authrow ${r.state}">
        <div class="ar-head"><span class="ar-m">${r.method}</span><span class="ar-o">${r.result === "none" ? "not present" : esc(r.result)}</span></div>
        <div class="ar-d">${r.domain ? esc(r.domain) : "no domain reported"}${r.line ? ` · line ${r.line}` : ""}</div>
        <div class="ar-x">${esc(r.explanation)}</div>
      </div>`).join("")}</div>`;
  }
  const cell = (m, info) => {
    const o = info?.outcome || "none"; let cls = "none";
    if (o === "pass") cls = "pass"; else if (["fail", "hardfail", "reject", "permerror"].includes(o)) cls = "fail";
    else if (["softfail", "neutral", "quarantine", "temperror"].includes(o)) cls = "warn";
    const label = o === "none" ? "Not present" : o;
    return `<div class="auth-cell ${cls}"><div class="a-m">${m}</div><div class="a-o">${esc(label)}</div><div class="a-d">${esc(info?.domain || "—")}</div></div>`;
  };
  return `<div class="auth">${cell("SPF", auth.spf)}${cell("DKIM", auth.dkim)}${cell("DMARC", auth.dmarc)}</div>`;
}

function dlRow(k, obj) {
  if (!obj) return `<div class="dl-row"><div class="dl-k">${k}</div><div class="dl-v empty">Not present</div></div>`;
  const addr = obj.address ? `${obj.display ? esc(obj.display) + " " : ""}&lt;${esc(obj.address)}&gt;` : esc(obj.display || "—");
  return `<div class="dl-row"><div class="dl-k">${k}</div><div class="dl-v">${addr}${obj.header?.line ? ` <span class="ln">line ${obj.header.line}</span>` : ""}</div></div>`;
}

function linkItemHtml(l) {
  const labels = {
    "lookalike": ["risk", "Lookalike domain"], "punycode": ["risk", "Punycode"],
    "ip-literal": ["risk", "IP-literal host"], "text-mismatch": ["risk", "Text ≠ destination"],
    "shortener": ["warn", "URL shortener"],
    "homoglyph": ["risk", "Homoglyph domain"],
    "brand-domain": ["risk", "Brand name, not the brand"], "brand-subdomain": ["risk", "Brand as a subdomain"],
    "anchor-brand-mismatch": ["warn", "Text names another brand"], "open-redirect-param": ["warn", "Hides its destination"],
    "shared-host": ["warn", "Free hosting"], "form-page": ["warn", "Public form"],
    "app-download": ["risk", "Installs an app"], "program-download": ["risk", "Downloads a program"],
  };
  const tags = l.flags.length
    ? l.flags.map((f) => { const [c, t] = labels[f] || ["", f]; return `<span class="tag ${c}">${esc(t)}</span>`; }).join("")
    : `<span class="tag ok">No structural flags</span>`;
  let redir = "";
  const r = l.redirect;
  if (r && !r.skipped && (r.chain || []).length) {
    const steps = r.chain.map((s) => {
      const cls = s.error ? "err" : (s.status >= 300 && s.status < 400 ? "" : "ok");
      return `<div class="redir-step"><span class="code ${cls}">${s.error ? "err" : s.status}</span><span>${esc(s.url)}${s.location ? " → " + esc(s.location) : ""}${s.error ? " (" + esc(s.error) + ")" : ""}</span></div>`;
    }).join("");
    redir = `<div class="detailblock"><div class="d-h">Redirect chain · ${r.hops || r.chain.length} hop(s)${r.finalHost ? " · ends at " + esc(r.finalHost) : ""}</div>${steps}</div>`;
  } else if (r && r.skipped) {
    redir = `<div class="detailblock"><div class="d-h">Redirect check</div><div class="redir-step"><span>${esc(r.error || "not fetched")}</span></div></div>`;
  }
  let rdap = "";
  const d = l.rdap;
  if (d && d.created) {
    const young = typeof d.ageDays === "number" && d.ageDays <= 90;
    rdap = `<div class="rdap-line">Domain <b>${esc(l.registrable)}</b> registered <b>${esc(d.created.slice(0, 10))}</b> · <b style="color:var(--${young ? "susp" : "clean"})">${d.ageDays} days old</b>${d.registrar ? " · " + esc(d.registrar) : ""}</div>`;
  } else if (d && d.skipped) {
    rdap = `<div class="rdap-line muted">Domain age not looked up (${esc(d.error || "reserved domain")}).</div>`;
  } else if (d && d.error) {
    rdap = `<div class="rdap-line muted">RDAP ${esc(l.registrable)}: ${esc(d.error)}</div>`;
  }
  const shown = l.shownHost && l.shownHost !== l.host
    ? `<div class="rdap-line muted">Renders as <b>${esc(l.shownHost)}</b> — the characters a browser would show.</div>`
    : "";
  const defanged = l.defanged
    ? `<div class="defang"><span class="df-k">Defanged</span><code>${esc(l.defanged)}</code><button class="mini" data-copy="${esc(l.defanged)}" title="Copy the defanged URL">Copy</button></div>`
    : "";
  return `<div class="item">
    <div class="item-host">${esc(l.host || "(no host)")}</div>
    <div class="item-url">${l.source === "html" ? "“" + esc(l.text) + "” → " : ""}${esc(l.url)}</div>
    <div class="tags">${tags}</div>
    ${shown}${defanged}
    ${redir}${rdap}
  </div>`;
}

function attachmentItemHtml(a) {
  const risky = a.flags.some((f) => ["executable", "double-extension", "rtl-override", "macro-enabled", "web-page", "device-profile"].includes(f));
  const nice = { "executable": "Executable", "double-extension": "Double extension", "macro-enabled": "Macro-enabled", "rtl-override": "Right-to-left override", "web-page": "Web page", "device-profile": "Changes device settings" };
  const tags = a.flags.length
    ? a.flags.map((f) => `<span class="tag ${risky ? "risk" : "warn"}">${esc(nice[f] || f)}</span>`).join("")
    : `<span class="tag ok">No risky traits</span>`;
  return `<div class="item"><div class="item-host">${esc(a.name)}</div><div class="item-url">${esc(a.contentType || "unknown type")} · line ${a.line}</div><div class="tags">${tags}</div></div>`;
}

function emptyHtml(msg) {
  return `<div class="empty"><div class="e-ic">${I.mail}</div><p>${esc(msg)}</p></div>`;
}

// ---------- Intake ----------
function renderIntake() {
  paint("intake", `
    <h1 class="title">Is this message a scam?</h1>
    <p class="subtitle">Paste it or pick a screenshot. It is checked on this device and never uploaded.</p>

    <div class="slip" id="drop">
      <textarea class="field" id="raw" aria-label="Message to check" placeholder="Paste an SMS, a WhatsApp message or a full email">${esc(state.draft || "")}</textarea>
      <div class="slip-tools">
        <button class="btn" id="picBtn">${I.image}<span>Screenshot or QR</span></button>
        <button class="btn" id="fileBtn">${I.mail}<span>Email file</span></button>
        <button class="btn" id="clearBtn">Clear</button>
      </div>
      <div class="slip-go"><button class="btn primary" id="analyzeBtn">${I.search}<span>Check message</span></button></div>
      <input type="file" id="pic" accept="image/*" hidden />
      <input type="file" id="file" accept=".eml,.txt,message/rfc822,text/plain" hidden />
    </div>

    <button class="paid-link" data-go="/paid"><b>Already paid or shared an OTP?</b><span>Open the emergency steps</span></button>

    <section class="card">
      <h2 class="sec">See how it works on an example</h2>
      <div class="samples" id="samples"></div>
    </section>
    <details class="card fine"><summary>How the verdict is made</summary>
      <p class="note">PhishDesk looks at who sent the message, where its links go, what it asks for and how it pushes you. Each warning sign has a fixed weight. They add up to a score, and every sign shows the line it came from.</p>
      <p class="note">No link is opened and nobody in the message is contacted.</p>
    </details>
  `);

  const rawEl = document.getElementById("raw");
  document.getElementById("analyzeBtn").addEventListener("click", () => runAnalyze(rawEl.value));
  document.getElementById("clearBtn").addEventListener("click", () => { rawEl.value = ""; rawEl.focus(); });

  const fileEl = document.getElementById("file");
  const drop = document.getElementById("drop");
  document.getElementById("fileBtn").addEventListener("click", () => fileEl.click());
  fileEl.addEventListener("change", () => { if (fileEl.files[0]) readFile(fileEl.files[0], rawEl); });
  ["dragenter", "dragover"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.add("drag"); }));
  ["dragleave", "drop"].forEach((ev) => drop.addEventListener(ev, (e) => { e.preventDefault(); drop.classList.remove("drag"); }));
  const take = (f) => (/^image\//.test(f.type) ? runPicture(f) : readFile(f, rawEl));
  drop.addEventListener("drop", (e) => { const f = e.dataTransfer.files[0]; if (f) take(f); });
  const pic = document.getElementById("pic");
  document.getElementById("picBtn").addEventListener("click", () => pic.click());
  pic.addEventListener("change", () => { if (pic.files[0]) runPicture(pic.files[0]); });
  rawEl.addEventListener("paste", (e) => {
    const img = [...(e.clipboardData?.files || [])].find((f) => /^image\//.test(f.type));
    if (img) { e.preventDefault(); runPicture(img); }
  });
  state.draft = "";

  loadSamples();
}

function readFile(file, rawEl) {
  if (file.size > 4_000_000) return toast("File too large (4MB max)");
  const reader = new FileReader();
  reader.onload = () => { rawEl.value = reader.result; toast(`Loaded ${file.name}`); rawEl.focus(); };
  reader.readAsText(file);
}

async function loadSamples() {
  const el = document.getElementById("samples");
  try {
    const samples = SAMPLES.map(({ key, name, blurb, expected }) => ({ key, name, blurb, expected }));
    const dotColor = { phishing: "var(--phish)", suspicious: "var(--susp)", clean: "var(--clean)" };
    el.innerHTML = samples.map((s) => `
      <button class="sample" data-sample="${esc(s.key)}">
        <span class="swatch" style="background:${dotColor[s.expected] || "var(--ink-3)"}"></span>
        <span class="s-body"><span class="s-name">${esc(s.name)}</span><span class="s-blurb">${esc(s.blurb)}</span></span>
        <span class="s-go">${I.arrow}</span>
      </button>`).join("");
    el.querySelectorAll("[data-sample]").forEach((b) => b.addEventListener("click", async () => {
      try { runAnalyze(getSample(b.getAttribute("data-sample")).raw); }
      catch (e) { toast(e.message); }
    }));
  } catch (e) {
    el.innerHTML = `<p class="tiny">Could not load samples: ${esc(e.message)}</p>`;
  }
}

/** A line worth showing as a title: words, not a phone number or a clock. */
function firstWords(text) {
  return (String(text || "").split("\n").find((l) => (l.match(/[\p{L}\p{M}]{2,}/gu) || []).length >= 3) || "").trim().slice(0, 80);
}

function keep(rep) {
  // A pasted SMS has no subject, so its first line names it in History.
  if (!rep.title && /^\((?:message|no subject)\)$/.test(rep.result.parsed?.subject || "")) rep.title = firstWords(rep.source) || "Pasted message";
  delete rep.source;
  historySave(rep);
  state.land = true; // a fresh verdict is stamped; reopening an old one is not
  state.report = rep;
  sessionStorage.setItem("pfd:lastId", rep.id);
}

// A picture: read its QR code and words here, then judge them like any message.
async function runPicture(file) {
  paint("intake", `<div class="card"><div class="loader"><div class="spinner"></div><div class="l-step" id="picStep" role="status">Opening the picture…</div><div class="l-sub">The first time also downloads the text reader, about 9 MB. Your picture stays on this device.</div></div></div>`);
  const step = (t) => { const el = document.getElementById("picStep"); if (el) el.textContent = t; };
  let got;
  try {
    got = await readPicture(file, step);
  } catch (e) {
    go("/", true);
    return toast(e.message);
  }
  if (!got.text && !got.qr.length) {
    go("/", true);
    return toast("No text or QR code found. Try a sharper or closer picture.");
  }
  const raw = `From: (screenshot)\nSubject: (screenshot)\n\n${got.text}`;
  const result = analyzeLocal(raw, { qr: got.qr });
  keep({
    id: newLocalId(), createdAt: new Date().toISOString(), label: "picture", enriched: false, result,
    title: firstWords(got.text) || result.qr[0]?.title || "Screenshot",
    from: got.text ? "Screenshot" : "QR code", readText: got.text, textFailed: got.failed,
  });
  go("/verdict");
}

async function runAnalyze(raw) {
  raw = (raw || "").trim();
  if (!raw) return toast("Paste a message first");

  // The button becomes the progress indicator, and the page shows the verdict
  // screen's own shape as a skeleton while the engine works.
  paintSkeletonIntake();
  const btn = document.getElementById("analyzeBtn");
  M.startButtonProgress(btn);
  await M.nextFrame();

  let rep;
  try {
    // Codes hidden in attached pictures. Most messages have none, and then this
    // costs nothing.
    let qr = [];
    try {
      const mail = parseEmail(raw);
      const h = (n) => mail.helpers.first(n)?.value || "";
      const images = extractImages({ "content-type": h("content-type"), "content-transfer-encoding": h("content-transfer-encoding") }, mail.rawBody);
      if (images.length) qr = await qrInImages(images);
    } catch { /* the words are still checked */ }
    const result = analyzeLocal(raw, { qr });
    rep = { id: newLocalId(), createdAt: new Date().toISOString(), label: "local", enriched: false, result, source: raw.slice(0, 2000) };
  } catch (e) {
    M.resetButtonProgress(btn);
    toast(e.message);
    return render();
  }

  keep(rep);

  // Done: the button draws its check while the real screen paints underneath
  // the skeleton, which crossfades out over 200ms.
  M.finishButtonProgress(btn);
  const skeleton = M.freezeSkeleton();
  go("/verdict");
  M.crossfadeIn(skeleton, 200);
}

// The skeleton screen: same shell, same nav, the verdict's shape where the
// results will land, and the analyze button still on screen as the progress.
function paintSkeletonIntake() {
  paint("intake", `
    <div class="slip-go" style="padding:0 0 16px"><button class="btn primary" id="analyzeBtn">${I.search}<span>Check message</span></button></div>
    ${M.skeletonVerdictHtml()}
  `);
}

// ---------- the reader's own call (local, reversible) ----------
const TAGS_KEY = "pfd:tags";
function tagGet(id) {
  try { return JSON.parse(localStorage.getItem(TAGS_KEY) || "{}")[id] || null; } catch { return null; }
}
function tagSet(id, tag) {
  try {
    const map = JSON.parse(localStorage.getItem(TAGS_KEY) || "{}");
    if (tag) map[id] = tag; else delete map[id];
    localStorage.setItem(TAGS_KEY, JSON.stringify(map));
  } catch {}
}

function yourCallCard(rep, res) {
  const tag = tagGet(rep.id);
  return `<div class="card">
    <div class="sec-row"><h2 class="sec">Your call</h2><span class="sec-count">this device only</span></div>
    <p class="note" style="margin:0 0 14px">A verdict is evidence, not an order. Record what you decided and it stays with this report here.</p>
    <div class="row">
      <button class="liquid-btn safe" id="markSafe" aria-pressed="${tag === "safe"}">Mark as safe</button>
      <button class="liquid-btn scam" id="markScam" aria-pressed="${tag === "scam"}">Mark as scam</button>
    </div>
  </div>`;
}

// 4 + 8: a finding opens as a sheet that morphs out of the card it was tapped
// in, while the page behind it recedes to 0.92 and dims.
function wireFindingSheets(res) {
  const open = (el) => {
    const f = res.findings[Number(el.getAttribute("data-finding"))];
    if (!f) return;
    const w = (f.weight > 0 ? "+" : "") + f.weight;
    M.openSheet({
      fromEl: el,
      titleHtml: esc(f.title),
      html: `<div class="sheet-meta">weight ${w} · ${esc(f.category || "signal")} · ${esc(f.severity || "info")}</div>
        <p class="sheet-detail">${esc(f.detail)}</p>
        ${citeHtml(f.evidence)}`,
    });
  };
  document.querySelectorAll("[data-finding]").forEach((el) => {
    el.addEventListener("click", () => open(el));
    el.addEventListener("keydown", (e) => {
      if (e.key === "Enter" || e.key === " ") { e.preventDefault(); open(el); }
    });
  });
}

function wireVerdictMotion(rep, res) {
  M.rollNumber(document.querySelector('[data-roll="confidence"]'), lastNums.confidence ?? 0, res.confidence);
  M.rollNumber(document.querySelector('[data-roll="score"]'), lastNums.score ?? 0, res.score, { detents: [SUSPICIOUS_AT, PHISHING_AT] });
  lastNums.confidence = res.confidence;
  lastNums.score = res.score;
  M.tilt(document.querySelector(".hero-card"));

  const safe = document.getElementById("markSafe");
  const scam = document.getElementById("markScam");
  const sync = (tag) => {
    safe.classList.toggle("filled", tag === "safe");
    safe.setAttribute("aria-pressed", String(tag === "safe"));
    scam.classList.toggle("filled", tag === "scam");
    scam.setAttribute("aria-pressed", String(tag === "scam"));
  };
  sync(tagGet(rep.id));
  M.liquidButton(safe, (on) => {
    tagSet(rep.id, on ? "safe" : null);
    sync(on ? "safe" : null);
    toast(on ? "Marked safe on this device" : "Mark removed");
  });
  M.liquidButton(scam, (on) => {
    tagSet(rep.id, on ? "scam" : null);
    sync(on ? "scam" : null);
    toast(on ? "Marked as scam on this device" : "Mark removed");
  });

  wireFindingSheets(res);
}

function qrCard(res) {
  if (!(res.qr || []).length) return "";
  return res.qr.map((q) => `<div class="card qr-card">
    <h2 class="sec">QR code</h2>
    <p class="qr-title">${esc(q.title)}</p>
    <p class="note">${esc(q.detail)}</p>
    ${q.note ? `<p class="note">Note on the payment: “${esc(q.note)}”</p>` : ""}
  </div>`).join("");
}

function readTextCard(rep) {
  if (rep.textFailed) return `<div class="card"><h2 class="sec">Text not checked</h2><p class="note">Only the QR code was read, because the text reader could not load. Check your connection and try the picture again.</p></div>`;
  if (!rep.readText) return "";
  return `<div class="card">
    <h2 class="sec">Text read from your picture</h2>
    <pre class="read-text">${esc(rep.readText)}</pre>
    <div class="row"><button class="btn" id="fixText">Fix the text and check again</button></div>
  </div>`;
}

function familyCard(res) {
  return `<div class="card">
    <h2 class="sec">${res.verdict === "clean" && !upiOnly(res) ? "Share the verdict" : "Warn your family"}</h2>
    <p class="note form-note">Makes a picture with the verdict and what to do. It contains nothing from the message itself.</p>
    <div class="row">
      <button class="btn primary grow" data-card="en">Share in English</button>
      <button class="btn grow" data-card="hi" lang="hi">हिंदी में भेजें</button>
    </div>
  </div>`;
}

async function shareCard(res, lang) {
  try {
    const blob = await drawCard(res, lang);
    const file = new File([blob], "phishdesk-warning.png", { type: "image/png" });
    if (navigator.canShare?.({ files: [file] })) return await navigator.share({ files: [file] });
    download(file.name, blob, "image/png");
    toast("Picture saved");
  } catch (e) {
    if (e.name !== "AbortError") toast(e.message || "The card could not be shared.");
  }
}

// ---------- I already paid ----------
function renderPaid() {
  const q = new URLSearchParams(location.search);
  const draw = (which) => {
    if (!state.report) { try { loadReport(sessionStorage.getItem("pfd:lastId")); } catch { /* none yet */ } }
    // Only a message that looked wrong should fill in somebody's complaint.
    const rep = state.report && state.report.result.verdict !== "clean" ? state.report : null;
    paint("", paidHtml(esc, which, rep));
    wirePaid(root, rep, { toast, onCase: draw });
  };
  draw(q.get("case") || "paid");
}

// ---------- Verdict ----------
function renderVerdict() {
  const rep = state.report, res = rep.result;
  paint("verdict", `
    ${heroBlock(res)}
    ${qrCard(res)}
    ${scamCard(res)}
    ${res.verdict === "clean" && !upiOnly(res) ? "" : `<button class="paid-link" data-go="/paid"><b>Already paid or shared an OTP?</b><span>Open the emergency steps</span></button>`}
    ${familyCard(res)}
    ${readTextCard(rep)}
    ${evidenceCard(res)}
    <details class="card fine"><summary>Full explanation</summary>
      ${summaryCard(res)}
      ${signalsCard(res)}
      <div class="prose">${mdToHtml(res.explanation)}</div>
    </details>
    ${yourCallCard(rep, res)}
    ${exportCard(rep)}
    <div class="card">
      <h2 class="sec">Link to this report</h2>
      <p class="note" >Reports stay in this browser. The link opens this report on this device; it is not uploaded anywhere.</p>
      <div class="row">
        <button class="btn primary grow" id="shareBtn">${I.share}<span>Copy link</span></button>
        <a class="btn" id="openReport" href="${base(state.direction)}/r/${esc(rep.id)}" target="_blank" rel="noopener">Open report</a>
      </div>
    </div>
  `);
  document.getElementById("shareBtn").addEventListener("click", async () => {
    const url = `${location.origin}${base(state.direction)}/r/${rep.id}`;
    try {
      if (navigator.share) await navigator.share({ title: "Phishing forensic report", url });
      else { await navigator.clipboard.writeText(url); toast("Link copied"); }
    } catch { try { await navigator.clipboard.writeText(url); toast("Link copied"); } catch { toast(url); } }
  });

  root.querySelectorAll("[data-card]").forEach((b) => b.addEventListener("click", () => shareCard(res, b.dataset.card)));
  document.getElementById("fixText")?.addEventListener("click", () => { state.draft = rep.readText; go("/"); });
  wireVerdictMotion(rep, res);
  state.land = false;
}

// ---------- Headers ----------
function renderHeaders() {
  const res = state.report.result, p = res.parsed;
  const idFindings = res.findings.filter((f) => f.category === "identity");
  const hops = p.received.map((h) => `
    <div class="chain-hop">
      <div class="chain-main">${h.from ? `from <b>${esc(h.from)}</b>` : "(local handoff)"} ${h.ip ? `· ${esc(h.ip)}` : ""}</div>
      <div class="chain-sub">${[h.by ? "by " + esc(h.by) : "", h.with ? esc(h.with) : "", h.date ? esc(h.date) : "", h.header?.line ? "line " + h.header.line : ""].filter(Boolean).join(" · ")}</div>
    </div>`).join("");

  paint("headers", `
    <h1 class="title">Who really sent it</h1>
    <p class="subtitle">Who the email says it is from, and what its headers show. ${p.headerCount} headers read.</p>

    <div class="card">
      <h2 class="sec">Authentication</h2>
      ${authHtml(p.auth, res.authSummary)}
      ${p.authHeaders.length ? `<div class="subnote">Source · Authentication-Results, line ${p.authHeaders[0].line}</div><code class="cite-code" style="margin-top:8px">${esc(p.authHeaders[0].text)}</code>` : `<p class="subnote">No Authentication-Results header present, so SPF/DKIM/DMARC could not be read from the message.</p>`}
    </div>

    <div class="card">
      <h2 class="sec" style="margin-bottom:8px">Identity</h2>
      <div class="dl">
        ${dlRow("From", p.from)}
        ${dlRow("Reply-To", p.replyTo)}
        ${dlRow("Return-Path", p.returnPath)}
        <div class="dl-row"><div class="dl-k">To</div><div class="dl-v">${p.to.length ? p.to.map((a) => esc(a.address)).join(", ") : "—"}</div></div>
        <div class="dl-row"><div class="dl-k">Subject</div><div class="dl-v">${esc(p.subject || "—")}</div></div>
        <div class="dl-row"><div class="dl-k">Date</div><div class="dl-v">${esc(p.date || "—")}</div></div>
      </div>
      ${idFindings.length ? `<div class="evidence" style="margin-top:12px;border-top:1px solid var(--line);padding-top:4px">${idFindings.map((f) => findingHtml(f, res.findings.indexOf(f))).join("")}</div>` : ""}
    </div>

    <div class="card">
      <div class="sec-row"><h2 class="sec">Received chain</h2><span class="sec-count">${p.received.length} hop${p.received.length !== 1 ? "s" : ""}</span></div>
      ${p.received.length ? `<div class="chain">${hops}</div>` : `<p class="tiny">No Received headers.</p>`}
    </div>

    <div class="card">
      <h2 class="sec">All headers</h2>
      <div class="rawblock">${res.headers.map((h) => `<span class="ln">${String(h.line).padStart(2, " ")}</span>  ${esc(h.name)}: ${esc(h.value).slice(0, 280)}`).join("\n")}</div>
    </div>
  `);
}

// ---------- Links ----------
function renderLinks() {
  const res = state.report.result, links = res.links, atts = res.attachments;
  paint("links", `
    <h1 class="title">Links and files</h1>
    <p class="subtitle">Where each link really goes. None of them has been opened.</p>

    <div class="card">
      <div class="sec-row"><h2 class="sec">Links</h2><span class="sec-count">${links.length}</span></div>
      ${links.length ? `<div class="list">${links.map(linkItemHtml).join("")}</div>` : emptyHtml("No links in this message.")}
    </div>
    <div class="card">
      <div class="sec-row"><h2 class="sec">Attachments</h2><span class="sec-count">${atts.length}</span></div>
      ${atts.length ? `<div class="list">${atts.map(attachmentItemHtml).join("")}</div>` : emptyHtml("No files attached to this message.")}
    </div>
  `);
}

// ---------- History ----------
async function renderHistory() {
  paint("history", `<h1 class="title">History</h1><div class="card"><p class="tiny">Loading…</p></div>`);
  const hist = historyList();
  const rows = hist.map((rep) => {
    const res = rep.result || {};
    return { id: rep.id, createdAt: rep.createdAt, label: res.verdict ? verdictLabel(res.verdict, res) : "", verdict: res.verdict && upiOnly(res) ? "suspicious" : res.verdict || "suspicious", confidence: res.confidence ?? 0,
      subject: rep.title || res.parsed?.subject || "(no subject)", from: res.parsed?.from?.address || rep.from || "Pasted message" };
  }).map((h) => `
    <button class="hist-item" data-hid="${esc(h.id)}">
      <span class="hist-dot ${h.verdict}"></span>
      <span class="hist-body"><span class="hist-subj">${esc(h.subject)}</span><span class="hist-meta">${esc(h.from)} · ${fmtDate(h.createdAt)}</span></span>
      <span class="hist-verdict">${esc(h.label)}</span>
    </button>`).join("");
  paint("history", `
    <h1 class="title">History</h1>
    <p class="subtitle">${hist.length} checked ${hist.length === 1 ? "message" : "messages"}, kept in this browser only.</p>
    ${hist.length ? `<div class="card"><div class="hist">${rows}</div></div>` : emptyHtml("Nothing here yet. Messages you check will be listed here.")}
    ${hist.length ? `<div class="card">
      <div class="sec-row"><h2 class="sec">Clear history</h2><span class="sec-count">${hist.length} saved</span></div>
      <p class="note" style="margin:0 0 14px">Hold the button for a full second. Releasing early cancels, so a stray tap cannot delete anything.</p>
      <button class="btn hold-btn" id="clearHistory"><span>Hold to clear</span></button>
    </div>` : ""}
  `);
  document.querySelectorAll("[data-hid]").forEach((el) => el.addEventListener("click", () => {
    const id = el.getAttribute("data-hid");
    const rec = historyList().find((r) => r.id === id);
    if (!rec) return toast("That report is no longer stored.");
    const res = rec.result || {};
    M.openSheet({
      fromEl: el,
      titleHtml: esc(rec.title || res.parsed?.subject || "Saved analysis"),
      html: `<div class="sheet-meta">${esc(res.verdict || "")} · ${res.confidence ?? ""}% · ${esc(fmtDate(rec.createdAt))}</div>
        <p class="sheet-detail">${esc(res.parsed?.from?.address || rec.from || "Pasted message")}</p>
        <div class="row"><button class="btn primary grow" id="openHistReport"><span>Open the full report</span></button></div>`,
      onMount: (sheet) => {
        sheet.querySelector("#openHistReport").addEventListener("click", () => {
          M.closeSheet();
          try { loadReport(id); go("/verdict"); } catch (e) { toast(e.message); }
        });
      },
    });
  }));

  const clearBtn = document.getElementById("clearHistory");
  M.holdToConfirm(clearBtn, () => {
    try { localStorage.removeItem(HISTORY_KEY); } catch {}
    try { sessionStorage.removeItem("pfd:lastId"); } catch {}
    state.report = null;
    toast("History cleared");
    renderHistory();
  });
}

// ---------- Shared-from-another-app (Web Share Target) ----------
// Android posts the share to /share. The service worker parks it on this device
// and the page reads it once. Older installs still send it in the address.
async function takeShared() {
  const q = new URLSearchParams(location.search);
  const words = { title: q.get("title") || "", text: q.get("text") || "", url: q.get("url") || "" };
  try {
    const cache = await caches.open("pfd-shared");
    const w = await cache.match("/shared/words");
    const img = await cache.match("/shared/image");
    if (w) Object.assign(words, await w.json());
    const image = img ? await img.blob() : null;
    await caches.delete("pfd-shared");
    return { ...words, image };
  } catch {
    return { ...words, image: null };
  }
}

async function renderShared() {
  const { title: t0, text: x0, url: u0, image } = await takeShared();
  if (image) return runPicture(image);
  const title = t0.trim();
  const content = [x0.trim(), u0.trim()].filter(Boolean).join("\n");

  if (!content && !title) {
    toast("Nothing was shared");
    return go("/", true);
  }

  paint("intake", `<div class="card"><div class="loader"><div class="spinner"></div><div class="l-step">Checking the shared message…</div></div></div>`);

  try {
    const raw = `From: (shared message)\nSubject: ${title || "(no subject)"}\n\n${content}`;
    const result = analyzeLocal(raw);
    const rep = { id: newLocalId(), createdAt: new Date().toISOString(), label: "share", enriched: false, result };
    keep(rep);
    history.replaceState({}, "", "/verdict");
    return render();
  } catch (e) {
    return paint("intake", `<div class="card"><p class="tiny">${esc(e.message)}</p><div class="row"><a class="btn" data-go="/">Open PhishDesk</a></div></div>`);
  }
}

// ---------- Report (read-only, shared) ----------
async function renderReport(id) {
  state.direction = parseLocation().direction;
  paint("", `<div class="card"><div class="loader"><div class="spinner"></div><div class="l-step">Loading report…</div></div></div>`, { showNav: false });
  let rep;
  try { rep = historyGet(id); if (!rep) throw new Error("missing"); }
  catch {
    return paint("", `${emptyHtml("This report is not stored on this device. Reports live in the browser that made them, so a link only works there.")}<div class="row" style="justify-content:center"><a class="btn" data-go="/">Analyze an email</a></div>`, { showNav: false });
  }
  const res = rep.result, p = res.parsed;
  document.title = `${verdictLabel(res.verdict, res)} · ${res.confidence}% — Forensic report`;
  paint("", `
    <div class="ribbon"><span class="r-dot"></span> Shared report · read-only · ${esc(fmtDate(rep.createdAt))}</div>
    ${heroBlock(res)}
    ${scamCard(res)}
    <div class="card">
      <h2 class="sec" style="margin-bottom:8px">Sender</h2>
      <div class="dl">${dlRow("From", p.from)}${dlRow("Reply-To", p.replyTo)}${dlRow("Return-Path", p.returnPath)}
        <div class="dl-row"><div class="dl-k">Subject</div><div class="dl-v">${esc(p.subject || "—")}</div></div></div>
    </div>
    <div class="card"><h2 class="sec">Authentication</h2>${authHtml(p.auth, res.authSummary)}</div>
    ${summaryCard(res)}
    <div class="card"><h2 class="sec">What this means</h2><div class="prose">${mdToHtml(res.explanation)}</div></div>
    ${evidenceCard(res)}
    ${res.links.length ? `<div class="card"><div class="sec-row"><h2 class="sec">Links</h2><span class="sec-count">${res.links.length}</span></div><div class="list">${res.links.map(linkItemHtml).join("")}</div></div>` : ""}
    ${res.attachments.length ? `<div class="card"><div class="sec-row"><h2 class="sec">Attachments</h2><span class="sec-count">${res.attachments.length}</span></div><div class="list">${res.attachments.map(attachmentItemHtml).join("")}</div></div>` : ""}
    <div class="footer"><a href="/" data-go="/">Check your own message</a></div>
  `, { showNav: false });
}

// ---------- service worker + boot ----------
if ("serviceWorker" in navigator) {
  window.addEventListener("load", () => navigator.serviceWorker.register("/sw.js").catch(() => {}));
}
render();

// Export buttons are delegated so they work on any screen that renders the card.
document.addEventListener("click", (e) => {
  const btn = e.target.closest("[data-export]");
  if (!btn || !state.report) return;
  const kind = btn.getAttribute("data-export");
  const bundle = buildIOCs(state.report);
  if (kind === "csv") download(`phishdesk-${state.report.id}.csv`, iocsToCsv(bundle), "text/csv;charset=utf-8");
  else download(`phishdesk-${state.report.id}.json`, JSON.stringify(bundle, null, 2), "application/json");
});
