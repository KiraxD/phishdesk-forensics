// server.js — Phishing Forensics Desk
// Express app: static UI + JSON API + shareable report pages.
// Listens on process.env.PORT, host 0.0.0.0. No secrets, no Dockerfile.

import express from "express";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { analyze } from "./lib/analyzer.js";
import { extractLinks } from "./lib/links.js";
import { enrichLinks } from "./lib/enrich.js";
import { SAMPLES, getSample } from "./lib/samples.js";
import { saveReport, getReport, listReports, deleteReport, newId } from "./lib/store.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "4mb" }));
app.use(express.text({ type: ["text/plain", "message/rfc822"], limit: "4mb" }));

const PUBLIC = path.join(__dirname, "public");

// ---- API ----

app.get("/api/health", (_req, res) => res.json({ ok: true, time: new Date().toISOString() }));

app.get("/api/samples", (_req, res) => {
  res.json(SAMPLES.map((s) => ({ key: s.key, name: s.name, blurb: s.blurb, expected: s.expected })));
});

app.get("/api/sample/:key", (req, res) => {
  const s = getSample(req.params.key);
  if (!s) return res.status(404).json({ error: "unknown sample" });
  res.json({ key: s.key, name: s.name, raw: s.raw, expected: s.expected });
});

// Analyze a raw email. Body: { raw, label?, enrich? } or raw text.
app.post("/api/analyze", async (req, res) => {
  try {
    let raw = "";
    let label = "";
    let wantEnrich = true;
    if (typeof req.body === "string") {
      raw = req.body;
    } else if (req.body && typeof req.body === "object") {
      raw = req.body.raw || "";
      label = (req.body.label || "").slice(0, 120);
      if (req.body.enrich === false || req.query.enrich === "0") wantEnrich = false;
    }
    raw = String(raw || "").trim();
    if (!raw) return res.status(400).json({ error: "No email content provided." });
    if (raw.length > 2_000_000) return res.status(413).json({ error: "Email too large (2MB max)." });

    // First pass to discover links, then enrich, then analyze with enrichment.
    let enrich = { redirects: {}, rdap: {} };
    if (wantEnrich) {
      const links = extractLinks(bodyOf(raw));
      if (links.length) {
        enrich = await enrichLinks(links, { doRedirects: true, doRdap: true });
      }
    }
    const result = analyze(raw, enrich);

    const report = {
      id: newId(),
      createdAt: new Date().toISOString(),
      label,
      enriched: wantEnrich,
      result,
    };
    saveReport(report);
    res.json({ id: report.id, createdAt: report.createdAt, enriched: wantEnrich, result });
  } catch (e) {
    console.error("analyze error:", e);
    res.status(500).json({ error: "Analysis failed: " + (e.message || "unknown error") });
  }
});

app.get("/api/report/:id", (req, res) => {
  const r = getReport(req.params.id);
  if (!r) return res.status(404).json({ error: "Report not found." });
  res.json(r);
});

app.delete("/api/report/:id", (req, res) => {
  const ok = deleteReport(req.params.id);
  res.json({ deleted: ok });
});

app.get("/api/history", (req, res) => {
  res.json(listReports(Number(req.query.limit) || 100));
});

// ---- Static assets & SPA ----
// Shareable report pages (/r/:id and /b/r/:id) and both design directions
// (/ and /b/*) are all served by the single SPA shell below; the client router
// resolves the direction and screen. Report ids are base64url (no dot), so they
// are extensionless and fall through to the SPA fallback.
app.use(
  express.static(PUBLIC, {
    setHeaders(res, filePath) {
      if (filePath.endsWith("sw.js")) res.setHeader("Cache-Control", "no-cache");
    },
  })
);

// SPA fallback for client-side routes (not /api, not files with extension).
app.get("*", (req, res, next) => {
  if (req.path.startsWith("/api/")) return next();
  if (path.extname(req.path)) return next();
  res.sendFile(path.join(PUBLIC, "index.html"));
});

// crude body-splitter used only to find links before full parse
function bodyOf(raw) {
  const norm = raw.replace(/\r\n/g, "\n");
  const idx = norm.indexOf("\n\n");
  return idx >= 0 ? norm.slice(idx + 2) : norm;
}

// Seed the history with one of each sample on first boot (empty store only),
// so the History screen shows the full range of verdicts rather than looking
// broken. Idempotent: runs only when no reports exist. Samples are .example
// domains, so this analyzes offline (no enrichment, no network).
function seedHistoryIfEmpty() {
  try {
    if (listReports(1).length > 0) return;
    // Save clean → suspicious → phishing so phishing (most illustrative) is newest/top.
    const order = ["clean", "suspicious", "phish"];
    for (const key of order) {
      const s = getSample(key);
      if (!s) continue;
      const result = analyze(s.raw, {});
      saveReport({
        id: newId(),
        createdAt: new Date().toISOString(),
        label: `sample: ${s.name}`,
        seeded: true,
        enriched: false,
        result,
      });
    }
    console.log("Seeded history with 3 sample analyses.");
  } catch (e) {
    console.warn("History seed skipped:", e.message);
  }
}
seedHistoryIfEmpty();

const PORT = process.env.PORT || 3000;
app.listen(PORT, "0.0.0.0", () => {
  console.log(`Phishing Forensics Desk listening on http://0.0.0.0:${PORT}`);
});
