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
import { buildSummary, narrate } from "./lib/summary.js";
import { buildIOCs, iocsToCsv } from "./lib/ioc.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const app = express();
app.disable("x-powered-by");
app.use(express.json({ limit: "4mb" }));
app.use(express.text({ type: ["text/plain", "message/rfc822"], limit: "4mb" }));

const PUBLIC = path.join(__dirname, "public");

// Absolute origin of this deployment, used for links handed to the browser
// extension and to anything else that needs to link back to a report.
function originOf(req) {
  if (process.env.PUBLIC_BASE_URL) return process.env.PUBLIC_BASE_URL.replace(/\/$/, "");
  const proto = req.get("x-forwarded-proto") || req.protocol || "https";
  return `${proto}://${req.get("host")}`;
}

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
    result.summary = await buildSummary(result);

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

// ---- Indicator export (#4) ----
// Two shapes of the same bundle: JSON for a SIEM, CSV for a ticket.
app.get("/api/report/:id/iocs", (req, res) => {
  const r = getReport(req.params.id);
  if (!r) return res.status(404).json({ error: "Report not found." });
  res.json(buildIOCs(r));
});

app.get("/api/report/:id/export.json", (req, res) => {
  const r = getReport(req.params.id);
  if (!r) return res.status(404).json({ error: "Report not found." });
  const bundle = buildIOCs(r);
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="phishdesk-${r.id}.json"`);
  res.send(JSON.stringify(bundle, null, 2));
});

app.get("/api/report/:id/export.csv", (req, res) => {
  const r = getReport(req.params.id);
  if (!r) return res.status(404).json({ error: "Report not found." });
  const bundle = buildIOCs(r);
  res.setHeader("Content-Type", "text/csv; charset=utf-8");
  res.setHeader("Content-Disposition", `attachment; filename="phishdesk-${r.id}.csv"`);
  res.send(iocsToCsv(bundle));
});

// ---- Browser-extension endpoint ----
// The extension reads the message that is open in Gmail or Outlook web and
// posts only the fields it can see: sender, subject, body text/HTML and the
// anchors on the page. Real transport headers are not exposed by those pages,
// so the analysis runs in "quick" mode: an absent Authentication-Results is
// reported as unknown rather than held against the message.
//
// CORS is opened for this one path only, because the caller is a browser
// extension on a mail origin. Nothing here writes anything the caller can read
// beyond its own report id.
function allowExtension(req, res, next) {
  res.setHeader("Access-Control-Allow-Origin", "*");
  res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
  res.setHeader("Access-Control-Allow-Headers", "content-type");
  res.setHeader("Access-Control-Max-Age", "600");
  if (req.method === "OPTIONS") return res.sendStatus(204);
  next();
}

app.post("/api/quick", allowExtension, async (req, res) => {
  try {
    const body = req.body || {};
    const from = String(body.from || "").slice(0, 500);
    const subject = String(body.subject || "").slice(0, 500);
    const text = String(body.text || "").slice(0, 200_000);
    const html = String(body.html || "").slice(0, 400_000);
    const source = String(body.source || "webmail").slice(0, 40);

    if (!from && !subject && !text && !html) {
      return res.status(400).json({ error: "No message content provided." });
    }

    // Rebuild a minimal RFC 5322 message so the same parser and engine run.
    const headerLines = [];
    if (from) headerLines.push(`From: ${from.replace(/[\r\n]+/g, " ")}`);
    if (body.to) headerLines.push(`To: ${String(body.to).replace(/[\r\n]+/g, " ").slice(0, 500)}`);
    if (body.replyTo) headerLines.push(`Reply-To: ${String(body.replyTo).replace(/[\r\n]+/g, " ").slice(0, 500)}`);
    if (subject) headerLines.push(`Subject: ${subject.replace(/[\r\n]+/g, " ")}`);
    headerLines.push(`X-PhishDesk-Source: ${source}`);
    // Extra headers the page did expose (Outlook sometimes shows a few).
    if (body.headers && typeof body.headers === "object") {
      for (const [k, v] of Object.entries(body.headers).slice(0, 40)) {
        const name = String(k).replace(/[^A-Za-z0-9-]/g, "");
        if (!name || /^(from|to|subject|reply-to)$/i.test(name)) continue;
        headerLines.push(`${name}: ${String(v).replace(/[\r\n]+/g, " ").slice(0, 1000)}`);
      }
    }
    const messageBody = html || text || "";
    const raw = `${headerLines.join("\n")}\n\n${messageBody}`;

    const links = extractLinks(messageBody);
    let enrich = { redirects: {}, rdap: {} };
    if (links.length && body.enrich !== false) {
      // Bounded: the extension is waiting on a banner, so only the first few
      // links get network checks.
      enrich = await enrichLinks(links.slice(0, 8), { doRedirects: true, doRdap: true });
    }

    const result = analyze(raw, enrich, { quick: true });
    result.summary = await buildSummary(result);

    const report = {
      id: newId(),
      createdAt: new Date().toISOString(),
      label: `extension: ${source}`,
      enriched: Boolean(links.length),
      result,
    };
    saveReport(report);

    const top = result.findings.filter((f) => f.weight > 0).sort((a, b) => b.weight - a.weight).slice(0, 6);
    res.json({
      ok: true,
      id: report.id,
      createdAt: report.createdAt,
      verdict: result.verdict,
      confidence: result.confidence,
      score: result.score,
      summary: result.summary,
      auth: {
        spf: result.authSummary.spf.result,
        dkim: result.authSummary.dkim.result,
        dmarc: result.authSummary.dmarc.result,
        known: result.authSummary.any,
      },
      reasons: top.map((f) => ({ title: f.title, detail: f.detail, weight: f.weight, severity: f.severity, category: f.category })),
      links: (result.links || []).slice(0, 20).map((l) => ({
        url: l.url,
        host: l.host,
        defanged: l.defanged,
        flags: l.flags,
      })),
      reportUrl: `${originOf(req)}/r/${report.id}`,
    });
  } catch (e) {
    console.error("quick error:", e);
    res.status(500).json({ error: "Analysis failed: " + (e.message || "unknown error") });
  }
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
      result.summary = narrate(result);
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
