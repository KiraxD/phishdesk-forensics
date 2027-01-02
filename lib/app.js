// lib/app.js
// The Express application, built but not started.
//
// Split out of server.js so the same app can be run two ways without a second
// copy of the routes: `npm start` listens on a port (server.js), and a
// serverless platform imports this and hands the instance to its own handler
// (api/index.js on Vercel). Nothing here binds a port, seeds data or installs
// signal handlers — that belongs to whoever starts the app.

// server.js — PhishDesk
// Express app: static UI + JSON API + shareable report pages.
//
// Layout of this file:
//   1. app setup and middleware (config, logging, headers, limits, rate limit)
//   2. API routes (validation -> analysis -> store)
//   3. static assets and SPA fallback
//   4. boot: seed, listen, graceful shutdown
//
// All configuration is read once in lib/config.js.

import express from "express";
import path from "node:path";
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

// The version comes from package.json, not from npm_package_version: a host that
// starts the app with `node server.js` never sets that variable, so the health
// endpoint would otherwise report a hardcoded string instead of what is deployed.
const VERSION = (() => {
  try {
    return JSON.parse(readFileSync(new URL("../package.json", import.meta.url), "utf8")).version || "0.0.0";
  } catch {
    return "0.0.0";
  }
})();

import { config } from "./config.js";
import { analyze } from "../core/analyzer.js";
import { extractLinks, registrableDomain } from "../core/links.js";
import { parseEmail } from "../core/parser.js";
import { enrichLinks, rdapLookup } from "./enrich.js";
import { SAMPLES, getSample } from "../core/samples.js";
import { saveReport, getReport, listReports, deleteReport, newId } from "./store.js";
import { buildSummary, narrate } from "../core/summary.js";
import { buildIOCs, iocsToCsv } from "../core/ioc.js";
import {
  createLogger,
  requestContext,
  securityHeaders,
  rateLimit,
  apiNotFound,
  errorHandler,
  notFound,
  badRequest,
  asyncHandler,
  hasToken,
  unauthorized,
} from "./http.js";
import { asObject, asString, asBoolean, asInt, asReportId } from "./validate.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const log = createLogger(config.logLevel);


const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");

/**
 * Build the Express app: middleware, API routes, static assets, SPA fallback.
 * @returns {import("express").Express}
 */
export function createApp() {
  const app = express();


  app.disable("x-powered-by");
  app.set("trust proxy", config.trustProxy);

  app.use(requestContext(log));
  app.use(securityHeaders({ isProduction: config.isProduction }));
  app.use(express.json({ limit: config.limits.maxJsonBytes }));
  app.use(express.text({ type: ["text/plain", "message/rfc822"], limit: config.limits.maxJsonBytes }));

  const PUBLIC = path.join(ROOT, "public");
  const CORE = path.join(ROOT, "core");

  /** Absolute origin of this deployment, for links handed back to callers. */
  function originOf(req) {
    if (config.publicBaseUrl) return config.publicBaseUrl;
    return `${req.protocol}://${req.get("host")}`;
  }

  // Body splitter used only to find links before the full parse.
  function bodyOf(raw) {
    const norm = raw.replace(/\r\n/g, "\n");
    const idx = norm.indexOf("\n\n");
    return idx >= 0 ? norm.slice(idx + 2) : norm;
  }

  async function analyzeWithEnrichment(raw, { enrich }) {
    let result = { redirects: {}, rdap: {} };
    if (!enrich) return result;
    const links = extractLinks(bodyOf(raw));
    if (links.length) result = await enrichLinks(links, { doRedirects: true, doRdap: true });

    // The sender's own domain matters as much as the links: a domain registered
    // last week cannot have the history the message claims. Looked up once, and
    // only when it is not a free mailbox or a reserved name (enrich.js refuses
    // those itself).
    try {
      const fromDomain = parseEmail(raw).from?.domain || "";
      const reg = fromDomain ? registrableDomain(fromDomain) : "";
      if (reg && !result.rdap[reg]) {
        result.rdap[reg] = await rdapLookup(reg);
      }
    } catch { /* a message that will not parse still gets analysed */ }

    return result;
  }

  // ---------------------------------------------------------------------------
  // API
  // ---------------------------------------------------------------------------

  const api = express.Router();
  api.use(rateLimit(config.rateLimit));

  // Saved reports quote somebody's mail, and link checks make this server fetch
  // addresses a stranger chose. Both need the owner's token. Without a token set,
  // the API only analyses: it stores nothing and contacts nothing.
  const isOwner = (req) => hasToken(req, config.apiToken);
  const ownerOnly = (req, _res, next) =>
    next(isOwner(req) ? undefined : unauthorized("Saved reports need PHISHDESK_API_TOKEN, sent as a bearer token."));
  api.use(["/report", "/history"], ownerOnly);

  api.get("/health", (_req, res) =>
    res.json({ ok: true, time: new Date().toISOString(), version: VERSION })
  );

  api.get("/samples", (_req, res) => {
    res.json(SAMPLES.map((s) => ({ key: s.key, name: s.name, blurb: s.blurb, expected: s.expected })));
  });

  api.get("/sample/:key", (req, res) => {
    const s = getSample(req.params.key);
    if (!s) throw notFound("Unknown sample.");
    res.json({ key: s.key, name: s.name, raw: s.raw, expected: s.expected });
  });

  // Analyze a raw email. Body: { raw, label?, enrich? } or a raw text body.
  api.post("/analyze", asyncHandler(async (req, res) => {
    let raw = "";
    let label = "";
    let wantEnrich = true;

    if (typeof req.body === "string") {
      raw = req.body;
    } else {
      const body = asObject(req.body);
      raw = asString(body.raw, { name: "raw", max: config.limits.maxEmailBytes, required: true, trim: false });
      label = asString(body.label, { name: "label", max: 120 });
      const enrichFlag = asBoolean(body.enrich, { name: "enrich" });
      if (enrichFlag === false || req.query.enrich === "0") wantEnrich = false;
    }

    raw = String(raw || "").trim();
    if (!raw) throw badRequest("No email content provided.");
    if (raw.length > config.limits.maxEmailBytes) {
      throw badRequest(`Email too large (max ${config.limits.maxEmailBytes} bytes).`);
    }

    const owner = isOwner(req);
    if (!owner) wantEnrich = false;
    const enrich = await analyzeWithEnrichment(raw, { enrich: wantEnrich });
    const result = analyze(raw, enrich);
    result.summary = await buildSummary(result);

    const report = { id: owner ? newId() : null, createdAt: new Date().toISOString(), label, enriched: wantEnrich, result };
    if (owner) saveReport(report);

    res.json({ id: report.id, createdAt: report.createdAt, enriched: wantEnrich, result });
  }));

  api.get("/report/:id", (req, res) => {
    const r = getReport(asReportId(req.params.id));
    if (!r) throw notFound("Report not found.");
    res.json(r);
  });

  api.delete("/report/:id", (req, res) => {
    const ok = deleteReport(asReportId(req.params.id));
    res.json({ deleted: ok });
  });

  api.get("/history", (req, res) => {
    res.json(listReports(asInt(req.query.limit, { name: "limit", min: 1, max: 500, fallback: 100 })));
  });

  // Indicator export: one bundle, two shapes.
  api.get("/report/:id/iocs", (req, res) => {
    const r = getReport(asReportId(req.params.id));
    if (!r) throw notFound("Report not found.");
    res.json(buildIOCs(r));
  });

  api.get("/report/:id/export.json", (req, res) => {
    const r = getReport(asReportId(req.params.id));
    if (!r) throw notFound("Report not found.");
    const bundle = buildIOCs(r);
    res.setHeader("Content-Type", "application/json; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="phishdesk-${r.id}.json"`);
    res.send(JSON.stringify(bundle, null, 2));
  });

  api.get("/report/:id/export.csv", (req, res) => {
    const r = getReport(asReportId(req.params.id));
    if (!r) throw notFound("Report not found.");
    const bundle = buildIOCs(r);
    res.setHeader("Content-Type", "text/csv; charset=utf-8");
    res.setHeader("Content-Disposition", `attachment; filename="phishdesk-${r.id}.csv"`);
    res.send(iocsToCsv(bundle));
  });

  // ---- browser-extension endpoint ----
  // The extension reads the message open in Gmail or Outlook web and posts only
  // the fields it can see. Transport headers are not exposed by those pages, so
  // the analysis runs in "quick" mode: absent Authentication-Results is reported
  // as unknown rather than held against the message.
  //
  // CORS is opened for this one path only, because the caller is a browser
  // extension on a mail origin.
  function allowExtension(req, res, next) {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "POST, OPTIONS");
    res.setHeader("Access-Control-Allow-Headers", "content-type");
    res.setHeader("Access-Control-Max-Age", "600");
    if (req.method === "OPTIONS") return res.sendStatus(204);
    next();
  }

  api.post("/quick", allowExtension, asyncHandler(async (req, res) => {
    const body = asObject(req.body);
    const from = asString(body.from, { name: "from", max: 500 });
    const to = asString(body.to, { name: "to", max: 500 });
    const replyTo = asString(body.replyTo, { name: "replyTo", max: 500 });
    const subject = asString(body.subject, { name: "subject", max: 500 });
    const text = asString(body.text, { name: "text", max: 200_000, trim: false });
    const html = asString(body.html, { name: "html", max: 400_000, trim: false });
    const source = asString(body.source, { name: "source", max: 40 }) || "webmail";

    if (!from && !subject && !text && !html) throw badRequest("No message content provided.");

    const headerLines = [];
    if (from) headerLines.push(`From: ${from.replace(/[\r\n]+/g, " ")}`);
    if (to) headerLines.push(`To: ${to.replace(/[\r\n]+/g, " ")}`);
    if (replyTo) headerLines.push(`Reply-To: ${replyTo.replace(/[\r\n]+/g, " ")}`);
    if (subject) headerLines.push(`Subject: ${subject.replace(/[\r\n]+/g, " ")}`);
    headerLines.push(`X-PhishDesk-Source: ${source}`);

    if (body.headers != null) {
      const headers = asObject(body.headers, "headers");
      for (const [k, v] of Object.entries(headers).slice(0, 40)) {
        const name = String(k).replace(/[^A-Za-z0-9-]/g, "");
        if (!name || /^(from|to|subject|reply-to)$/i.test(name)) continue;
        headerLines.push(`${name}: ${asString(v, { name: `headers.${name}`, max: 1000 }).replace(/[\r\n]+/g, " ")}`);
      }
    }

    const messageBody = html || text || "";
    const raw = `${headerLines.join("\n")}\n\n${messageBody}`;

    const links = extractLinks(messageBody);
    let enrich = { redirects: {}, rdap: {} };
    const owner = isOwner(req);
    if (owner && links.length && body.enrich !== false) {
      // Bounded: the extension is waiting on a banner, so only the first few
      // links get network checks.
      enrich = await enrichLinks(links.slice(0, 8), { doRedirects: true, doRdap: true });
    }

    const result = analyze(raw, enrich, { quick: true });
    result.summary = await buildSummary(result);

    const report = {
      id: owner ? newId() : null,
      createdAt: new Date().toISOString(),
      label: `extension: ${source}`,
      enriched: owner && Boolean(links.length),
      result,
    };
    if (owner) saveReport(report);

    const top = result.findings.filter((f) => f.weight > 0).sort((a, b) => b.weight - a.weight).slice(0, 6);
    res.json({
      ok: true,
      id: report.id,
      createdAt: report.createdAt,
      verdict: result.verdict,
      confidence: result.confidence,
      score: result.score,
      summary: result.summary,
      scam: result.scam?.primary
        ? { key: result.scam.primary.key, name: result.scam.primary.name, nextStep: result.scam.primary.nextStep }
        : null,
      auth: {
        spf: result.authSummary.spf.result,
        dkim: result.authSummary.dkim.result,
        dmarc: result.authSummary.dmarc.result,
        known: result.authSummary.any,
      },
      reasons: top.map((f) => ({ title: f.title, detail: f.detail, weight: f.weight, severity: f.severity, category: f.category })),
      links: (result.links || []).slice(0, 20).map((l) => ({ url: l.url, host: l.host, defanged: l.defanged, flags: l.flags })),
      reportUrl: owner ? `${originOf(req)}/r/${report.id}` : null,
    });
  }));

  app.use("/api", api);
  app.use("/api", apiNotFound());

  // ---------------------------------------------------------------------------
  // Static assets & SPA
  // ---------------------------------------------------------------------------
  // Shareable report pages (/r/:id) and both design directions (/ and /b/*) are
  // served by the single SPA shell; the client router resolves the screen. Report
  // ids are base64url (no dot), so they fall through to the SPA fallback.
  app.use("/vendor", express.static(path.join(ROOT, "dist", "vendor"), { maxAge: config.isProduction ? "7d" : 0 }));
  app.use("/core", express.static(CORE, {
    maxAge: config.isProduction ? "1h" : 0,
  }));

  app.use(
    express.static(PUBLIC, {
      maxAge: config.isProduction ? "1h" : 0,
      setHeaders(res, filePath) {
        if (filePath.endsWith("sw.js") || filePath.endsWith("index.html")) {
          res.setHeader("Cache-Control", "no-cache");
        }
      },
    })
  );

  app.get("*", (req, res, next) => {
    if (req.path.startsWith("/api/")) return next();
    if (path.extname(req.path)) return next();
    res.sendFile(path.join(PUBLIC, "index.html"));
  });

  app.use(errorHandler(log));


  return app;
}

export { VERSION };
