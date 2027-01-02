// lib/ioc.js
// Turn a finished analysis into indicators of compromise that can leave the
// tool: a CSV and a JSON bundle for a ticket, a mail rule or a SIEM ingest.
//
// Every indicator is deduplicated by (type, value) and carries the evidence it
// came from, so an analyst can defend the export line by line.

import { defang, defangHost } from "./defang.js";

const RISK_ORDER = { high: 3, medium: 2, low: 1, info: 0 };

function riskForLink(link) {
  if (link.flags.includes("homoglyph")) return "high";
  if (link.flags.includes("lookalike")) return "high";
  if (link.flags.includes("text-mismatch")) return "high";
  if (link.flags.includes("ip-literal")) return "high";
  if (link.flags.includes("punycode")) return "high";
  if (link.flags.includes("shortener")) return "medium";
  return "info";
}

function noteForLink(link) {
  const bits = [];
  if (link.flags.includes("homoglyph")) bits.push(`homoglyph of ${link.lookalike?.brand || "a brand"}`);
  else if (link.flags.includes("lookalike")) bits.push(`lookalike of ${link.lookalike?.brand || "a brand"}`);
  if (link.flags.includes("punycode")) bits.push("punycode host");
  if (link.flags.includes("ip-literal")) bits.push("raw IP host");
  if (link.flags.includes("shortener")) bits.push("URL shortener");
  if (link.flags.includes("text-mismatch") && link.mismatch) {
    bits.push(`anchor text shows ${link.mismatch.shownHost}`);
  }
  if (link.redirect?.finalHost) bits.push(`resolves to ${link.redirect.finalHost}`);
  if (link.rdap?.ageDays != null) bits.push(`domain ${link.rdap.ageDays} days old`);
  return bits.join("; ");
}

/**
 * Build the indicator bundle for a report.
 * @param {object} report {id, createdAt, result}
 */
export function buildIOCs(report) {
  const res = report.result || {};
  const p = res.parsed || {};
  const seen = new Map();

  const add = (type, value, risk = "info", note = "", extra = {}) => {
    const v = String(value || "").trim();
    if (!v) return;
    const key = `${type}\u0000${v.toLowerCase()}`;
    const existing = seen.get(key);
    if (existing) {
      // keep the higher risk and merge notes
      if (RISK_ORDER[risk] > RISK_ORDER[existing.risk]) existing.risk = risk;
      if (note && !existing.note.includes(note)) existing.note = [existing.note, note].filter(Boolean).join("; ");
      return;
    }
    seen.set(key, {
      type,
      value: v,
      defanged: type === "url" ? defang(v) : type === "domain" || type === "ip" ? defangHost(v) : "",
      risk,
      note,
      ...extra,
    });
  };

  // URLs and their hosts
  for (const l of res.links || []) {
    const risk = riskForLink(l);
    add("url", l.url, risk, noteForLink(l), { host: l.host || "", source: "message body" });
    if (l.host) add("domain", l.host, risk, noteForLink(l), { source: "message body" });
    if (l.redirect?.finalHost) {
      add("domain", l.redirect.finalHost, risk, `redirect target of ${defangHost(l.host)}`, { source: "redirect chain" });
    }
  }

  // Sender identity
  const from = p.from;
  if (from?.address) add("email", from.address, "info", "From (visible sender)", { source: "From header" });
  if (from?.domain) add("domain", from.domain, "info", "From domain", { source: "From header" });
  if (p.replyTo?.address) add("email", p.replyTo.address, "medium", "Reply-To (replies are diverted here)", { source: "Reply-To header" });
  if (p.replyTo?.domain) add("domain", p.replyTo.domain, "medium", "Reply-To domain", { source: "Reply-To header" });
  if (p.returnPath?.address) add("email", p.returnPath.address, "info", "Return-Path (envelope sender)", { source: "Return-Path header" });
  if (p.returnPath?.domain) add("domain", p.returnPath.domain, "info", "Return-Path domain", { source: "Return-Path header" });
  for (const a of p.to || []) add("email", a.address, "info", "Recipient", { source: "To header" });

  // Hop IPs
  for (const hop of p.received || []) {
    if (hop.ip) add("ip", hop.ip, "info", `Received hop from ${hop.from || "unknown host"}`, { source: `Received line ${hop.header?.line ?? ""}`.trim() });
  }

  // Attachments
  for (const a of res.attachments || []) {
    const risk = a.flags?.some((f) => ["executable", "double-extension", "rtl-override"].includes(f))
      ? "high"
      : a.flags?.length
        ? "medium"
        : "info";
    add("attachment", a.name, risk, (a.flags || []).join(", ") || a.contentType || "", { source: `MIME line ${a.line ?? ""}`.trim() });
  }

  // Message identity
  if (p.messageId) add("message-id", p.messageId, "info", "Message-ID", { source: "Message-ID header" });
  if (p.subject) add("subject", p.subject, "info", "Subject line", { source: "Subject header" });

  const iocs = [...seen.values()].sort((a, b) => {
    const r = RISK_ORDER[b.risk] - RISK_ORDER[a.risk];
    if (r) return r;
    return a.type.localeCompare(b.type) || a.value.localeCompare(b.value);
  });

  const counts = iocs.reduce((acc, i) => ((acc[i.type] = (acc[i.type] || 0) + 1), acc), {});

  return {
    tool: "Phishing Forensics Desk",
    reportId: report.id || "",
    createdAt: report.createdAt || new Date().toISOString(),
    exportedAt: new Date().toISOString(),
    verdict: res.verdict || "",
    confidence: res.confidence ?? null,
    score: res.score ?? null,
    counts,
    iocs,
  };
}

const CSV_COLUMNS = ["type", "value", "defanged", "risk", "note", "source"];

function csvCell(v) {
  // A subject line can start with "=" and spreadsheets run that as a formula.
  // The leading apostrophe keeps it as text.
  const s = String(v ?? "").replace(/^(?=[=+\-@\t\r])/, "'");
  return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/** Serialise an IOC bundle as CSV with a header row. */
export function iocsToCsv(bundle) {
  const rows = [CSV_COLUMNS.join(",")];
  for (const ioc of bundle.iocs || []) {
    rows.push(CSV_COLUMNS.map((c) => csvCell(ioc[c])).join(","));
  }
  return rows.join("\n") + "\n";
}
