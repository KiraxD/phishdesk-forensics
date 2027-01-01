// lib/analyzer.js
// The transparent weighted-evidence engine. Takes a parsed email plus any
// enrichment (redirect chains, RDAP ages) and produces:
//   - findings[]  (each cites the exact artifact that produced it)
//   - verdict, confidence, score
//   - a plain-English explanation generated FROM the findings (no model).
// Nothing here is a black box: every number is attributable.

import { parseEmail } from "./parser.js";
import { extractLinks, registrableDomain, classifyHost } from "./links.js";
import { extractAttachments } from "./attachments.js";
import { buildAuthSummary } from "./auth.js";

const PRESSURE_PATTERNS = [
  { re: /\burgent(?:ly)?\b/i, label: "urgent" },
  { re: /\bimmediate(?:ly)?\b/i, label: "immediate action" },
  { re: /\baction (?:is )?required\b/i, label: "action required" },
  { re: /\bverify your (?:account|identity|information)\b/i, label: "verify your account" },
  { re: /\bconfirm your (?:account|identity|password|details)\b/i, label: "confirm your identity" },
  { re: /\b(?:account|access) (?:has been |is |will be )?(?:suspend|lock|disabl|restrict|clos)/i, label: "account suspended/locked" },
  { re: /\bunusual (?:activity|sign[- ]?in|login)\b/i, label: "unusual activity" },
  { re: /\bwithin \d+ ?(?:hours|hrs|days|minutes)\b/i, label: "time-limited deadline" },
  { re: /\bfinal notice\b/i, label: "final notice" },
  { re: /\bact now\b/i, label: "act now" },
  { re: /\bclick (?:here|below|the link)\b/i, label: "click here" },
  { re: /\bfailure to\b/i, label: "failure to (threat)" },
  { re: /\bpassword (?:has )?expir/i, label: "password expired" },
  { re: /\bupdate your (?:payment|billing|card)\b/i, label: "update your payment" },
  { re: /\bsecurity alert\b/i, label: "security alert" },
  { re: /\bunauthoriz(?:ed|e)\b/i, label: "unauthorized access" },
  { re: /\bre[- ]?activate\b/i, label: "reactivate" },
  { re: /\bvalidate your\b/i, label: "validate your (account)" },
  { re: /\bavoid (?:suspension|closure|deactivation)\b/i, label: "avoid suspension" },
  { re: /\byour account will be\b/i, label: "your account will be…" },
];

// ---- weight table (single source of truth, shown in the UI) ----
export const WEIGHTS = {
  dmarcFail: 22,
  spfFail: 15,
  dkimFail: 12,
  spfSoft: 6,
  noAuth: 5,
  returnPathMismatch: 14,
  replyToMismatch: 10,
  displayNameBrandSpoof: 16,
  fromDisplayLooksLikeAddress: 12,
  lookalikeLink: 28,
  homoglyphLink: 26,
  punycodeLink: 18,
  ipLiteralLink: 20,
  shortenerLink: 9,
  textDestMismatch: 22,
  freshDomain7: 24,
  freshDomain30: 14,
  freshDomain90: 7,
  executableAttachment: 30,
  doubleExtensionAttachment: 34,
  macroAttachment: 16,
  rtlAttachment: 20,
  pressurePerHit: 5,
  pressureCap: 20,
  // reassuring (negative)
  spfPass: -8,
  dkimPass: -8,
  dmarcPass: -11,
  allAuthPass: -6,
  returnPathAligned: -4,
};

function mkFinding(o) {
  return {
    id: o.id,
    category: o.category,
    title: o.title,
    detail: o.detail,
    weight: o.weight,
    severity: o.severity || severityForWeight(o.weight),
    evidence: o.evidence || null,
  };
}

function severityForWeight(w) {
  if (w <= -1) return "good";
  if (w >= 28) return "critical";
  if (w >= 16) return "high";
  if (w >= 8) return "medium";
  if (w > 0) return "low";
  return "info";
}

function headerEvidence(header, note) {
  if (!header) return null;
  return {
    kind: "header",
    header: header.rawName || header.name,
    line: header.line,
    endLine: header.endLine,
    text: header.rawLines.map((l) => l.text).join("\n"),
    lines: header.rawLines.map((l) => l.n),
    note: note || "",
  };
}

/**
 * Run the full analysis.
 * @param {string} raw raw email text
 * @param {object} enrich  { redirects: {url: {chain, finalHost, error}}, rdap: {domain: {created, ageDays, error}} }
 */
export function analyze(raw, enrich = {}, opts = {}) {
  // opts.quick: the caller only has what a browser page exposed (no real
  // headers), so an absent Authentication-Results is not held against the
  // message. Everything else behaves identically.
  const quick = Boolean(opts.quick);
  const p = parseEmail(raw);
  const findings = [];
  const redirects = enrich.redirects || {};
  const rdap = enrich.rdap || {};

  // ---------------------------------------------------------------
  // 1. Authentication (SPF / DKIM / DMARC)
  // ---------------------------------------------------------------
  const authByMethod = {}; // method -> {outcome, domain, header}
  for (const arh of p.authResultsHeaders) {
    for (const r of arh.results) {
      // keep the most "decisive" per method (fail beats pass beats none for visibility,
      // but we keep the first seen with its header for citation)
      if (!authByMethod[r.method]) {
        authByMethod[r.method] = { ...r, header: arh.header };
      }
    }
  }
  // Received-SPF as a fallback source of SPF
  if (!authByMethod.spf && p.receivedSpf.length) {
    const rs = p.receivedSpf[0];
    authByMethod.spf = { method: "spf", outcome: rs.outcome, domain: rs.domain, header: rs.header };
  }

  const authSummary = { spf: null, dkim: null, dmarc: null };
  const PASS = new Set(["pass"]);
  const FAIL = new Set(["fail", "hardfail", "permerror", "reject"]);
  const SOFT = new Set(["softfail", "neutral", "none", "temperror", "quarantine", "policy"]);

  for (const method of ["spf", "dkim", "dmarc"]) {
    const a = authByMethod[method];
    if (!a) continue;
    authSummary[method] = { outcome: a.outcome, domain: a.domain };
    const ev = headerEvidence(a.header, `${method}=${a.outcome}${a.domain ? " (" + a.domain + ")" : ""}`);
    if (PASS.has(a.outcome)) {
      const w =
        method === "spf" ? WEIGHTS.spfPass : method === "dkim" ? WEIGHTS.dkimPass : WEIGHTS.dmarcPass;
      findings.push(mkFinding({
        id: `auth-${method}-pass`, category: "auth",
        title: `${method.toUpperCase()} passed${a.domain ? " for " + a.domain : ""}`,
        detail: `${method.toUpperCase()} authentication returned "pass"${a.domain ? ` for domain ${a.domain}` : ""}. This is a legitimacy signal.`,
        weight: w, evidence: ev,
      }));
    } else if (FAIL.has(a.outcome)) {
      const w =
        method === "spf" ? WEIGHTS.spfFail : method === "dkim" ? WEIGHTS.dkimFail : WEIGHTS.dmarcFail;
      findings.push(mkFinding({
        id: `auth-${method}-fail`, category: "auth",
        title: `${method.toUpperCase()} FAILED${a.domain ? " for " + a.domain : ""}`,
        detail: `${method.toUpperCase()} returned "${a.outcome}". A sender who cannot authenticate as the domain they claim is a strong forgery indicator.`,
        weight: w, evidence: ev,
      }));
    } else if (SOFT.has(a.outcome) && method === "spf") {
      findings.push(mkFinding({
        id: `auth-spf-soft`, category: "auth",
        title: `SPF inconclusive (${a.outcome})`,
        detail: `SPF returned "${a.outcome}", meaning the sending server is not clearly authorised by the claimed domain.`,
        weight: WEIGHTS.spfSoft, evidence: ev,
      }));
    } else {
      findings.push(mkFinding({
        id: `auth-${method}-other`, category: "auth",
        title: `${method.toUpperCase()} result: ${a.outcome}`,
        detail: `${method.toUpperCase()} returned "${a.outcome}".`,
        weight: method === "dmarc" ? 4 : 2, evidence: ev,
      }));
    }
  }

  const allPass =
    authSummary.spf?.outcome === "pass" &&
    authSummary.dkim?.outcome === "pass" &&
    authSummary.dmarc?.outcome === "pass";
  if (allPass) {
    findings.push(mkFinding({
      id: "auth-all-pass", category: "auth",
      title: "SPF, DKIM and DMARC all passed",
      detail: "All three authentication mechanisms aligned and passed — consistent with a genuinely authorised sender.",
      weight: WEIGHTS.allAuthPass,
      evidence: headerEvidence(p.authResultsHeaders[0]?.header, "combined result"),
    }));
  }
  if (!quick && !authByMethod.spf && !authByMethod.dkim && !authByMethod.dmarc) {
    findings.push(mkFinding({
      id: "auth-none", category: "auth",
      title: "No authentication results present",
      detail: "The message carries no Authentication-Results or Received-SPF header, so SPF/DKIM/DMARC could not be evaluated from the message itself.",
      weight: WEIGHTS.noAuth, evidence: null,
    }));
  }

  // ---------------------------------------------------------------
  // 2. Identity: From / Return-Path / Reply-To / display-name spoof
  // ---------------------------------------------------------------
  const fromDomain = p.from?.domain || "";
  const rpDomain = p.returnPath?.domain || "";
  const replyDomain = p.replyTo?.domain || "";

  if (fromDomain && rpDomain) {
    if (registrableDomain(fromDomain) !== registrableDomain(rpDomain)) {
      findings.push(mkFinding({
        id: "id-returnpath-mismatch", category: "identity",
        title: "Return-Path domain differs from From domain",
        detail: `The visible sender is ${p.from.address} (${fromDomain}) but the envelope Return-Path is ${p.returnPath.address} (${rpDomain}). Bounces and the true origin point elsewhere than the claimed sender.`,
        weight: WEIGHTS.returnPathMismatch,
        evidence: headerEvidence(p.returnPath.header, `Return-Path domain ${rpDomain} ≠ From domain ${fromDomain}`),
      }));
    } else {
      findings.push(mkFinding({
        id: "id-returnpath-aligned", category: "identity",
        title: "Return-Path aligns with From",
        detail: `Return-Path (${rpDomain}) and From (${fromDomain}) share the same registrable domain.`,
        weight: WEIGHTS.returnPathAligned,
        evidence: headerEvidence(p.returnPath.header, "aligned"),
      }));
    }
  }

  if (fromDomain && replyDomain && registrableDomain(fromDomain) !== registrableDomain(replyDomain)) {
    findings.push(mkFinding({
      id: "id-replyto-mismatch", category: "identity",
      title: "Reply-To points to a different domain",
      detail: `Replies would go to ${p.replyTo.address} (${replyDomain}), not the From domain ${fromDomain}. A common trick to harvest responses away from the spoofed brand.`,
      weight: WEIGHTS.replyToMismatch,
      evidence: headerEvidence(p.replyTo.header, `Reply-To ${replyDomain} ≠ From ${fromDomain}`),
    }));
  }

  // sender-domain lookalike: the From domain itself imitates a known brand
  if (fromDomain) {
    const cls = classifyHost(fromDomain);
    if (cls.lookalike) {
      findings.push(mkFinding({
        id: "id-sender-lookalike", category: "identity",
        title: `Sender domain imitates ${cls.lookalike.brand}: ${fromDomain}`,
        detail: `The From domain "${fromDomain}" contains "${cls.lookalike.matchedLabel}", which normalises to "${cls.lookalike.brand}" (digit/letter and rn→m substitution) but is not the real ${cls.lookalike.domain}.`,
        weight: WEIGHTS.lookalikeLink,
        evidence: headerEvidence(p.from.header, `${fromDomain} → normalises to ${cls.lookalike.brand}`),
      }));
    }
  }

  // display-name brand spoof: display name mentions a brand but the from-domain
  // is not that brand's domain (or is a lookalike).
  if (p.from?.display) {
    const disp = p.from.display.toLowerCase();
    const brandHit = [
      "paypal", "microsoft", "apple", "amazon", "google", "netflix", "facebook",
      "instagram", "linkedin", "chase", "wells fargo", "bank of america", "dhl",
      "fedex", "ups", "usps", "dropbox", "docusign", "coinbase", "binance",
      "office 365", "outlook", "icloud", "it support", "help desk", "security team", "support team",
    ].find((b) => disp.includes(b));
    if (brandHit) {
      const brandDomain = brandHit.replace(/\s+/g, "") + ".com";
      const aligned = fromDomain && registrableDomain(fromDomain).startsWith(brandHit.replace(/\s+/g, ""));
      if (!aligned && fromDomain) {
        findings.push(mkFinding({
          id: "id-displayname-spoof", category: "identity",
          title: `Display name claims "${p.from.display}" but domain is ${fromDomain}`,
          detail: `The From display name invokes "${brandHit}" while the actual address domain is ${fromDomain}, which is not that organisation's domain. Display names are free text and are a primary impersonation vector.`,
          weight: WEIGHTS.displayNameBrandSpoof,
          evidence: headerEvidence(p.from.header, `display "${p.from.display}" vs domain ${fromDomain}`),
        }));
      }
    }
    // display name that is itself an email address different from the real address
    const dispAddr = disp.match(/[^\s]+@[^\s]+/);
    if (dispAddr && p.from.address && !dispAddr[0].includes(fromDomain)) {
      findings.push(mkFinding({
        id: "id-displayname-fakeaddr", category: "identity",
        title: "Display name shows a different email address",
        detail: `The display name reads like "${dispAddr[0]}" but the real address is ${p.from.address}. Clients often show only the display name.`,
        weight: WEIGHTS.fromDisplayLooksLikeAddress,
        evidence: headerEvidence(p.from.header, "display-name shows a false address"),
      }));
    }
  }

  // ---------------------------------------------------------------
  // 3. Links
  // ---------------------------------------------------------------
  const links = extractLinks(p.body).map((l) => {
    const red = redirects[l.url];
    const domainInfo = rdap[l.registrable] || rdap[l.host];
    return { ...l, redirect: red || null, rdap: domainInfo || null };
  });

  for (const l of links) {
    if (l.homoglyph) {
      findings.push(mkFinding({
        id: `link-homoglyph-${l.host}`, category: "links",
        title: `Homoglyph domain: ${l.host} renders as ${l.homoglyph.shown}`,
        detail: `The host renders as "${l.homoglyph.shown}" using non-Latin characters that read as Latin letters, and those letters fold to "${l.homoglyph.brand}". The genuine domain is ${l.homoglyph.domain}. This is a deliberate homograph impersonation, not a typo.`,
        weight: WEIGHTS.homoglyphLink,
        evidence: { kind: "url", ref: l.url, text: `${l.host}\nrenders as  ${l.homoglyph.shown}` },
      }));
    } else if (l.lookalike) {
      findings.push(mkFinding({
        id: `link-lookalike-${l.host}`, category: "links",
        title: `Lookalike domain: ${l.host} imitates ${l.lookalike.brand}`,
        detail: `The host "${l.host}" normalises to "${l.lookalike.brand}" (digit/letter and rn→m substitution) but is not the real ${l.lookalike.domain}. This is a deliberate brand-impersonation domain.`,
        weight: WEIGHTS.lookalikeLink,
        evidence: { kind: "url", ref: l.url, text: `${l.host}  →  normalises to ${l.lookalike.brand}`, note: `real brand: ${l.lookalike.domain}` },
      }));
    }
    if (l.flags.includes("punycode")) {
      findings.push(mkFinding({
        id: `link-puny-${l.host}`, category: "links",
        title: `Punycode (xn--) host: ${l.host}`,
        detail: `The host uses punycode encoding, which can render as a lookalike of a real domain using non-Latin characters (homograph attack).`,
        weight: WEIGHTS.punycodeLink,
        evidence: { kind: "url", ref: l.url, text: l.host },
      }));
    }
    if (l.flags.includes("ip-literal")) {
      findings.push(mkFinding({
        id: `link-ip-${l.host}`, category: "links",
        title: `Link points directly to an IP address: ${l.host}`,
        detail: `Legitimate brands link to named domains, not raw IP literals. IP-literal links evade domain reputation and hide ownership.`,
        weight: WEIGHTS.ipLiteralLink,
        evidence: { kind: "url", ref: l.url, text: l.host },
      }));
    }
    if (l.flags.includes("shortener")) {
      findings.push(mkFinding({
        id: `link-short-${l.host}`, category: "links",
        title: `URL shortener used: ${l.host}`,
        detail: `Shorteners hide the true destination${l.redirect?.finalHost ? ` (this one resolved to ${l.redirect.finalHost})` : ""}. Common in phishing to bypass link inspection.`,
        weight: WEIGHTS.shortenerLink,
        evidence: { kind: "url", ref: l.url, text: l.host, note: l.redirect?.finalHost ? `final host: ${l.redirect.finalHost}` : "" },
      }));
    }
    if (l.mismatch) {
      findings.push(mkFinding({
        id: `link-textmismatch-${l.host}`, category: "links",
        title: `Link text hides its real destination`,
        detail: `The link is displayed as "${l.text}" (host ${l.mismatch.shownHost}) but actually points to ${l.mismatch.realHost}. The visible text and the href disagree.`,
        weight: WEIGHTS.textDestMismatch,
        evidence: { kind: "url", ref: l.url, text: `shown: ${l.mismatch.shownHost}\nreal:  ${l.mismatch.realHost}` },
      }));
    }
    // domain age from RDAP
    if (l.rdap && typeof l.rdap.ageDays === "number" && l.rdap.ageDays >= 0) {
      const age = l.rdap.ageDays;
      let w = 0, band = "";
      if (age <= 7) { w = WEIGHTS.freshDomain7; band = "≤ 7 days"; }
      else if (age <= 30) { w = WEIGHTS.freshDomain30; band = "≤ 30 days"; }
      else if (age <= 90) { w = WEIGHTS.freshDomain90; band = "≤ 90 days"; }
      if (w > 0) {
        findings.push(mkFinding({
          id: `link-freshdomain-${l.registrable}`, category: "links",
          title: `Freshly registered domain: ${l.registrable} (${age} days old)`,
          detail: `${l.registrable} was registered on ${l.rdap.created} — only ${age} days ago (${band}). Phishing infrastructure is typically brand-new.`,
          weight: w,
          evidence: { kind: "url", ref: l.url, text: `${l.registrable} registered ${l.rdap.created}`, note: `RDAP age: ${age} days` },
        }));
      }
    }
  }

  // ---------------------------------------------------------------
  // 4. Attachments
  // ---------------------------------------------------------------
  const attachments = extractAttachments(p);
  for (const a of attachments) {
    if (a.flags.includes("double-extension")) {
      findings.push(mkFinding({
        id: `att-double-${a.name}`, category: "attachments",
        title: `Double-extension attachment: ${a.name}`,
        detail: `"${a.name}" disguises an executable as a document (e.g. .pdf.exe). This is a classic malware-delivery pattern.`,
        weight: WEIGHTS.doubleExtensionAttachment,
        evidence: { kind: "attachment", ref: a.name, line: a.line, text: a.rawLine },
      }));
    } else if (a.flags.includes("executable")) {
      findings.push(mkFinding({
        id: `att-exe-${a.name}`, category: "attachments",
        title: `Executable attachment: ${a.name}`,
        detail: `"${a.name}" is a directly executable file type (.${a.ext}). Legitimate business email rarely attaches executables.`,
        weight: WEIGHTS.executableAttachment,
        evidence: { kind: "attachment", ref: a.name, line: a.line, text: a.rawLine },
      }));
    }
    if (a.flags.includes("macro-enabled")) {
      findings.push(mkFinding({
        id: `att-macro-${a.name}`, category: "attachments",
        title: `Macro-enabled document: ${a.name}`,
        detail: `"${a.name}" is a macro-enabled Office file (.${a.ext}), frequently used to run malicious code on open.`,
        weight: WEIGHTS.macroAttachment,
        evidence: { kind: "attachment", ref: a.name, line: a.line, text: a.rawLine },
      }));
    }
    if (a.flags.includes("rtl-override")) {
      findings.push(mkFinding({
        id: `att-rtl-${a.name}`, category: "attachments",
        title: `Right-to-left override in filename: ${a.name}`,
        detail: `The filename contains a Unicode RTL-override character used to visually reverse the extension (e.g. show "…fdp.exe" as "…exe.pdf").`,
        weight: WEIGHTS.rtlAttachment,
        evidence: { kind: "attachment", ref: a.name, line: a.line, text: a.rawLine },
      }));
    }
  }

  // ---------------------------------------------------------------
  // 5. Content: pressure / urgency language
  // ---------------------------------------------------------------
  const haystack = (p.subject + "\n" + p.body.replace(/<[^>]+>/g, " ")).toLowerCase();
  const pressureHits = [];
  for (const pat of PRESSURE_PATTERNS) {
    const m = haystack.match(pat.re);
    if (m) pressureHits.push({ label: pat.label, sample: m[0] });
  }
  if (pressureHits.length) {
    const w = Math.min(WEIGHTS.pressureCap, pressureHits.length * WEIGHTS.pressurePerHit);
    findings.push(mkFinding({
      id: "content-pressure", category: "content",
      title: `Pressure / urgency language (${pressureHits.length} cue${pressureHits.length > 1 ? "s" : ""})`,
      detail: `Detected manipulation cues: ${pressureHits.map((h) => `"${h.label}"`).join(", ")}. Urgency and threat language push targets to act before thinking.`,
      weight: w,
      evidence: { kind: "text", ref: "body", text: pressureHits.map((h) => `• ${h.label} — matched "${h.sample}"`).join("\n") },
    }));
  }

  // ---------------------------------------------------------------
  // Score & verdict
  // ---------------------------------------------------------------
  const positive = findings.filter((f) => f.weight > 0).reduce((s, f) => s + f.weight, 0);
  const negative = findings.filter((f) => f.weight < 0).reduce((s, f) => s + f.weight, 0);
  const net = positive + negative; // negative lowers

  // logistic likelihood of phishing from the net weighted score
  const likelihood = 1 / (1 + Math.exp(-(net - 30) / 16));

  let verdict, confidence;
  if (net >= 55) {
    verdict = "phishing";
    confidence = clamp(Math.round(likelihood * 100), 60, 99);
  } else if (net >= 22) {
    verdict = "suspicious";
    // confidence that it is *not clean* — peaks mid-band
    confidence = clamp(Math.round(55 + (net - 22) * 0.9), 55, 90);
  } else {
    verdict = "clean";
    confidence = clamp(Math.round((1 - likelihood) * 100), 55, 99);
  }

  const explanation = buildExplanation({ verdict, confidence, net, findings, p, links, attachments });
  const authSummaryRows = buildAuthSummary(p, { quick });

  return {
    verdict,
    quick,
    authSummary: authSummaryRows,
    confidence,
    score: net,
    explanation,
    scoreBreakdown: { positive, negative: -negative, net },
    likelihood: Math.round(likelihood * 1000) / 1000,
    findings: findings.sort((a, b) => Math.abs(b.weight) - Math.abs(a.weight)),
    parsed: {
      from: p.from, replyTo: p.replyTo, returnPath: p.returnPath,
      to: p.to, subject: p.subject, date: p.date, messageId: p.messageId,
      received: p.received, auth: authSummary,
      authHeaders: p.authResultsHeaders.map((a) => headerEvidence(a.header)),
      receivedSpf: p.receivedSpf.map((r) => ({ outcome: r.outcome, ip: r.ip, domain: r.domain, line: r.header.line })),
      dkimSignatures: p.dkimSignatures.map((d) => ({ domain: d.domain, selector: d.selector, line: d.header.line })),
      headerCount: p.headers.length,
      bodyIsHtml: /<a\b|<html|<body/i.test(p.body),
    },
    links,
    attachments,
    pressureHits,
    headers: p.headers.map((h) => ({ name: h.rawName, value: h.value, line: h.line, raw: h.rawLines.map((l) => l.text).join("\n") })),
  };
}

function clamp(v, lo, hi) { return Math.max(lo, Math.min(hi, v)); }

function buildExplanation({ verdict, confidence, net, findings, p, links, attachments }) {
  const bad = findings.filter((f) => f.weight > 0).sort((a, b) => b.weight - a.weight);
  const good = findings.filter((f) => f.weight < 0);
  const lines = [];

  const subject = p.subject ? `“${p.subject}”` : "this message";
  const sender = p.from?.address ? `${p.from.address}` : "an undisclosed sender";

  if (verdict === "phishing") {
    lines.push(`This message is assessed as **phishing** with ${confidence}% confidence. The weighted evidence score is ${net}, driven by ${bad.length} suspicious signal${bad.length !== 1 ? "s" : ""}.`);
  } else if (verdict === "suspicious") {
    lines.push(`This message is **suspicious** (${confidence}% confidence, score ${net}). It shows ${bad.length} concerning signal${bad.length !== 1 ? "s" : ""} but not an overwhelming case — treat with caution and verify out-of-band.`);
  } else {
    lines.push(`This message looks **clean** (${confidence}% confidence, score ${net}). No decisive forgery, lookalike or malware indicators were found${good.length ? ` and ${good.length} legitimacy signal${good.length !== 1 ? "s" : ""} were present` : ""}.`);
  }

  if (bad.length) {
    lines.push(`The strongest reasons are:`);
    for (const f of bad.slice(0, 5)) {
      lines.push(`- **${f.title}** (+${f.weight}) — ${f.detail}`);
    }
  }
  if (good.length && verdict !== "phishing") {
    lines.push(`Mitigating signals: ${good.map((g) => g.title).join("; ")}.`);
  }

  lines.push(`Claimed sender: ${sender}. Subject: ${subject}. ${links.length} link${links.length !== 1 ? "s" : ""} and ${attachments.length} attachment${attachments.length !== 1 ? "s" : ""} were extracted. Every statement above is backed by a cited header or artifact in the evidence chain — there is no model guessing here.`);

  return lines.join("\n");
}
