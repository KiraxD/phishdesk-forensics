// lib/analyzer.js
// The transparent weighted-evidence engine. Takes a parsed email plus any
// enrichment (redirect chains, RDAP ages) and produces:
//   - findings[]  (each cites the exact artifact that produced it)
//   - verdict, confidence, score
//   - a plain-English explanation generated FROM the findings (no model).
// Nothing here is a black box: every number is attributable.
//
// Design notes that keep the false-positive rate low:
//   * Authentication passing only counts in the message's favour when the
//     sending domain is not impersonating a brand. "DMARC passed" on a domain
//     an attacker registered is not evidence of anything.
//   * Bulk mail (List-Unsubscribe / Precedence: bulk) is allowed to use urgency
//     words and shorteners, because marketing legitimately does. Those signals
//     are damped rather than removed.
//   * Signals that only make sense together (a private-IP Received hop, a
//     credential request) carry their own weight, so a single oddity never
//     condemns an ordinary message.
// The corpus in corpus/ and test/run-corpus.mjs measure this.

import { parseEmail } from "./parser.js";
import { extractLinks, registrableDomain, classifyHost } from "./links.js";
import { extractAttachments } from "./attachments.js";
import { buildAuthSummary } from "./auth.js";
import { detectScams } from "./scams.js";

// ---- language patterns ----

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
  { re: /\blast chance\b/i, label: "last chance" },
  { re: /\bexpires? (?:today|tonight|in \d+)\b/i, label: "expires soon" },
];

// A credential request is the thing phishing is usually after: the message asks
// the reader to supply a secret. Delivery of a code ("your code is 482913") is
// NOT a request, and is excluded below.
const CREDENTIAL_TERMS = /\b(password|passcode|passphrase|one[- ]time (?:code|password|pin)|otp|pin(?: number)?|cvv|cvc|card number|card details|expiry date|ssn|social security|aadhaar|seed phrase|recovery phrase|security code|bank account (?:details|number)|ifsc)\b/i;
// Secrets nobody asks for by email: a card number, a one-time code, an SSN, a
// wallet seed phrase. Asking for one of these is close to conclusive on its own.
const CREDENTIAL_HIGH = /\b(card number|card details|cvv|cvc|one[- ]time (?:code|pin)|otp|pin(?: number)?|ssn|social security|aadhaar|seed phrase|recovery phrase|bank account (?:details|number)|ifsc)\b/i;
const CREDENTIAL_VERBS = /\b(enter|re-?enter|confirm|verify|update|provide|submit|validate|supply|reply with)\b/i;
const CODE_DELIVERY = /\b(?:your|the)\s+(?:one[- ]time\s+)?(?:code|otp|pin)\s+(?:is|:)\s*[A-Z0-9-]{4,8}\b/i;

// Business-email-compromise shapes: money moved by conversation rather than
// by an invoice system.
const BEC_PATTERNS = [
  { re: /\bgift cards?\b/i, label: "gift card request" },
  { re: /\bwire transfer\b/i, label: "wire transfer" },
  { re: /\bbank (?:details|account) (?:have |has )?(?:changed|updated)\b/i, label: "bank details changed" },
  { re: /\b(?:cannot|can't|unable to) (?:call|talk)\b/i, label: "cannot take a call" },
  { re: /\bare you at your desk\b/i, label: "are you at your desk" },
  { re: /\b(?:reimburse|refund) you\b/i, label: "promise of reimbursement" },
  { re: /\bkeep this (?:between us|confidential)\b/i, label: "secrecy request" },
];

// ---- weight table (single source of truth, shown in the UI) ----
export const WEIGHTS = {
  // authentication
  dmarcFail: 24,
  spfFail: 16,
  dkimFail: 12,
  spfSoft: 6,
  noAuth: 6,
  // identity
  returnPathMismatch: 12,
  replyToMismatch: 11,
  displayNameBrandSpoof: 18,
  fromDisplayLooksLikeAddress: 14,
  senderBrandImpersonation: 30,
  dkimDomainMismatch: 10,
  messageIdDomainMismatch: 4,
  // links
  lookalikeLink: 26,
  brandDomainLink: 22,
  homoglyphLink: 26,
  punycodeLink: 18,
  ipLiteralLink: 20,
  shortenerLink: 7,
  textDestMismatch: 20,
  freshDomain7: 24,
  freshDomain30: 14,
  freshDomain90: 7,
  // attachments
  executableAttachment: 28,
  doubleExtensionAttachment: 32,
  macroAttachment: 16,
  rtlAttachment: 20,
  typeMismatchAttachment: 12,
  // content
  pressurePerHit: 5,
  pressureCap: 18,
  credentialRequest: 20,
  credentialRequestHigh: 28,
  credentialRequestWithLink: 12,
  becRequest: 22,
  obfuscatedBody: 9,
  hiddenText: 8,
  // transport
  privateHop: 7,
  receivedFromMismatch: 5,
  // reassuring (negative) — only applied when the identity is not impersonated
  spfPass: -6,
  dkimPass: -6,
  dmarcPass: -8,
  allAuthPass: -5,
  returnPathAligned: -4,
  bulkSender: -6,
};

function mkFinding(o) {
  return {
    id: o.id,
    category: o.category,
    title: o.title,
    detail: o.detail,
    weight: Math.round(o.weight * 10) / 10,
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

const PRIVATE_IP = /^(?:10\.|127\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.|::1|fe80:)/i;

function isPrivateIp(ip) {
  return Boolean(ip) && PRIVATE_IP.test(String(ip).trim());
}

/** Strip tags and decode the handful of entities that matter, for language checks. */
function textOf(html) {
  return String(html || "")
    .replace(/<style[\s\S]*?<\/style>/gi, " ")
    .replace(/<script[\s\S]*?<\/script>/gi, " ")
    .replace(/<[^>]+>/g, " ")
    .replace(/&nbsp;/gi, " ")
    .replace(/&amp;/gi, "&")
    .replace(/\s+/g, " ")
    .trim();
}

/**
 * Run the full analysis.
 * @param {string} raw raw email text
 * @param {object} enrich  { redirects: {url: {chain, finalHost, error}}, rdap: {domain: {created, ageDays, error}} }
 * @param {object} opts    { quick: true } when the caller only had a rendered
 *                         message body and no transport headers.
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

  const bodyText = textOf(p.body);
  const haystack = (p.subject + "\n" + bodyText).toLowerCase();

  // ---------------------------------------------------------------
  // 0. Sender identity shape — needed before auth is scored, because
  //    "authentication passed" means nothing on an impersonated domain.
  // ---------------------------------------------------------------
  const fromDomain = p.from?.domain || "";
  const rpDomain = p.returnPath?.domain || "";
  const replyDomain = p.replyTo?.domain || "";
  const fromCls = fromDomain ? classifyHost(fromDomain) : { flags: [], lookalike: null };
  const senderImpersonates = Boolean(fromCls.lookalike) || (fromCls.flags || []).includes("brand-domain");

  const listUnsub = p.helpers.all("list-unsubscribe").length > 0;
  const precedence = (p.helpers.first("precedence")?.value || "").toLowerCase();
  const bulk = listUnsub || precedence.includes("bulk") || precedence.includes("list");
  const pressureFactor = bulk ? 0.5 : 1;
  const shortenerFactor = bulk ? 0.4 : 1;

  // ---------------------------------------------------------------
  // 1. Authentication (SPF / DKIM / DMARC)
  // ---------------------------------------------------------------
  const authByMethod = {};
  for (const arh of p.authResultsHeaders) {
    for (const r of arh.results) {
      if (!authByMethod[r.method]) {
        authByMethod[r.method] = { ...r, header: arh.header };
      }
    }
  }
  if (!authByMethod.spf && p.receivedSpf.length) {
    const rs = p.receivedSpf[0];
    authByMethod.spf = { method: "spf", outcome: rs.outcome, domain: rs.domain, header: rs.header };
  }

  // Findings that would credit the message for authenticating are collected
  // here and only counted once the identity has been checked: "DMARC passed"
  // on a domain that is impersonating someone is not a legitimacy signal.
  const creditFindings = [];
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
      const w = method === "spf" ? WEIGHTS.spfPass : method === "dkim" ? WEIGHTS.dkimPass : WEIGHTS.dmarcPass;
      const f = mkFinding({
        id: `auth-${method}-pass`, category: "auth",
        title: `${method.toUpperCase()} passed${a.domain ? " for " + a.domain : ""}`,
        detail: `${method.toUpperCase()} authentication returned "pass"${a.domain ? ` for domain ${a.domain}` : ""}. This is a legitimacy signal only when that domain is the one the message claims to come from.`,
        weight: w, evidence: ev,
      });
      findings.push(f);
      creditFindings.push(f);
    } else if (FAIL.has(a.outcome)) {
      const w = method === "spf" ? WEIGHTS.spfFail : method === "dkim" ? WEIGHTS.dkimFail : WEIGHTS.dmarcFail;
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
    const f = mkFinding({
      id: "auth-all-pass", category: "auth",
      title: "SPF, DKIM and DMARC all passed",
      detail: "All three authentication mechanisms aligned and passed for the sender's own domain — consistent with a genuinely authorised sender.",
      weight: WEIGHTS.allAuthPass,
      evidence: headerEvidence(p.authResultsHeaders[0]?.header, "combined result"),
    });
    findings.push(f);
    creditFindings.push(f);
  }
  if (!quick && !authByMethod.spf && !authByMethod.dkim && !authByMethod.dmarc) {
    findings.push(mkFinding({
      id: "auth-none", category: "auth",
      title: "No authentication results present",
      detail: "The message carries no Authentication-Results or Received-SPF header, so SPF/DKIM/DMARC could not be evaluated from the message itself. A legitimate transactional sender almost always authenticates.",
      weight: WEIGHTS.noAuth, evidence: null,
    }));
  }

  // ---------------------------------------------------------------
  // 2. Identity: From / Return-Path / Reply-To / display-name / brand
  // ---------------------------------------------------------------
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
      const f = mkFinding({
        id: "id-returnpath-aligned", category: "identity",
        title: "Return-Path aligns with From",
        detail: `Return-Path (${rpDomain}) and From (${fromDomain}) share the same registrable domain.`,
        weight: WEIGHTS.returnPathAligned,
        evidence: headerEvidence(p.returnPath.header, "aligned"),
      });
      findings.push(f);
      creditFindings.push(f);
    }
  }

  if (fromDomain && replyDomain && registrableDomain(fromDomain) !== registrableDomain(replyDomain)) {
    findings.push(mkFinding({
      id: "id-replyto-mismatch", category: "identity",
      title: "Reply-To points to a different domain",
      detail: `Replies would go to ${p.replyTo.address} (${replyDomain}), not the From domain ${fromDomain}. A common trick to harvest responses away from the spoofed brand, and the signature move in invoice and CEO fraud.`,
      weight: WEIGHTS.replyToMismatch,
      evidence: headerEvidence(p.replyTo.header, `Reply-To ${replyDomain} ≠ From ${fromDomain}`),
    }));
  }

  // Sender domain that carries a brand but is not the brand's domain.
  if (fromDomain && senderImpersonates) {
    const brand = fromCls.lookalike?.brand || "";
    findings.push(mkFinding({
      id: "id-sender-brand", category: "identity",
      title: brand ? `Sender domain impersonates ${brand}: ${fromDomain}` : `Sender domain imitates a known brand: ${fromDomain}`,
      detail: `The From domain "${fromDomain}" contains the name of ${brand || "a known brand"} but is not ${fromCls.lookalike?.domain || "that brand's real domain"}. An organisation's own mail never comes from a lookalike of its name.`,
      weight: WEIGHTS.senderBrandImpersonation,
      evidence: headerEvidence(p.from.header, `${fromDomain} imitates ${brand || "a brand"}`),
    }));
  }

  let displaySpoof = false;
  if (p.from?.display) {
    const disp = p.from.display.toLowerCase();
    const brandHit = [
      "paypal", "microsoft", "apple", "amazon", "google", "netflix", "facebook",
      "instagram", "linkedin", "chase", "wells fargo", "bank of america", "dhl",
      "fedex", "ups", "usps", "dropbox", "docusign", "coinbase", "binance",
      "office 365", "microsoft 365", "outlook", "icloud", "it support", "it helpdesk",
      "help desk", "security team", "support team", "hdfc", "icici", "sbi", "axis bank",
    ].find((b) => disp.includes(b));
    if (brandHit && fromDomain) {
      const brandToken = brandHit.replace(/\s+/g, "");
      const aligned = registrableDomain(fromDomain).startsWith(brandToken) || fromDomain.includes(`${brandToken}.`);
      if (!aligned) {
        findings.push(mkFinding({
          id: "id-displayname-spoof", category: "identity",
          title: `Display name claims "${p.from.display}" but domain is ${fromDomain}`,
          detail: `The From display name invokes "${brandHit}" while the actual address domain is ${fromDomain}, which is not that organisation's domain. Display names are free text and are a primary impersonation vector.`,
          weight: WEIGHTS.displayNameBrandSpoof,
          evidence: headerEvidence(p.from.header, `display "${p.from.display}" vs domain ${fromDomain}`),
        }));
        displaySpoof = true;
      }
    }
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

  // DKIM signed by a domain that has nothing to do with the From domain, while
  // DMARC claims to pass: the signature is real, the identity is not aligned.
  if (fromDomain && p.dkimSignatures.length && authSummary.dmarc?.outcome === "pass") {
    const signed = p.dkimSignatures.map((d) => d.domain).filter(Boolean);
    const mismatch = signed.find((d) => registrableDomain(d) !== registrableDomain(fromDomain));
    if (mismatch) {
      findings.push(mkFinding({
        id: "id-dkim-domain", category: "identity",
        title: `DKIM signed by an unrelated domain (${mismatch})`,
        detail: `The message is signed by ${mismatch}, not by ${fromDomain}. A signature that verifies for a different domain proves only that someone signed it, not that the From domain sent it.`,
        weight: WEIGHTS.dkimDomainMismatch,
        evidence: headerEvidence(p.dkimSignatures.find((d) => d.domain === mismatch)?.header, `d=${mismatch}`),
      }));
    }
  }

  if (fromDomain && p.messageId) {
    const mid = p.messageId.match(/@([^>\s]+)/);
    if (mid && registrableDomain(mid[1].toLowerCase()) !== registrableDomain(fromDomain)) {
      findings.push(mkFinding({
        id: "id-messageid-domain", category: "identity",
        title: "Message-ID belongs to a different domain",
        detail: `The Message-ID is issued by ${mid[1]} while the sender claims ${fromDomain}. Legitimate mail infrastructure usually stamps its own domain here.`,
        weight: WEIGHTS.messageIdDomainMismatch,
        evidence: headerEvidence(p.messageIdHeader, `Message-ID domain ${mid[1]}`),
      }));
    }
  }

  // ---------------------------------------------------------------
  // 3. Transport: Received chain
  // ---------------------------------------------------------------
  const hops = p.received || [];
  const privateHops = hops.filter((h) => isPrivateIp(h.ip));
  if (privateHops.length && hops.length > 1) {
    findings.push(mkFinding({
      id: "transport-private-hop", category: "transport",
      title: "Received chain contains a private-address hop",
      detail: `A Received header records a private or loopback address (${privateHops[0].ip}). A message that claims to originate from an external domain but passed through a private hop was relayed by something on the sender's own network, not by the domain it names.`,
      weight: WEIGHTS.privateHop,
      evidence: headerEvidence(privateHops[0].header, `hop ip ${privateHops[0].ip}`),
    }));
  }
  if (hops.length && fromDomain) {
    const firstFrom = hops[hops.length - 1]?.from || "";
    if (firstFrom && registrableDomain(firstFrom.toLowerCase()) && registrableDomain(firstFrom.toLowerCase()) !== registrableDomain(fromDomain)) {
      findings.push(mkFinding({
        id: "transport-from-mismatch", category: "transport",
        title: "First Received hop is not the sender's domain",
        detail: `The earliest hop records "${firstFrom}" while the From domain is ${fromDomain}. The message entered the mail stream from a host unrelated to the sender it claims.`,
        weight: WEIGHTS.receivedFromMismatch,
        evidence: headerEvidence(hops[hops.length - 1].header, `from ${firstFrom}`),
      }));
    }
  }

  // ---------------------------------------------------------------
  // 4. Links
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
    } else if ((l.flags || []).includes("brand-domain")) {
      findings.push(mkFinding({
        id: `link-branddomain-${l.host}`, category: "links",
        title: `Link host carries a brand name it does not own: ${l.host}`,
        detail: `The link goes to "${l.host}", which uses the name of a well-known brand but is not that brand's domain. Brand names in someone else's domain are the cheapest impersonation there is.`,
        weight: WEIGHTS.brandDomainLink,
        evidence: { kind: "url", ref: l.url, text: l.host },
      }));
    }
    if (l.flags.includes("punycode") && !l.homoglyph) {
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
        weight: Math.round(WEIGHTS.shortenerLink * shortenerFactor * 10) / 10,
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
  // 5. Attachments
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
    if (a.flags.includes("type-mismatch")) {
      findings.push(mkFinding({
        id: `att-typemismatch-${a.name}`, category: "attachments",
        title: `Attachment type does not match its name: ${a.name}`,
        detail: `The declared content type (${a.contentType}) does not match the ".${a.ext}" extension. Clients that trust the declared type may open something other than what the name suggests.`,
        weight: WEIGHTS.typeMismatchAttachment,
        evidence: { kind: "attachment", ref: a.name, line: a.line, text: a.rawLine },
      }));
    }
  }

  // ---------------------------------------------------------------
  // 6. Content: pressure, credential requests, BEC, obfuscation
  // ---------------------------------------------------------------
  const pressureHits = [];
  for (const pat of PRESSURE_PATTERNS) {
    const m = haystack.match(pat.re);
    if (m) pressureHits.push({ label: pat.label, sample: m[0] });
  }
  if (pressureHits.length) {
    const raw = pressureHits.length * WEIGHTS.pressurePerHit;
    const w = Math.min(WEIGHTS.pressureCap, raw) * pressureFactor;
    findings.push(mkFinding({
      id: "content-pressure", category: "content",
      title: `Pressure / urgency language (${pressureHits.length} cue${pressureHits.length > 1 ? "s" : ""})`,
      detail: `Detected manipulation cues: ${pressureHits.map((h) => `"${h.label}"`).join(", ")}. Urgency and threat language push targets to act before thinking.${bulk ? " Weighted down: this is bulk mail, where some urgency is normal marketing." : ""}`,
      weight: w,
      evidence: { kind: "text", ref: "body", text: pressureHits.map((h) => `• ${h.label} — matched "${h.sample}"`).join("\n") },
    }));
  }

    // Credential harvest: the message asks the reader to hand over a secret.
  // Matched by proximity (a verb within 60 characters of a secret) rather than
  // document-wide, so a newsletter mentioning "password managers" is not a hit.
  const SECRET = "(?:password|passcode|passphrase|one[- ]time (?:code|password|pin)|otp|pin(?: number)?|cvv|cvc|card number|card details|ssn|social security|aadhaar|seed phrase|recovery phrase|security code|bank account (?:details|number)|ifsc)";
  const ASK = "(?:enter|re-?enter|confirm|verify|update|provide|submit|validate|supply|reply with|sign in with|log in with|share)";
  const askForward = new RegExp(ASK + "[^.]{0,60}" + SECRET, "i");
  const askBackward = new RegExp(SECRET + "[^.]{0,40}(?:is required|needed|to continue|to proceed)", "i");
  const asksForSecret =
    (askForward.test(bodyText) || askBackward.test(bodyText)) && !CODE_DELIVERY.test(bodyText);

  if (asksForSecret) {
    const term = (bodyText.match(new RegExp(SECRET, "i")) || [])[0] || "credentials";
    const withLink = links.length > 0;
    const highSensitivity = CREDENTIAL_HIGH.test(bodyText);
    findings.push(mkFinding({
      id: "content-credential-request", category: "content",
      title: `Message asks the reader to supply a secret (${term.toLowerCase()})`,
      detail: `The message asks the reader to enter or confirm "${term.toLowerCase()}"${withLink ? " through a link in the message" : ""}. No legitimate service asks for ${highSensitivity ? "a card number, one-time code or account credential" : "a password or one-time code"} by email; this is the payload of most credential phishing.`,
      weight: (highSensitivity ? WEIGHTS.credentialRequestHigh : WEIGHTS.credentialRequest)
        + (withLink ? WEIGHTS.credentialRequestWithLink : 0),
      evidence: { kind: "text", ref: "body", text: (bodyText.match(new RegExp(`[^.]{0,80}${SECRET}[^.]{0,40}`, "i")) || [])[0] || term },
    }));
  }

// Business email compromise shapes.
  const becHits = BEC_PATTERNS.filter((pat) => pat.re.test(haystack)).map((pat) => pat.label);
  if (becHits.length) {
    findings.push(mkFinding({
      id: "content-bec", category: "content",
      title: `Business email compromise pattern (${becHits.join(", ")})`,
      detail: `The message asks for money or payment details moved by conversation (${becHits.join(", ")}). ${replyDomain && registrableDomain(replyDomain) !== registrableDomain(fromDomain) ? "Replies are routed to a different domain, which is how the fraudster keeps the thread." : "This is the shape of invoice and CEO fraud, not of a normal transaction."}`,
      weight: WEIGHTS.becRequest,
      evidence: { kind: "text", ref: "body", text: becHits.join(", ") },
    }));
  }

  // Obfuscation: text a reader cannot see, or zero-width padding.
  const hiddenText = /font-size\s*:\s*0(?:px)?|color\s*:\s*(?:#fff(?:fff)?|white)\s*;[^>]*>|display\s*:\s*none/i.test(p.body)
    && bodyText.length > 40;
  if (hiddenText) {
    findings.push(mkFinding({
      id: "content-hidden-text", category: "content",
      title: "Body contains hidden text",
      detail: `Part of the message is styled to be invisible (zero font size, white on white, or display:none) while still carrying text. Hidden copy is used to slip past keyword filters and language models.`,
      weight: WEIGHTS.hiddenText,
      evidence: { kind: "text", ref: "body", text: bodyText.slice(0, 160) },
    }));
  }
  const zeroWidth = (p.body.match(/[\u200b-\u200d\ufeff]/g) || []).length;
  if (zeroWidth >= 3) {
    findings.push(mkFinding({
      id: "content-zero-width", category: "content",
      title: `Zero-width characters in the body (${zeroWidth})`,
      detail: `The body contains ${zeroWidth} zero-width characters, which are invisible to a reader but break up keywords so filters and comparisons miss them.`,
      weight: WEIGHTS.obfuscatedBody,
      evidence: { kind: "text", ref: "body", text: `${zeroWidth} zero-width characters` },
    }));
  }

  // ---------------------------------------------------------------
  // 7. Bulk sender relief
  // ---------------------------------------------------------------
  if (bulk && !senderImpersonates) {
    findings.push(mkFinding({
      id: "context-bulk", category: "context",
      title: "Bulk / marketing mail",
      detail: `The message declares itself as bulk mail (${listUnsub ? "List-Unsubscribe" : "Precedence"}). Urgency wording and shorteners are damped because marketing uses both legitimately.`,
      weight: WEIGHTS.bulkSender,
      evidence: headerEvidence(p.helpers.first("list-unsubscribe") || p.helpers.first("precedence"), "bulk marker"),
    }));
  }

  // Unauthenticated *and* diverting replies is a combination, not two separate
  // oddities: it is the shape of a sender who cannot authenticate and does not
  // want the answer to come back to the address they used.
  if (!authByMethod.spf && !authByMethod.dkim && !authByMethod.dmarc && fromDomain && replyDomain
      && registrableDomain(fromDomain) !== registrableDomain(replyDomain)) {
    findings.push(mkFinding({
      id: "content-unauth-diverted", category: "identity",
      title: "No authentication at all, and replies are diverted",
      detail: `The message carries no SPF, DKIM or DMARC result, and Reply-To points away from the From domain (${replyDomain}). An unauthenticated sender who also redirects replies has both the means and the motive of a forger.`,
      weight: 16,
      evidence: headerEvidence(p.replyTo.header, `Reply-To ${replyDomain}`),
    }));
  }

  // ---------------------------------------------------------------
  // 7b. Scam category
  // ---------------------------------------------------------------
  // Phishing asks for a secret; a scam asks for money, a payment or a decision.
  // The category is named so the report can say what kind of message this is,
  // with the lines that triggered it, rather than only "suspicious".
  const scam = detectScams({ subject: p.subject, bodyText });
  if (scam.primary) {
    const p0 = scam.primary;
    // A decisive single hit (a fee to join, a request to approve a UPI collect,
    // a demand for crypto) makes the category conclusive on its own.
    const decisive = p0.hits.some((h) => h.weight >= 12);
    const weight = decisive
      ? Math.max(34, Math.min(40, Math.round(p0.score * 0.7)))
      : Math.max(22, Math.min(34, Math.round(p0.score * 0.7)));
    findings.push(mkFinding({
      id: `scam-${p0.key}`, category: "scam",
      title: `Scam pattern: ${p0.name}`,
      detail: `The message matches ${p0.hits.length} part${p0.hits.length === 1 ? "" : "s"} of a known ${p0.name.toLowerCase()} pattern (${p0.hits.map((h) => h.label).join(", ")}). ${p0.nextStep}`,
      weight,
      evidence: { kind: "text", ref: "matched lines", text: p0.hits.map((h) => `• ${h.label}: “${h.quote}”`).join("\n") },
    }));
  } else if (scam.all.length) {
    const p0 = scam.all[0];
    findings.push(mkFinding({
      id: `scam-weak-${p0.key}`, category: "scam",
      title: `Possible ${p0.name.toLowerCase()} wording`,
      detail: `Some phrasing resembles a ${p0.name.toLowerCase()} (${p0.hits.map((h) => h.label).join(", ")}), but there is not enough of it to call the message a scam.`,
      weight: Math.min(8, Math.round(p0.score * 0.25)),
      evidence: { kind: "text", ref: "matched lines", text: p0.hits.slice(0, 2).map((h) => `• ${h.label}: “${h.quote}”`).join("\n") },
    }));
  }

  // ---------------------------------------------------------------
  // 8. Score & verdict
  // ---------------------------------------------------------------
  // Withdraw the authentication credit when the identity itself is contradicted:
  // an impersonated sender domain, a display name claiming a brand it is not, a
  // message asking for a secret, or a private hop inside a message that claims an
  // external origin. In those cases the authentication only proves the sender
  // controls *some* domain, which is not in question.
  const identityContradicted =
    senderImpersonates || displaySpoof || asksForSecret || (privateHops.length > 0 && hops.length > 1);
  if (identityContradicted) {
    for (const f of creditFindings) {
      if (f.weight < 0) {
        f.weight = 0;
        f.detail += " Not counted here: the message contradicts the identity it claims, so authenticating its own domain proves nothing.";
      }
    }
  }

  const positive = findings.filter((f) => f.weight > 0).reduce((s, f) => s + f.weight, 0);
  const negative = findings.filter((f) => f.weight < 0).reduce((s, f) => s + f.weight, 0);
  const net = Math.round(positive + negative);

  // Thresholds calibrated against corpus/ (see test/run-corpus.mjs): 45 and 18
  // sit between the highest legitimate score and the lowest phishing score.
  let verdict, confidence;
  if (net >= 40) {
    verdict = "phishing";
    confidence = clamp(Math.round(76 + (net - 40) * 0.5), 76, 99);
  } else if (net >= 18) {
    verdict = "suspicious";
    confidence = clamp(Math.round(58 + (net - 18) * 0.75), 58, 84);
  } else {
    verdict = "clean";
    confidence = clamp(Math.round(84 + (18 - net) * 0.45), 84, 99);
  }

  const explanation = buildExplanation({ verdict, confidence, net, findings, p, links, attachments });
  const authSummaryRows = buildAuthSummary(p, { quick });

  return {
    verdict,
    quick,
    authSummary: authSummaryRows,
    scam,
    confidence,
    score: net,
    explanation,
    scoreBreakdown: { positive, negative: -negative, net },
    likelihood: Math.round((1 / (1 + Math.exp(-(net - 32) / 12))) * 1000) / 1000,
    findings: findings.sort((a, b) => Math.abs(b.weight) - Math.abs(a.weight)),
    parsed: {
      from: p.from, replyTo: p.replyTo, returnPath: p.returnPath,
      to: p.to, subject: p.subject, date: p.date, messageId: p.messageId,
      received: p.received, auth: authSummary,
      bulk,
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
