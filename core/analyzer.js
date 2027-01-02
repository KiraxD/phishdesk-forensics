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
import { BRANDS, brandsInText, isFreeMail, freeMailProvider, isBrandDomain, brandForHost, isBankIn } from "./brands.js";
import { isRiskyTld, tldOf, hostShape } from "./netrep.js";
import { analyzeTransport } from "./transport.js";
import { analyzeContent } from "./content.js";
import { matchKnownBad, KNOWN_BAD } from "./knownbad.js";
import { evaluateHistory } from "./history.js";
import { htmlToText } from "./mime.js";
import { withoutAdvice } from "./advice.js";
import { readQr } from "./qr.js";
import { strip, fold, hiddenInWords } from "./disguise.js";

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

// Wording that turns a page on free hosting into a probable fake login.
const LURE = /\b(?:log ?in|sign ?in|password|mailbox|quota|storage|verify|verification|account|shared (?:a |an )?\S{0,40} ?with you|document shared|invoice|payment|conta|senha|fatura|pagamento|entrega|ped[aá]gio|cuenta|contrase\u00f1a|factura|paquete|konto|rechnung|passwort|paket|compte|facture|colis|payroll|salary|wallet|refund|kyc|delivery|voicemail|e-?sign)\b/i;
const FORM_LURE = /\b(?:password|net ?banking|user ?id|otp|pin|cvv|card|account (?:number|details)|bank details|aadhaar|pan (?:card|number)|ifsc|upi)\b/i;
// Talk about the reader's own account or order, used with a brand's name.
const ACCOUNT_TALK = /\b(?:your (?:\w+ ){0,2}(?:account|order|payment|subscription|storage|password|parcel|package|delivery|invoice|card|wallet|mailbox|membership|refund|profile)|sign[- ]?in|log ?in|verify|suspended|expire[sd]?|unauthori[sz]ed|limited|renew(?:al)?)\b/i;

// Business-email-compromise shapes: money moved by conversation rather than
// by an invoice system.
const BEC_PATTERNS = [
  { re: /\b(?:buy|purchase|get|pick up|need|send)\b[^.]{0,60}\b(?:gift cards?|(?:google play|itunes|apple|amazon|steam|razer)\s+(?:gift )?(?:cards?|vouchers?|codes?))\b/i, label: "gift card request" },
  { re: /\bwire transfer\b/i, label: "wire transfer" },
  { re: /\b(?:reply|send|share|text)\b[^.]{0,25}\b(?:the )?(?:codes?|photos? of the cards?)\b[^.]{0,10}$/im, label: "asks for the card codes back" },
  { re: /\bbank (?:details|account) (?:have |has )?(?:changed|updated)\b/i, label: "bank details changed" },
  { re: /\b(?:cannot|can't|unable to) (?:call|talk)\b/i, label: "cannot take a call" },
  { re: /\bare you at your desk\b/i, label: "are you at your desk" },
  { re: /\b(?:reimburse|refund) you\b/i, label: "promise of reimbursement" },
  { re: /\bkeep this (?:between us|confidential)\b/i, label: "secrecy request" },
];

// Threat wording, kept apart from urgency because it does something different:
// urgency asks you to hurry, a threat tells you what you lose if you do not.
const THREAT_PATTERNS = [
  { re: /\baccount will be (?:closed|terminated|frozen|suspended|blocked|deactivated)\b/i, label: "account will be closed" },
  { re: /\b(?:legal action|prosecut|law ?suit|lawsuit|court proceedings)\b/i, label: "legal action threatened" },
  { re: /\b(?:permanently|irreversibly) (?:deleted|blocked|disabled|closed)\b/i, label: "permanent loss threatened" },
  { re: /\b(?:lose|losing) (?:access|your account|all your)\b/i, label: "loss of access threatened" },
  { re: /\b(?:fine|penalty|late fee|surcharge) (?:of|will be|applicable|applied)\b/i, label: "financial penalty threatened" },
  { re: /\b(?:failure to (?:comply|act|respond|verify))\b/i, label: "failure-to-comply threat" },
  { re: /\b(?:your (?:account|data|files) (?:has|have) been (?:flagged|marked|reported))\b/i, label: "account flagged" },
  { re: /\b(?:will be (?:shared|reported|forwarded) to (?:the )?(?:police|authorities|credit bureau))\b/i, label: "report threat" },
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
  returnPathMismatch: 6,
  replyToMismatch: 11,
  displayNameBrandSpoof: 18,
  fromDisplayLooksLikeAddress: 14,
  senderBrandImpersonation: 30,
  dkimDomainMismatch: 10,
  messageIdDomainMismatch: 1,
  freeMailBrandClaim: 14,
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
  brandSubdomain: 28,
  sharedHostLink: 6,
  sharedHostLure: 24,
  formPageLink: 4,
  formPageLure: 26,
  appDownload: 30,
  programDownload: 24,
  anchorBrandMismatch: 18,
  riskyTld: 6,
  openRedirectParam: 12,
  redirectChainLong: 6,
  senderDomainFresh: 22,
  senderDomainShape: 6,
  senderRiskyTld: 8,
  // attachments
  executableAttachment: 28,
  doubleExtensionAttachment: 32,
  macroAttachment: 16,
  rtlAttachment: 20,
  pageAttachment: 20,
  profileAttachment: 28,
  typeMismatchAttachment: 12,
  // content
  pressurePerHit: 5,
  pressureCap: 18,
  credentialRequest: 20,
  credentialRequestHigh: 28,
  credentialRequestWithLink: 12,
  becRequest: 22,
  splitWordsHeader: 26,
  splitWordsBody: 16,
  randomFiller: 10,
  senderNoDomain: 10,
  brandClaim: 16,
  obfuscatedBody: 9,
  hiddenText: 3,
  threatPerHit: 5,
  threatCap: 14,
  passwordField: 26,
  formToExternalHost: 16,
  loginLure: 8,
  walletAddress: 20,
  paymentAccountRequest: 14,
  upiVpa: 12,
  upiCollect: 16,
  macroPrompt: 10,
  callbackPressure: 7,
  chatAppCallback: 8,
  qrInBody: 7,
  oddCharset: 4,
  base64Body: 6,
  entityFlood: 7,
  mixedScriptBody: 18,
  genericGreeting: 4,
  allCapsSubject: 3,
  allCapsBody: 3,
  exclamationRun: 3,
  brandCasingAnomaly: 6,
  spacedLetters: 4,
  // transport
  privateHop: 2,
  receivedFromMismatch: 2,
  receivedSingleHop: 2,
  receivedTimeGap: 3,
  receivedDateInversion: 5,
  dateHeaderSkew: 4,
  internalRelayName: 2,
  hostingSendingIp: 3,
  residentialSendingIp: 6,
  // bundled indicator list
  knownBadDomain: 45,
  knownBadIp: 40,
  knownBadWallet: 40,
  knownBadUpi: 40,
  knownBadSender: 40,
  knownBadSubject: 14,
  knownBadPath: 12,
  // the whole Received chain together can never add more than this
  transportCap: 10,
  // a message needs one finding of at least this weight to be called suspicious
  solidSign: 10,
  // sender history held on this device
  firstContact: 2,
  senderDomainChanged: 12,
  toneShift: 8,
  firstMoneyRequest: 10,
  newLinkDomain: 9,
  // reassuring (negative) — only applied when the identity is not impersonated
  spfPass: -6,
  dkimPass: -6,
  dmarcPass: -8,
  allAuthPass: -5,
  returnPathAligned: -4,
  bulkSender: -6,
};

// Brand names that are also everyday words, where a mention proves nothing.
const AMBIGUOUS_BRANDS = new Set(["apple", "chase", "zoom", "slack", "notion", "steam", "axis", "cred", "vi", "ups", "lic", "outlook", "office365"]);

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
  const p = parseEmail(raw);
  // An SMS, a chat message or shared text has no headers to check, which is a
  // fact about the channel and not about the sender.
  const noEnvelope = !p.from?.address && !p.received.length && !p.authResultsHeaders.length;
  const quick = Boolean(opts.quick) || noEnvelope;
  const findings = [];
  const redirects = enrich.redirects || {};
  const rdap = enrich.rdap || {};

  // A message of several hundred KB is padding; the ask is in the first part.
  const shownText = htmlToText(p.body.slice(0, 400_000)).slice(0, 60_000);
  const originalText = strip(shownText);
  const bodyText = fold(originalText); // what it reads as, whatever it is spelled with
  // What the message asks for, without the sentences that warn against it.
  const askText = withoutAdvice(bodyText);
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
  // Discussion lists rewrite Return-Path and Reply-To and add their own relays,
  // so those differences are how a list works, not a sign of forgery.
  const mailingList = precedence.includes("list") ||
    ["list-id", "list-post", "mailing-list", "x-mailing-list", "x-mailman-version", "x-beenthere"].some((h) => p.helpers.all(h).length);
  const bulk = listUnsub || mailingList || precedence.includes("bulk") || precedence.includes("list");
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
      if (!mailingList)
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

  if (fromDomain && replyDomain && !mailingList && registrableDomain(fromDomain) !== registrableDomain(replyDomain)) {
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
  let freeMailClaim = false;
  if (p.from?.display) {
    const disp = fold(p.from.display);
    const dispLower = disp.toLowerCase();

    // Which brand does the display name invoke? Skip a brand the sending domain
    // actually belongs to, and skip documentation-reserved TLDs, where no name
    // can be registered and a brand token is a placeholder rather than a claim.
    const invoked = brandsInText(disp).filter(
      (b) => !(fromDomain && isBrandDomain(fromDomain, b))
    );
    const brand = invoked[0];
    if (brand && fromDomain) {
      // If the domain itself carries the brand token, the display name agrees
      // with it. That is a brand-domain question, judged on the domain, not a
      // display-name disagreement.
      const domainTokens = fromDomain.split(".").flatMap((l) => l.split("-"));
      const agrees = domainTokens.includes(brand.brand);
      if (!agrees) {
        findings.push(mkFinding({
          id: "id-displayname-spoof", category: "identity",
          title: `Display name claims "${brand.name}" but domain is ${fromDomain}`,
          detail: `The From display name invokes ${brand.name} ("${disp}") while the actual address domain is ${fromDomain}, which is not a domain ${brand.name} sends from (${brand.domains.slice(0, 2).join(", ")}). Display names are free text: a client shows the name and hides the domain, which makes this the cheapest impersonation there is.`,
          weight: WEIGHTS.displayNameBrandSpoof,
          evidence: headerEvidence(p.from.header, `display "${disp}" vs domain ${fromDomain}`),
        }));
        displaySpoof = true;
      }
    }

    const dispAddr = dispLower.match(/[^\s@]+@[^\s@]+\.[a-z]{2,}/);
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

  // A company does not write to its customers from a free consumer mailbox.
  if (fromDomain && isFreeMail(fromDomain)) {
    const provider = freeMailProvider(fromDomain);
    const disp = p.from?.display || "";
    const companyWords = /\b(bank|support|service|services|team|helpdesk|help desk|security|billing|accounts?|payroll|hr|recruit|recruitment|official|department|pvt|ltd|limited|inc|llc|corp|corporation|company|foundation|university|college|council|ministry|govt|government|refund|refunds|delivery|courier|logistics|verify|verification|kyc)\b/i;
    const brands = brandsInText(disp);
    if (brands.length || companyWords.test(disp)) {
      findings.push(mkFinding({
        id: "id-freemail-claim", category: "identity",
        title: `Organisation name sent from a free mailbox (${provider?.name || fromDomain})`,
        detail: `${disp ? `The display name "${disp}" claims` : "The message claims"} an organisation, but it was sent from ${fromDomain}, a free consumer mailbox${provider ? ` at ${provider.name}` : ""}. A bank, a courier or a support desk writes from its own domain, never from a personal mailbox, because a personal mailbox is free, disposable and unverifiable.`,
        weight: WEIGHTS.freeMailBrandClaim,
        evidence: headerEvidence(p.from.header, `From domain ${fromDomain} is a free mailbox provider`),
      }));
      freeMailClaim = true;
    }
  }

  // An address whose domain has no ending cannot receive a reply at all.
  if (p.from?.address && !p.from.address.startsWith("(") && fromDomain && !fromDomain.includes(".") && p.received.length) {
    findings.push(mkFinding({
      id: "id-sender-no-domain", category: "identity",
      title: `Sender address is not a real one: ${p.from.address}`,
      detail: `"${fromDomain}" is not an internet domain, so nobody can write back to this address. Working mail systems do not send like that.`,
      weight: WEIGHTS.senderNoDomain,
      evidence: headerEvidence(p.from.header, fromDomain),
    }));
  }

  // Sender domain: how old is it, and what does its shape say.
  const senderReg = fromDomain ? registrableDomain(fromDomain) : "";
  const senderRdap = senderReg ? (rdap[senderReg] || rdap[fromDomain]) : null;
  if (senderReg && senderRdap && typeof senderRdap.ageDays === "number" && senderRdap.ageDays >= 0 && !senderImpersonates) {
    const age = senderRdap.ageDays;
    if (age <= 30) {
      findings.push(mkFinding({
        id: "id-sender-domain-fresh", category: "identity",
        title: `Sender domain is ${age} days old: ${senderReg}`,
        detail: `${senderReg} was registered on ${senderRdap.created} — ${age} days before this message. A domain that new cannot have the account history, the sender reputation or the customer relationship the message claims.`,
        weight: WEIGHTS.senderDomainFresh,
        evidence: headerEvidence(p.from.header, `${senderReg} registered ${senderRdap.created}`),
      }));
    } else if (age <= 90) {
      findings.push(mkFinding({
        id: "id-sender-domain-recent", category: "identity",
        title: `Sender domain is recently registered: ${senderReg} (${age} days)`,
        detail: `${senderReg} was registered on ${senderRdap.created}, ${age} days ago. Recent registration is not proof of anything on its own, but combined with a payment or credential request it is how throwaway infrastructure looks.`,
        weight: 10,
        evidence: headerEvidence(p.from.header, `${senderReg} registered ${senderRdap.created}`),
      }));
    }
  }
  if (senderReg && !senderImpersonates && !isFreeMail(fromDomain)) {
    const shape = hostShape(senderReg);
    if (shape.length >= 2) {
      findings.push(mkFinding({
        id: "id-sender-domain-shape", category: "identity",
        title: `Sender domain has a throwaway shape: ${senderReg}`,
        detail: `The sender domain ${senderReg} shows ${shape.join("; ")}. Domains built that way are registered in bulk for short-lived campaigns; a company that has been trading for years does not need them.`,
        weight: WEIGHTS.senderDomainShape,
        evidence: headerEvidence(p.from.header, shape.join("; ")),
      }));
    }
    if (isRiskyTld(senderReg)) {
      findings.push(mkFinding({
        id: "id-sender-domain-tld", category: "identity",
        title: `Sender domain uses a high-abuse TLD (.${tldOf(senderReg)})`,
        detail: `The sender domain ends in .${tldOf(senderReg)}, a TLD that is free or cheap to register in bulk and carries a disproportionate share of phishing. Ordinary sites use it too, so this counts as supporting evidence rather than proof.`,
        weight: WEIGHTS.senderRiskyTld,
        evidence: headerEvidence(p.from.header, `.${tldOf(senderReg)}`),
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
  // opts.qr: what the host read out of QR codes in a picture. A code is a link
  // the reader cannot see, so its address goes through the same checks.
  const qr = (opts.qr || []).map((t) => (typeof t === "string" ? readQr(t) : t)).filter(Boolean);
  const qrLinks = qr.filter((q) => q.kind === "url").flatMap((q) => extractLinks(q.url)).map((l) => ({ ...l, source: "qr" }));
  const links = [...extractLinks(p.body), ...qrLinks].map((l) => {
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
    } else if (l.brandSubdomain) {
      const bs = l.brandSubdomain;
      findings.push(mkFinding({
        id: `link-brandsub-${l.host}`, category: "links",
        title: `Brand used as a subdomain of someone else's domain: ${l.host}`,
        detail: `The host reads as ${bs.name} but the registrable domain is ${bs.registrable}, which belongs to whoever registered it — not to ${bs.name} (${bs.domain}). Everything to the left of a domain is free text: "${bs.brand}." in front of a domain is decoration, and the domain is where the click lands.`,
        // "paypal.com.verify.example" spells out the real address to be mistaken
        // for it. A bare word in front, like a news site's "apple." section, is
        // common and counts fully only next to account talk.
        weight: BRANDS.some((b) => b.domains.some((d) => `.${l.host}`.includes(`.${d}.`) || l.host.includes(`-${d}.`)))
          || ACCOUNT_TALK.test(`${p.subject}\n${bodyText.slice(0, 1500)}`) || noEnvelope ? WEIGHTS.brandSubdomain : 8,
        evidence: { kind: "url", ref: l.url, text: `${l.host}\nregistrable domain: ${bs.registrable}`, note: `${bs.name} owns ${bs.domain}` },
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
        // Newsletters print one address and link through a click counter, so a
        // mismatch is only strong when the printed address is a known brand's.
        weight: brandForHost(l.mismatch.shownHost) || isBankIn(l.mismatch.shownHost) ? WEIGHTS.textDestMismatch : 6,
        evidence: { kind: "url", ref: l.url, text: `shown: ${l.mismatch.shownHost}\nreal:  ${l.mismatch.realHost}` },
      }));
    }
    if (l.anchorBrand) {
      findings.push(mkFinding({
        id: `link-anchorbrand-${l.host}`, category: "links",
        title: `Link text names ${l.anchorBrand.brands.join(" / ")} but goes to ${l.anchorBrand.realHost}`,
        detail: `The words on the link say ${l.anchorBrand.brands.join(" / ")}; the link itself goes to ${l.anchorBrand.realHost}. Anchor text is what a reader trusts and the href is what runs, and this link makes them disagree.`,
        // A news link that mentions a brand is ordinary. It matters when the
        // message is also talking about the reader's account.
        weight: !mailingList && links.length <= 12 && ACCOUNT_TALK.test(`${p.subject}\n${bodyText.slice(0, 2000)}`) ? WEIGHTS.anchorBrandMismatch : 4,
        evidence: { kind: "url", ref: l.url, text: `shown: ${l.text.slice(0, 90)}\nreal:  ${l.anchorBrand.realHost}` },
      }));
    }
    if (isRiskyTld(l.host)) {
      findings.push(mkFinding({
        id: `link-tld-${l.host}`, category: "links",
        title: `Link uses a high-abuse TLD (.${tldOf(l.host)})`,
        detail: `The link points at a .${tldOf(l.host)} domain. These TLDs are free or cheap in bulk and carry a disproportionate share of phishing; ordinary sites use them too, so this is supporting evidence rather than proof.`,
        weight: WEIGHTS.riskyTld,
        evidence: { kind: "url", ref: l.url, text: l.host },
      }));
    }
    if (l.flags.includes("app-download") || l.flags.includes("program-download")) {
      const app = l.flags.includes("app-download");
      findings.push(mkFinding({
        id: `link-download-${l.host}`, category: "links",
        title: app ? `Link downloads an Android app outside the Play Store: ${l.host}` : `Link downloads a program: ${l.host}`,
        detail: app
          ? "The link goes straight to an .apk file. An app installed this way skips every store check and can read SMS and OTPs, which is how fake bank, challan and scheme apps empty accounts."
          : "The link goes straight to a file that runs when it is opened. Legitimate senders point to a download page, not to the program itself.",
        weight: app ? WEIGHTS.appDownload : WEIGHTS.programDownload,
        evidence: { kind: "url", ref: l.url, text: l.url.slice(0, 160) },
      }));
    }
    const hosted = l.flags.includes("shared-host") && !(fromDomain && registrableDomain(fromDomain) === l.registrable);
    if (hosted || l.flags.includes("form-page")) {
      const form = l.flags.includes("form-page");
      const lure = form ? FORM_LURE.test(askText) : LURE.test(`${p.subject}\n${askText}\n${l.url}`);
      findings.push(mkFinding({
        id: `link-${form ? "form" : "sharedhost"}-${l.host}`, category: "links",
        title: form ? `Link opens a form anyone can make: ${l.host}` : `Link opens a page on free hosting: ${l.host}`,
        detail: form
          ? `Anyone can build a form on ${l.host}, and the answers go to whoever made it. ${lure ? "This message asks for account or payment details there, which no bank or employer collects through a public form." : "That is ordinary for surveys and sign-ups; never type a password or bank details into one."}`
          : `${l.host} is a free hosting service where anyone can publish in minutes, so the address says nothing about who made the page. ${lure ? "A message about an account, a file or a payment that leads there is a common way to host a fake login page." : "Plenty of honest sites use it too, so this counts lightly."}`,
        weight: form ? (lure ? WEIGHTS.formPageLure : WEIGHTS.formPageLink) : (lure ? WEIGHTS.sharedHostLure : WEIGHTS.sharedHostLink * pressureFactor),
        evidence: { kind: "url", ref: l.url, text: l.host },
      }));
    }
    if (l.embedded) {
      findings.push(mkFinding({
        id: `link-openredirect-${l.host}`, category: "links",
        title: `Link hides its destination in a "${l.embedded.param}" parameter`,
        detail: `The link points at ${l.host} but carries another address inside its "${l.embedded.param}" parameter, which resolves to ${l.embedded.host}. Whatever the visible host is, the reader lands wherever that parameter says — and the host can be a genuine site being used as a redirector.`,
        weight: WEIGHTS.openRedirectParam,
        evidence: { kind: "url", ref: l.url, text: `parameter ${l.embedded.param} → ${l.embedded.host}` },
      }));
    }
    if (l.redirect && Array.isArray(l.redirect.chain) && l.redirect.chain.length >= 3) {
      const hopsSeen = l.redirect.chain.map((c) => {
        try { return new URL(c.url).hostname; } catch { return ""; }
      }).filter(Boolean);
      const distinct = [...new Set(hopsSeen.map((h) => registrableDomain(h)))];
      if (distinct.length >= 2) {
        findings.push(mkFinding({
          id: `link-redirectchain-${l.host}`, category: "links",
          title: `Link passes through ${l.redirect.chain.length} redirects across ${distinct.length} domains`,
          detail: `Following the link took ${l.redirect.chain.length} hops: ${hopsSeen.slice(0, 5).join(" → ")}. Chained redirects across unrelated domains are used to wear out a link scanner and to keep the final page out of the first hop's reputation.`,
          weight: WEIGHTS.redirectChainLong,
          evidence: { kind: "url", ref: l.url, text: hopsSeen.slice(0, 5).join("\n→ ") },
        }));
      }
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

  // A brand in the subject or opening lines, account talk, and neither the sender
  // nor any link belongs to that brand. Someone discussing the brand on a list
  // does not write about *your* account.
  let brandClaim = null;
  if (!displaySpoof && !senderImpersonates && !mailingList && (fromDomain || links.length)) {
    const opening = `${fold(p.subject)}\n${bodyText.slice(0, 500)}`;
    const named = brandsInText(opening).filter((b) => !AMBIGUOUS_BRANDS.has(b.brand));
    // A host that carries the brand's own name is judged by the domain rules.
    const wears = (host, b) => String(host).split(/[.-]/).includes(b.brand);
    const owned = named.some((b) => [fromDomain, ...links.map((l) => l.host)].some((h) => h && (isBrandDomain(h, b) || wears(h, b))));
    if (named.length && !owned && links.length && links.length <= 15 && ACCOUNT_TALK.test(opening)) {
      brandClaim = named[0];
      findings.push(mkFinding({
        id: "id-brand-claim", category: "identity",
        title: `Writes about your ${brandClaim.name} account, but nothing in it belongs to ${brandClaim.name}`,
        detail: `The message talks about an account or order with ${brandClaim.name}, yet ${fromDomain ? `it was sent from ${fromDomain} and ` : ""}none of its links go to ${brandClaim.domains.slice(0, 2).join(" or ")}. The real company links to its own site.`,
        weight: WEIGHTS.brandClaim,
        evidence: { kind: "text", ref: "subject and opening", text: opening.slice(0, 160) },
      }));
    }
  }
  const riskyLink = findings.some((f) => /^link-(?:download|form|sharedhost)-/.test(f.id) && f.weight >= 20);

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
    if (a.flags.includes("web-page") || a.flags.includes("device-profile")) {
      const profile = a.flags.includes("device-profile");
      findings.push(mkFinding({
        id: `att-${profile ? "profile" : "page"}-${a.name}`, category: "attachments",
        title: profile ? `Attachment changes iPhone settings: ${a.name}` : `Web page sent as an attachment: ${a.name}`,
        detail: profile
          ? "A .mobileconfig file installs settings that can redirect your traffic or mail. Only an employer's IT team has a reason to send one, and they say so first."
          : "Opening it shows a page from your own device, where link checks and the browser's warnings do not apply. Fake login pages are often sent this way.",
        weight: profile ? WEIGHTS.profileAttachment : WEIGHTS.pageAttachment,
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
  const SECRET = "(?:password|passcode|passphrase|one[- ]time (?:code|password|pin)|otp|\\bpin\\b|cvv|cvc|card number|card details|\\bssn\\b|social security|aadhaar|(?:net ?banking|bank) (?:user ?id|login|password)|seed phrase|recovery phrase|security code|bank account (?:details|number)|ifsc)";
  const ASK = "(?:enter|re-?enter|confirm|verify|update|provide|submit|validate|supply|reply with|sign in with|log in with|share)";
  const askForward = new RegExp(ASK + "[^.]{0,60}" + SECRET, "i");
  const askBackward = new RegExp(SECRET + "[^.]{0,40}(?:is required|needed|to continue|to proceed)", "i");
  const asksForSecret =
    (askForward.test(askText) || askBackward.test(askText)) && !CODE_DELIVERY.test(askText);

  if (asksForSecret) {
    const term = (askText.match(new RegExp(SECRET, "i")) || [])[0] || "credentials";
    const withLink = links.length > 0;
    const highSensitivity = CREDENTIAL_HIGH.test(askText);
    findings.push(mkFinding({
      id: "content-credential-request", category: "content",
      title: `Message asks the reader to supply a secret (${term.toLowerCase()})`,
      detail: `The message asks the reader to enter or confirm "${term.toLowerCase()}"${withLink ? " through a link in the message" : ""}. No legitimate service asks for ${highSensitivity ? "a card number, one-time code or account credential" : "a password or one-time code"} by email; this is the payload of most credential phishing.`,
      weight: (highSensitivity ? WEIGHTS.credentialRequestHigh : WEIGHTS.credentialRequest)
        + (withLink ? WEIGHTS.credentialRequestWithLink : 0) - (mailingList ? 20 : 0),
      evidence: { kind: "text", ref: "body", text: (askText.match(new RegExp(`[^.]{0,80}${SECRET}[^.]{0,40}`, "i")) || [])[0] || term },
    }));
  }

// Business email compromise shapes.
  const becHits = BEC_PATTERNS.filter((pat) => pat.re.test(haystack)).map((pat) => pat.label);
  if (becHits.length) {
    findings.push(mkFinding({
      id: "content-bec", category: "content",
      title: `Business email compromise pattern (${becHits.join(", ")})`,
      detail: `The message asks for money or payment details moved by conversation (${becHits.join(", ")}). ${replyDomain && registrableDomain(replyDomain) !== registrableDomain(fromDomain) ? "Replies are routed to a different domain, which is how the fraudster keeps the thread." : "This is the shape of invoice and CEO fraud, not of a normal transaction."}`,
      weight: mailingList || (bulk && allPass) ? 6 : WEIGHTS.becRequest,
      evidence: { kind: "text", ref: "body", text: becHits.join(", ") },
    }));
  }

  // A name or subject with something invisible inside its words was built to get
  // past a filter. Nobody types that by accident.
  const hiddenHere = p.disguised ? p.disguised.name + p.disguised.subject : 0;
  const hiddenInBody = hiddenInWords(shownText);
  if (hiddenHere || hiddenInBody >= 4) {
    findings.push(mkFinding({
      id: "content-split-words", category: "content",
      title: hiddenHere ? "Invisible characters inside the sender name or subject" : `Invisible characters inside ${hiddenInBody} words`,
      detail: "Characters that draw nothing were placed in the middle of words. You read a normal name; a filter sees broken pieces. The only use for that is to avoid being recognised.",
      weight: hiddenHere ? WEIGHTS.splitWordsHeader : WEIGHTS.splitWordsBody,
      evidence: { kind: "text", ref: hiddenHere ? "From and Subject" : "body", text: hiddenHere ? `reads as: ${p.from?.display || ""} | ${p.subject}` : bodyText.slice(0, 160) },
    }));
  }
  const noise = bodyText.match(/(?:^|\s)(?=\S*\d)(?=\S*[a-z])(?=\S*[A-Z])[A-Za-z0-9]{100,}(?=\s|$)/);
  if (noise) {
    findings.push(mkFinding({
      id: "content-random-filler", category: "content",
      title: "Long random filler in the text",
      detail: "The message carries a long run of random letters and digits that means nothing to a reader. Bulk senders add it so that no two copies look the same to a spam filter.",
      weight: WEIGHTS.randomFiller,
      evidence: { kind: "text", ref: "body", text: noise[0].trim().slice(0, 80) + "…" },
    }));
  }

  // Obfuscation: text a reader cannot see, or zero-width padding.
  const hiddenText = /font-size\s*:\s*0(?:px)?\s*[;"']|display\s*:\s*none/i.test(p.body)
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
  // 6b. Threat wording (what the reader loses if they do not comply)
  // ---------------------------------------------------------------
  const threatHits = THREAT_PATTERNS.filter((pat) => pat.re.test(haystack)).map((pat) => pat.label);
  if (threatHits.length) {
    const w = Math.min(WEIGHTS.threatCap, threatHits.length * WEIGHTS.threatPerHit) * pressureFactor;
    findings.push(mkFinding({
      id: "content-threat", category: "content",
      title: `Threat wording (${threatHits.length} cue${threatHits.length > 1 ? "s" : ""})`,
      detail: `The message names what the reader loses by not complying: ${threatHits.map((h) => `"${h}"`).join(", ")}. A threat converts a request into an emergency, which is the point.${bulk ? " Weighted down: this is bulk mail, where some of this wording is marketing." : ""}`,
      weight: w,
      evidence: { kind: "text", ref: "body", text: threatHits.join(", ") },
    }));
  }

  // ---------------------------------------------------------------
  // 6c. Body-level signals
  // ---------------------------------------------------------------
  // What the message asks for (a password field, a wallet, a UPI collect, a
  // callback) and how it is dressed up (scripts, encoding, shouting). Each
  // detector reports a key; the weight and the context rules live here so the
  // score can be tuned without touching a pattern.
  const bodyFacts = analyzeContent({
    parsed: p,
    bodyText,
    originalText,
    askText,
    html: p.body,
    subject: p.subject,
    fromDomain,
    attachments,
  });

  for (const q of qr.filter((x) => x.kind === "upi")) {
    const promisesMoney = /\b(?:refund|cashback|reward|prize|receive|won|credited?|claim|bonus|lottery)\b|(?:रिफंड|इनाम|कैशबैक)/i.test(`${p.subject}\n${askText}`);
    findings.push(mkFinding({
      id: `qr-upi-${q.mandate ? "mandate" : "pay"}`, category: "content",
      title: q.title,
      detail: promisesMoney
        ? `The message promises you money, but the code takes money from you. ${q.detail}`
        : q.detail,
      weight: promisesMoney ? 44 : q.mandate ? 18 : 0,
      evidence: { kind: "text", ref: "QR code", text: q.raw.slice(0, 200) },
    }));
  }

  const linkLooksBad = links.some((l) =>
    ["homoglyph", "lookalike", "brand-domain", "brand-subdomain", "text-mismatch", "open-redirect-param", "ip-literal"].some((f) => l.flags.includes(f))
  );
  const moneyAsk = bodyFacts.hits.some((h) => ["walletAddress", "upiVpa", "upiCollect", "paymentAccountRequest"].includes(h.key));

  for (const h of bodyFacts.hits) {
    let w = WEIGHTS[h.key] ?? 4;
    let note = "";

    if (h.key === "loginLure") {
      // A genuine password-reset mail also says "sign in". It is only a lure
      // when there is a link to take, and that link or the sender is doubtful.
      if (!links.length) continue;
      if (allPass && !linkLooksBad) {
        w = 2;
        note = " Counted low: the sender authenticated as its own domain and no link in the message looks wrong.";
      }
    }
    if (h.key === "formToExternalHost" && !h.meta.collects) {
      w = 3;
      note = " Counted low: nothing in the form asks for a password, a card or an account.";
    }
    if (h.key === "qrInBody" && !moneyAsk && !bodyFacts.facts.hasPasswordField) {
      w = 4;
      note = " Counted low: a QR code with no payment or login request attached is ordinary in set-up and event mail.";
    }
    if (h.key === "upiVpa") {
      // A receipt that names the UPI address it paid is ordinary. It is the ask
      // for money that matters, not the address.
      const receipt = /\b(?:paid|payment (?:successful|received|done)|transaction|receipt|debited|credited|order)\b/i.test(bodyText)
        && !/\b(?:pay to|send|transfer|collect|approve|accept|scan)\b/i.test(bodyText);
      if (receipt) {
        w = 3;
        note = " Counted low: the message reads as a payment receipt, not a request to pay.";
      }
    }
    if (h.key === "paymentAccountRequest") {
      // Legitimate invoices carry account details. The signal is that they
      // arrive unauthenticated, or that the message says the details changed.
      const changed = /\b(?:changed|updated|new (?:account|bank)|revised|instead of)\b/i.test(bodyText);
      if (allPass && !changed) {
        w = 4;
        note = " Counted low: the sender authenticated as its own domain and does not claim the details changed, and an invoice carrying bank details is normal.";
      }
    }
    if (["genericGreeting", "allCapsSubject", "allCapsBody", "exclamationRun"].includes(h.key)) {
      w = w * pressureFactor;
      if (bulk) note = " Weighted down: this is bulk mail, where capitals and exclamation marks are normal.";
    }

    findings.push(mkFinding({
      id: `content-${h.key}`,
      category: h.category,
      title: h.title,
      detail: h.detail + note,
      weight: w,
      evidence: h.evidence,
    }));
  }

  // ---------------------------------------------------------------
  // 6d. Transport: how the message actually travelled
  // ---------------------------------------------------------------
  const transport = analyzeTransport(p);
  for (const h of transport.hits) {
    let w = WEIGHTS[h.key] ?? 4;
    let note = "";
    if (h.key === "hostingSendingIp") {
      // Every legitimate bulk sender uses a hosting range, and when SPF passes
      // for the domain it claims, the IP is authorised. No signal, no finding.
      if (allPass) continue;
      note = " Not counted as authenticated: the message did not pass SPF, DKIM and DMARC for the domain it claims.";
    }
    if (h.key === "residentialSendingIp" && allPass) {
      w = w * 0.5;
      note = " Counted lower: the sender authenticated as its own domain, which a small business on a home line also does.";
    }
    findings.push(mkFinding({
      id: `transport-${h.key}`,
      category: "transport",
      title: h.title,
      detail: h.detail + note,
      weight: w,
      evidence: h.evidence,
    }));
  }

  // ---------------------------------------------------------------
  // 6e. Bundled indicator list
  // ---------------------------------------------------------------
  const reputation = matchKnownBad(
    {
      fromAddress: p.from?.address || "",
      fromDomain,
      hosts: links.map((l) => l.host),
      ips: p.received.map((h) => h.ip).filter(Boolean),
      subject: p.subject,
      bodyText,
      wallets: bodyFacts.facts.wallets,
      upiIds: bodyFacts.facts.upiIds,
      urls: links.map((l) => l.url),
    },
    opts.knownBadList || KNOWN_BAD
  );
  for (const h of reputation.hits) {
    findings.push(mkFinding({
      id: `rep-${h.key}`,
      category: "reputation",
      title: h.title,
      detail: h.detail,
      weight: WEIGHTS[h.key] ?? 20,
      evidence: h.evidence,
    }));
  }

  // ---------------------------------------------------------------
  // 6f. What this device remembers about the sender
  // ---------------------------------------------------------------
  // Only runs when the host passed a history record in (browser, extension,
  // Android app). Without one there is nothing to compare, and the engine says
  // nothing rather than guessing.
  let history = null;
  if (opts.history && p.from?.address) {
    history = evaluateHistory(opts.history, {
      fromAddress: p.from.address,
      fromName: p.from.display,
      fromDomain,
      linkDomains: [...new Set(links.map((l) => l.registrable).filter(Boolean))],
      pressureCount: pressureHits.length + threatHits.length,
      moneyRequest: moneyAsk || becHits.length > 0,
    });
    for (const h of history.hits) {
      findings.push(mkFinding({
        id: `history-${h.key}`,
        category: "history",
        title: h.title,
        detail: h.detail,
        weight: WEIGHTS[h.key] ?? 5,
        evidence: h.evidence,
      }));
    }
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
  if (!authByMethod.spf && !authByMethod.dkim && !authByMethod.dmarc && fromDomain && replyDomain && !mailingList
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
  const scam = detectScams({ subject: fold(p.subject), bodyText: askText });
  if (scam.primary) {
    const p0 = scam.primary;
    // A decisive single hit (a fee to join, a request to approve a UPI collect,
    // a demand for crypto) makes the category conclusive on its own.
    const decisive = p0.hits.some((h) => h.weight >= 12);
    // One ordinary-looking phrase is a reason to look twice, not a verdict,
    const lone = p0.hits.length === 1 && p0.hits[0].weight < 13;
    const full = lone ? 20 : decisive
      ? Math.max(34, Math.min(40, Math.round(p0.score * 0.7)))
      : Math.max(22, Math.min(34, Math.round(p0.score * 0.7)));
    // In a long newsletter or a list thread some phrase always matches by chance.
    const diluted = mailingList || (bulk && bodyText.length > 3000) || bodyText.length > 8000 || links.length > 25;
    const weight = diluted ? Math.round(full * 0.35) : full;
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
  const decisiveContent = bodyFacts.hits.some((h) =>
    ["passwordField", "walletAddress", "upiCollect"].includes(h.key) || (h.key === "formToExternalHost" && h.meta.collects)
  ) || (becHits.length > 0 && isFreeMail(fromDomain));
  const listedIndicator = reputation.hits.length > 0;
  const identityContradicted =
    senderImpersonates || displaySpoof || freeMailClaim || asksForSecret || decisiveContent ||
    listedIndicator || linkLooksBad || Boolean(scam.primary) || riskyLink || Boolean(brandClaim);
  // Passing SPF, DKIM and DMARC proves who controls the domain, and anyone can
  // set that up for a domain bought this morning. It earns full credit only when
  // the domain belongs to an organisation this engine knows.
  if (!identityContradicted && !brandForHost(fromDomain) && !isBankIn(fromDomain)) {
    for (const f of creditFindings) {
      if (f.weight < 0) f.weight = Math.round(f.weight * 4) / 10;
    }
  }
  if (identityContradicted) {
    for (const f of creditFindings) {
      if (f.weight < 0) {
        f.weight = 0;
        f.detail += " Not counted here: the message contradicts the identity it claims, so authenticating its own domain proves nothing.";
      }
    }
  }

  // How a message travelled is context. Forwarding, company relays, slow queues
  // and old clocks are all normal, so the chain as a whole is capped: it can
  // support a verdict and never make one.
  const chain = findings.filter((f) => f.category === "transport" && f.weight > 0);
  const chainTotal = chain.reduce((sum, f) => sum + f.weight, 0);
  const chainCap = allPass || mailingList ? WEIGHTS.transportCap / 2 : WEIGHTS.transportCap;
  if (chainTotal > chainCap) {
    for (const f of chain) f.weight = Math.round((f.weight * chainCap * 10) / chainTotal) / 10;
  }

  // One problem repeated across thirty links is still one problem.
  const seenKinds = {};
  for (const f of findings) {
    if (f.category !== "links" || f.weight <= 0) continue;
    const kind = f.id.split("-")[1];
    seenKinds[kind] = (seenKinds[kind] || 0) + 1;
    if (seenKinds[kind] > (kind === "tld" ? 1 : 2)) f.weight = 0;
  }

  const positive = findings.filter((f) => f.weight > 0).reduce((s, f) => s + f.weight, 0);
  const negative = findings.filter((f) => f.weight < 0).reduce((s, f) => s + f.weight, 0);
  // Small oddities pile up in any long newsletter. However many there are, they do
  // not make a message suspicious unless at least one sign means something alone.
  const solid = findings.some((f) => f.weight >= WEIGHTS.solidSign);
  const sum = Math.round(positive + negative);
  const net = solid ? sum : Math.min(sum, 17);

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
    transport: transport.summary,
    contentFacts: bodyFacts.facts,
    reputation: { matched: reputation.matched, listVersion: reputation.listVersion },
    history: history ? { isFirst: history.isFirst, keys: history.hits.map((h) => h.key) } : null,
    signalCount: findings.filter((f) => f.weight > 0).length,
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
    qr,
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

  const positive = findings.filter((f) => f.weight > 0).length;
  lines.push(`Claimed sender: ${sender}. Subject: ${subject}. ${positive} signal${positive === 1 ? "" : "s"} counted across authentication, sender identity, transport, links, attachments, wording and reputation; ${links.length} link${links.length !== 1 ? "s" : ""} and ${attachments.length} attachment${attachments.length !== 1 ? "s" : ""} extracted. Every statement above is backed by a cited header or artifact in the evidence chain — there is no model guessing here.`);

  return lines.join("\n");
}
