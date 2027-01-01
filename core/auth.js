// lib/auth.js
// Sender-authentication summary: SPF, DKIM and DMARC as three plain rows with
// the outcome, the domain it was evaluated for, the raw header line it came
// from, and one sentence on what that outcome actually means.
//
// This is the single strongest signal an analyst reads first, so it gets its
// own module and its own vocabulary rather than being buried in the findings.

/**
 * What each outcome means, per method. Kept short on purpose: one line that a
 * non-specialist can act on.
 */
const EXPLAIN = {
  spf: {
    pass: "The sending server is authorised by this domain's SPF record, so the envelope sender is plausible.",
    fail: "SPF failed: the server that sent this is not authorised to send for the domain it claims. The envelope sender was forged or relayed through an unauthorised host.",
    softfail: "SPF softfail: the domain's policy says this server is probably not authorised, but it is not enforced.",
    neutral: "SPF neutral: the domain makes no claim about this sender, so SPF proves nothing here.",
    none: "No SPF result in this message, so the envelope sender is unauthenticated.",
    temperror: "SPF hit a temporary DNS error, so the result is inconclusive rather than a pass.",
    permerror: "SPF record is malformed or too permissive to evaluate, which is itself a misconfiguration attackers can ride on.",
  },
  dkim: {
    pass: "A DKIM signature verified against the signing domain's published key, so the signed parts were not altered in transit.",
    fail: "DKIM failed: the signature does not verify. Either the message was modified after signing or it was signed with a key the domain does not publish.",
    none: "No DKIM signature verified, so there is no cryptographic proof the message body came from the claimed domain.",
    neutral: "DKIM returned neutral: a signature exists but the signing domain does not assert it is valid.",
    policy: "DKIM was evaluated under the domain's policy rather than verified directly.",
    temperror: "DKIM verification hit a temporary error, so the result is inconclusive.",
    permerror: "DKIM signature is malformed and cannot be verified.",
  },
  dmarc: {
    pass: "DMARC passed: SPF or DKIM passed for a domain aligned with the From address, which is what stops visible-sender forgery.",
    fail: "DMARC failed: neither SPF nor DKIM aligned with the From domain. The address in the From line is not authenticated by its own domain.",
    none: "No DMARC result: the From domain publishes no policy, so nobody is enforcing alignment for it.",
    softfail: "DMARC returned a soft result: alignment is weak and the domain is not enforcing.",
    temperror: "DMARC evaluation hit a temporary error, so the result is inconclusive.",
    permerror: "DMARC record is malformed, so the domain's policy cannot be applied.",
  },
};

const FAIL = new Set(["fail", "hardfail", "reject", "permerror"]);
const SOFT = new Set(["softfail", "neutral", "quarantine", "temperror", "policy"]);

/** Map a raw outcome onto the three visual states the UI knows. */
export function authState(outcome) {
  const o = String(outcome || "none").toLowerCase();
  if (o === "pass") return "pass";
  if (FAIL.has(o)) return "fail";
  if (SOFT.has(o)) return "warn";
  return "none";
}

function explain(method, outcome) {
  const o = String(outcome || "none").toLowerCase();
  const table = EXPLAIN[method] || {};
  return table[o] || table.none || "";
}

/**
 * Build the three-row authentication summary from a parsed email.
 * @param {object} parsed result of parseEmail()
 * @returns {{spf:object, dkim:object, dmarc:object, any:boolean, allPass:boolean}}
 */
export function buildAuthSummary(parsed, opts = {}) {
  // quick: the caller could only see what a mail web page rendered, which does
  // not include transport headers. Say that instead of implying the message
  // carried no authentication.
  const quick = Boolean(opts.quick);
  const byMethod = {};

  // Authentication-Results is the primary source; keep the first result per
  // method so the citation points at a real header line.
  for (const arh of parsed.authResultsHeaders || []) {
    for (const r of arh.results) {
      if (!byMethod[r.method]) {
        byMethod[r.method] = {
          outcome: r.outcome,
          domain: r.domain || "",
          line: arh.header?.line || null,
          source: "Authentication-Results",
          header: arh.header,
        };
      }
    }
  }

  // Received-SPF is a common fallback for SPF when Authentication-Results is
  // absent (it is added by the first receiving MTA).
  if (!byMethod.spf && (parsed.receivedSpf || []).length) {
    const rs = parsed.receivedSpf[0];
    byMethod.spf = {
      outcome: rs.outcome,
      domain: rs.domain || "",
      line: rs.header?.line || null,
      source: "Received-SPF",
      header: rs.header,
    };
  }

  // A DKIM-Signature header with no DKIM verdict means a signature was
  // presented but nothing verified it: that is "none", not a pass.
  if (!byMethod.dkim && (parsed.dkimSignatures || []).length) {
    byMethod.dkim = {
      outcome: "none",
      domain: parsed.dkimSignatures[0].domain || "",
      line: parsed.dkimSignatures[0].header?.line || null,
      source: "DKIM-Signature present, not verified",
      header: parsed.dkimSignatures[0].header,
    };
  }

  const row = (method) => {
    const a = byMethod[method];
    const outcome = a ? String(a.outcome).toLowerCase() : "none";
    return {
      method: method.toUpperCase(),
      key: method,
      result: outcome,
      state: authState(outcome),
      domain: a?.domain || "",
      line: a?.line ?? null,
      source: a?.source || (quick ? "not available in this view" : "not present in this message"),
      explanation: a
        ? explain(method, outcome)
        : quick
          ? "This view does not expose the message headers, so " + method.toUpperCase() + " could not be checked here. Open the raw message in PhishDesk for the full check."
          : explain(method, outcome),
      present: Boolean(a),
    };
  };

  const spf = row("spf");
  const dkim = row("dkim");
  const dmarc = row("dmarc");
  const any = Boolean(byMethod.spf || byMethod.dkim || byMethod.dmarc);
  const allPass = spf.state === "pass" && dkim.state === "pass" && dmarc.state === "pass";

  return { spf, dkim, dmarc, any, allPass };
}
