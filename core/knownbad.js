// core/knownbad.js
// The bundled indicator list, and the matcher that reads it.
//
// WHAT THIS IS, HONESTLY: a seed list shipped with the repo plus a matcher, not
// a live threat feed. Every domain in it is a documentation-reserved name
// (`.example`, RFC 2606) or a pattern fragment, so the repository never accuses
// a real third party of anything. What makes it useful is the format: drop your
// own list in the same shape (a file, a local-storage key, or the server's
// `data/knownbad.json`) and the engine will match it with the same rules.
//
// Matching is exact, case-insensitive, and cheap:
//   domains  a host equal to, or a subdomain of, a listed domain
//   ips      a hop IP equal to a listed address
//   wallets  a crypto address appearing anywhere in the body
//   upi      a UPI VPA equal to a listed one
//   senders  a From address equal to a listed one
//   subject  a subject line containing a listed fragment
//   paths    a URL path containing a listed fragment

export const KNOWN_BAD = {
  version: "2027-01-01",
  note: "Seed list. Documentation-reserved names and structural fragments only. Extend it with your own feed; the shape is the contract.",
  domains: [
    "paypa1-secure.example",
    "secure-login-verify.example",
    "account-review-center.example",
    "kyc-update-portal.example",
    "parcel-fee-pay.example",
    "sbi-kyc-verify.example",
  ],
  ips: [],
  wallets: [],
  upi: ["refund.collect@okaxis", "kyc.verify@ybl"],
  senders: ["no-reply@mail-delivery92.example"],
  subject: [
    "your account has been limited",
    "final warning: account closure",
    "your parcel is held at customs",
  ],
  paths: [
    "/kyc-verify",
    "/account-verify",
    "/secure-login",
    "/customs-fee",
    "/parcel-fee",
    "/claim-prize",
    "/upi-collect",
    "/wp-content/uploads/session",
  ],
};

function normHost(h) {
  return String(h || "").toLowerCase().replace(/\.$/, "");
}

function normList(list) {
  return Array.isArray(list) ? list.map((x) => String(x || "").toLowerCase().trim()).filter(Boolean) : [];
}

/**
 * Match a message against an indicator list.
 *
 * @param {object} input { fromAddress, fromDomain, hosts, ips, subject, bodyText, wallets, upiIds, urls }
 * @param {object} [list] the indicator list; defaults to the bundled seed
 * @returns {{hits:Array, matched:object}} hits carry key/detail/evidence
 */
export function matchKnownBad(input, list = KNOWN_BAD) {
  const domains = normList(list.domains);
  const ips = normList(list.ips);
  const wallets = normList(list.wallets);
  const upis = normList(list.upi);
  const senders = normList(list.senders);
  const subjects = normList(list.subject);
  const paths = normList(list.paths);

  const hits = [];
  const matched = { domains: [], ips: [], wallets: [], upi: [], senders: [], subject: [], paths: [] };

  // --- domains -----------------------------------------------------------
  const hosts = (input.hosts || []).map(normHost).filter(Boolean);
  if (input.fromDomain) hosts.push(normHost(input.fromDomain));
  for (const h of new Set(hosts)) {
    const hit = domains.find((d) => h === d || h.endsWith("." + d));
    if (hit) matched.domains.push(h);
  }
  if (matched.domains.length) {
    const d = matched.domains[0];
    hits.push({
      key: "knownBadDomain",
      category: "reputation",
      title: `Listed indicator: ${d}`,
      detail: `${d} appears on the indicator list bundled with this build (or one you added to it). A listed host is the strongest single signal the engine can report, short of a confirmed credential form.`,
      evidence: { kind: "url", ref: d, text: `matched list entry: ${d}` },
    });
  }

  // --- IPs ---------------------------------------------------------------
  for (const ip of (input.ips || []).map((x) => String(x || "").trim())) {
    if (ip && ips.includes(ip.toLowerCase())) matched.ips.push(ip);
  }
  if (matched.ips.length) {
    hits.push({
      key: "knownBadIp",
      category: "reputation",
      title: `Sending IP is on the indicator list: ${matched.ips[0]}`,
      detail: `A relay in this message (${matched.ips.join(", ")}) is a listed indicator.`,
      evidence: { kind: "header", header: "Received", text: matched.ips.join(", ") },
    });
  }

  // --- wallets -----------------------------------------------------------
  const body = String(input.bodyText || "");
  const bodyLower = body.toLowerCase();
  for (const w of input.wallets || []) {
    if (w && wallets.includes(String(w).toLowerCase())) matched.wallets.push(w);
  }
  if (matched.wallets.length) {
    hits.push({
      key: "knownBadWallet",
      category: "reputation",
      title: `Crypto address is on the indicator list: ${matched.wallets[0]}`,
      detail: "The wallet this message asks you to pay is a listed indicator, which means it has been reported before.",
      evidence: { kind: "text", ref: "body", text: matched.wallets.join(", ") },
    });
  }

  // --- UPI ---------------------------------------------------------------
  for (const u of input.upiIds || []) {
    if (u && upis.includes(String(u).toLowerCase())) matched.upi.push(u);
  }
  if (matched.upi.length) {
    hits.push({
      key: "knownBadUpi",
      category: "reputation",
      title: `UPI ID is on the indicator list: ${matched.upi[0]}`,
      detail: "The UPI address this message asks you to pay or approve is a listed indicator.",
      evidence: { kind: "text", ref: "body", text: matched.upi.join(", ") },
    });
  }

  // --- senders -----------------------------------------------------------
  const from = String(input.fromAddress || "").toLowerCase();
  if (from && senders.includes(from)) {
    matched.senders.push(from);
    hits.push({
      key: "knownBadSender",
      category: "reputation",
      title: `Sender address is on the indicator list: ${from}`,
      detail: `${from} is a listed sender address.`,
      evidence: { kind: "header", header: "From", text: from },
    });
  }

  // --- subject fragments ------------------------------------------------
  const subject = String(input.subject || "").toLowerCase();
  for (const frag of subjects) {
    if (subject.includes(frag)) matched.subject.push(frag);
  }
  if (matched.subject.length) {
    hits.push({
      key: "knownBadSubject",
      category: "reputation",
      title: `Subject matches a listed campaign line`,
      detail: `The subject contains "${matched.subject[0]}", a phrase from a listed campaign. Subject lines are reused across a whole phishing run, which is why they are worth matching.`,
      evidence: { kind: "text", ref: "subject", text: subject.slice(0, 160) },
    });
  }

  // --- URL path fragments ----------------------------------------------
  for (const u of input.urls || []) {
    let path = "";
    try {
      path = new URL(u).pathname.toLowerCase();
    } catch {
      path = String(u || "").toLowerCase();
    }
    if (!path) continue;
    for (const frag of paths) {
      if (path.includes(frag)) matched.paths.push(frag);
    }
  }
  if (matched.paths.length) {
    hits.push({
      key: "knownBadPath",
      category: "reputation",
      title: `Link path matches a listed pattern: ${matched.paths[0]}`,
      detail: `A link in the message points at a path that matches a listed campaign pattern (${matched.paths.join(", ")}). Path fragments survive domain rotation, so they are worth matching even when the host is new.`,
      evidence: { kind: "url", ref: matched.paths[0], text: matched.paths.join(", ") },
    });
  }

  return { hits, matched, listVersion: list.version || "custom", bodyLength: bodyLower.length };
}

/** Merge an extra list over the bundled one. Later entries win per category. */
export function mergeLists(base, extra) {
  if (!extra) return base;
  const out = { ...base, version: extra.version || base.version };
  for (const k of ["domains", "ips", "wallets", "upi", "senders", "subject", "paths"]) {
    out[k] = [...new Set([...(base[k] || []), ...(extra[k] || [])])];
  }
  return out;
}
