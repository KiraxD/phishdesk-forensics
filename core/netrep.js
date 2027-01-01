// core/netrep.js
// What can be said about a host or an IP address without asking anyone.
//
// Three jobs:
//   1. Say whether a sending IP sits in a hosting/datacenter range or looks
//      residential, from a bundled snapshot of published provider ranges. An
//      email provider sending from a datacenter range is normal; a message that
//      claims to be a bank branch and arrives from a $5 VPS is not. The signal
//      is therefore low-weight on its own and is damped when SPF/DKIM pass.
//   2. Flag the TLDs that phishing uses disproportionately, because they are
//      free, cheap, or registerable in bulk.
//   3. Score the shape of a domain: how many labels, hyphens, digits, and
//      whether the registrable label is unusually long.
//
// This is a static snapshot, not live reputation. It is documented as such in
// the README: no network call is made and nothing here claims to be current
// threat intelligence.

// ---------------------------------------------------------------------------
// IPv4 helpers
// ---------------------------------------------------------------------------

/** Dotted quad to unsigned 32-bit integer, or null. */
export function ipv4ToInt(ip) {
  const parts = String(ip || "").trim().split(".");
  if (parts.length !== 4) return null;
  let out = 0;
  for (const p of parts) {
    if (!/^\d{1,3}$/.test(p)) return null;
    const n = Number(p);
    if (n > 255) return null;
    out = out * 256 + n;
  }
  return out >>> 0;
}

function cidrToRange(cidr) {
  const [base, bitsRaw] = String(cidr).split("/");
  const bits = Number(bitsRaw);
  const baseInt = ipv4ToInt(base);
  if (baseInt == null || !Number.isInteger(bits) || bits < 0 || bits > 32) return null;
  const size = 2 ** (32 - bits);
  return [baseInt, baseInt + size - 1];
}

function inRanges(ipInt, ranges) {
  for (const [lo, hi] of ranges) {
    if (ipInt >= lo && ipInt <= hi) return true;
  }
  return false;
}

// ---------------------------------------------------------------------------
// Hosting / datacenter ranges
// ---------------------------------------------------------------------------
// Published address space of the providers that rent servers by the hour, which
// is where most one-shot phishing infrastructure runs. Ranges are wide on
// purpose: a false "this is a hosting IP" is a low-weight remark, while a
// missed one loses a real signal.
const HOSTING_CIDRS = [
  // Amazon AWS / CloudFront
  "3.0.0.0/8", "13.32.0.0/15", "13.224.0.0/14", "18.0.0.0/8", "34.192.0.0/10",
  "35.152.0.0/13", "52.0.0.0/8", "54.0.0.0/8",
  // Google Cloud / Google
  "34.64.0.0/10", "35.184.0.0/13", "35.192.0.0/12", "35.208.0.0/12",
  "104.154.0.0/15", "104.196.0.0/14", "130.211.0.0/22", "146.148.0.0/17",
  // Microsoft Azure
  "13.64.0.0/11", "20.0.0.0/8", "40.64.0.0/10", "40.74.0.0/15", "51.104.0.0/13",
  "52.96.0.0/12", "104.40.0.0/13",
  // DigitalOcean
  "104.131.0.0/16", "159.89.0.0/16", "167.99.0.0/16", "165.227.0.0/16",
  "138.197.0.0/16", "206.189.0.0/16", "143.198.0.0/16", "164.90.0.0/16",
  // Linode / Akamai
  "45.33.0.0/17", "45.56.0.0/17", "96.126.96.0/19", "172.104.0.0/15", "139.162.0.0/16",
  // Vultr / Choopa
  "45.32.0.0/16", "108.61.0.0/16", "149.28.0.0/16", "207.246.64.0/18",
  // Hetzner
  "5.9.0.0/16", "78.46.0.0/15", "88.99.0.0/16", "116.202.0.0/16", "159.69.0.0/16", "176.9.0.0/16",
  // OVH
  "51.38.0.0/16", "54.36.0.0/15", "137.74.0.0/16", "145.239.0.0/16", "149.202.0.0/16",
  // Contabo
  "5.189.128.0/18", "144.91.64.0/18", "173.212.192.0/18",
  // Oracle Cloud
  "130.61.0.0/16", "132.145.0.0/16", "140.238.0.0/16", "150.136.0.0/16", "152.67.0.0/16",
  // Alibaba Cloud
  "47.74.0.0/15", "47.88.0.0/16", "8.208.0.0/12",
  // Cloudflare and Fastly (CDN address space)
  "104.16.0.0/13", "172.64.0.0/13", "151.101.0.0/16", "199.232.0.0/16",
  // Bulk mail providers commonly abused
  "167.89.0.0/17", "198.37.144.0/20", "209.61.151.0/24",
];

const HOSTING_RANGES = HOSTING_CIDRS.map(cidrToRange).filter(Boolean);

/** Hostnames that betray a rented server or a consumer line. */
const HOSTING_HOST_PATTERNS = [
  /amazonaws\.com$/i, /compute\.amazonaws/i, /googleusercontent\.com$/i,
  /1e100\.net$/i, /cloudapp\.(?:azure|net)$/i, /azure\.com$/i, /digitalocean/i,
  /linode/i, /vultr/i, /ovh\.(?:net|com)$/i, /hetzner/i, /contabo/i,
  /oraclecloud/i, /aliyun/i, /tencentyun/i, /hostinger/i, /namecheap/i,
  /vps/i, /dedicated/i, /server\d+\./i, /^ip-?\d+[-.]\d+[-.]\d+[-.]\d+/i,
  /sendgrid/i, /mailgun/i, /sparkpost/i, /mailchimp/i, /sendinblue/i, /brevo/i,
];

const RESIDENTIAL_HOST_PATTERNS = [
  /dynamic/i, /\bdsl\b/i, /\bppp\b/i, /broadband/i, /\bcable\b/i, /\bpool\b/i,
  /\bdhcp\b/i, /\bres\./i, /customer/i, /^cust/i, /\bhome\b/i, /adsl/i,
  /dial-?up/i, /static-\d+/i, /\buser\b/i, /wireless/i, /mobile/i, /\b4g\b/i, /\b5g\b/i,
];

/**
 * Classify an IP and/or its announcing hostname.
 * @param {string} ip
 * @param {string} [host] the name the hop says it came from
 * @returns {{class:"hosting"|"residential"|"unknown", reason:string}}
 */
export function classifyIp(ip, host = "") {
  const h = String(host || "");
  const ipInt = ipv4ToInt(ip);

  const hostLooksHosting = HOSTING_HOST_PATTERNS.some((re) => re.test(h));
  const hostLooksResidential = RESIDENTIAL_HOST_PATTERNS.some((re) => re.test(h));

  if (hostLooksResidential) {
    return { class: "residential", reason: `reverse name "${h}" reads as a consumer or dynamic line` };
  }
  if (ipInt != null && inRanges(ipInt, HOSTING_RANGES)) {
    return { class: "hosting", reason: `${ip} is inside a published hosting provider range` };
  }
  if (hostLooksHosting) {
    return { class: "hosting", reason: `reverse name "${h}" is a hosting or bulk-mail provider` };
  }
  return { class: "unknown", reason: "" };
}

// ---------------------------------------------------------------------------
// TLD risk
// ---------------------------------------------------------------------------
// Free or bulk-cheap TLDs. Nothing here is "bad" in itself — plenty of ordinary
// sites use them — which is why a hit carries a small weight and matters when
// it sits next to a brand name or a fresh registration.
const RISKY_TLDS = new Set([
  "tk", "ml", "ga", "cf", "gq",            // free registrations
  "top", "xyz", "click", "link", "buzz", "icu", "cam", "rest", "fit", "cfd",
  "sbs", "monster", "quest", "lol", "autos", "bond", "beauty", "hair",
  "makeup", "skin", "zip", "mov", "country", "stream", "download", "racing",
  "win", "loan", "review", "party", "science", "gdn", "work", "men", "date",
  "faith", "trade", "webcam", "accountant", "cricket", "ren", "mom", "boats",
  "info", "biz", "su", "cc", "ws",
]);

/** The TLD of a host, lowercased. */
export function tldOf(host) {
  const parts = String(host || "").toLowerCase().replace(/\.$/, "").split(".");
  return parts.length > 1 ? parts[parts.length - 1] : "";
}

/**
 * Documentation-reserved TLDs (RFC 2606). Nobody can register a name here, so a
 * brand token inside one cannot be an impersonation: it is a placeholder used by
 * documentation, samples and tests.
 */
const RESERVED_TLDS = new Set(["example", "test", "invalid", "localhost"]);

export function isReservedTld(host) {
  return RESERVED_TLDS.has(tldOf(host));
}

export function isRiskyTld(host) {
  return RISKY_TLDS.has(tldOf(host));
}

export { RISKY_TLDS };

// ---------------------------------------------------------------------------
// Domain shape
// ---------------------------------------------------------------------------

/**
 * Structural oddities in a hostname, as a list of short reasons.
 * Each is weak on its own; together they describe a throwaway domain.
 */
export function hostShape(host) {
  const h = String(host || "").toLowerCase();
  const out = [];
  if (!h) return out;
  const labels = h.split(".").filter(Boolean);
  if (labels.length >= 5) out.push(`${labels.length} labels deep`);
  const regLabel = labels.length >= 2 ? labels[labels.length - 2] : labels[0] || "";
  if (regLabel.length >= 24) out.push(`registrable label is ${regLabel.length} characters`);
  const hyphens = (regLabel.match(/-/g) || []).length;
  if (hyphens >= 2) out.push(`${hyphens} hyphens in the registrable label`);
  const digits = (regLabel.match(/\d/g) || []).length;
  if (digits >= 3) out.push(`${digits} digits in the registrable label`);
  if (/^(?:[a-z0-9]{1,3}-){3,}/.test(regLabel)) out.push("dash-separated keyword chain");
  return out;
}

/**
 * True when a Received "from" name looks like an internal relay: a bare label,
 * a private name, or something that could never be a public hostname.
 */
export function looksInternalRelay(host) {
  const h = String(host || "").toLowerCase().trim();
  if (!h) return false;
  if (h === "localhost" || h === "unknown") return true;
  if (/\.(?:local|internal|intranet|lan|corp|home|localdomain)$/.test(h)) return true;
  if (/^(?:mail|smtp|mx|relay|exchange|gw|gateway|webmail|localhost)$/.test(h)) return true;
  if (/^(?:internal|corp|intranet)[-.]/.test(h)) return true;
  return false;
}
