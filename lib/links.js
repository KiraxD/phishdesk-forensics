// lib/links.js
// Extract URLs from a message body (plain text + HTML), extract anchor text so
// we can detect text/destination mismatch, and classify each host.
// No network here — pure parsing/heuristics.

import { defang, defangHost } from "./defang.js";
import { detectHomoglyph, punycodeToUnicode } from "./homoglyph.js";

const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "buff.ly", "is.gd",
  "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at", "bl.ink", "tiny.cc",
  "s.id", "lnkd.in", "trib.al", "mcusercontent.com", "clck.ru", "v.gd",
]);

// Well-known brand domains used for lookalike detection. Compared against a
// *normalised* form of the candidate host's registrable label.
const BRANDS = [
  { brand: "paypal", domain: "paypal.com" },
  { brand: "microsoft", domain: "microsoft.com" },
  { brand: "office365", domain: "office.com" },
  { brand: "outlook", domain: "outlook.com" },
  { brand: "apple", domain: "apple.com" },
  { brand: "icloud", domain: "icloud.com" },
  { brand: "amazon", domain: "amazon.com" },
  { brand: "google", domain: "google.com" },
  { brand: "netflix", domain: "netflix.com" },
  { brand: "facebook", domain: "facebook.com" },
  { brand: "instagram", domain: "instagram.com" },
  { brand: "linkedin", domain: "linkedin.com" },
  { brand: "chase", domain: "chase.com" },
  { brand: "wellsfargo", domain: "wellsfargo.com" },
  { brand: "bankofamerica", domain: "bankofamerica.com" },
  { brand: "dhl", domain: "dhl.com" },
  { brand: "fedex", domain: "fedex.com" },
  { brand: "ups", domain: "ups.com" },
  { brand: "usps", domain: "usps.com" },
  { brand: "dropbox", domain: "dropbox.com" },
  { brand: "docusign", domain: "docusign.com" },
  { brand: "coinbase", domain: "coinbase.com" },
  { brand: "binance", domain: "binance.com" },
  { brand: "whatsapp", domain: "whatsapp.com" },
];

/**
 * Normalise a label for lookalike comparison per the brief:
 * 0→o, 1→l, 3→e, 4→a, 5→s, and rn→m. Also strip non-alphanumerics.
 */
export function normaliseLabel(label) {
  return String(label || "")
    .toLowerCase()
    .replace(/rn/g, "m")
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/4/g, "a")
    .replace(/5/g, "s")
    .replace(/[^a-z]/g, "");
}

/** Get the registrable-ish domain (last two labels) of a host. */
export function registrableDomain(host) {
  if (!host) return "";
  const labels = host.toLowerCase().split(".");
  if (labels.length <= 2) return host.toLowerCase();
  // crude eTLD handling for common 2-level public suffixes
  const twoLevel = new Set(["co.uk", "com.au", "co.jp", "co.nz", "com.br", "co.in", "org.uk", "gov.uk"]);
  const last2 = labels.slice(-2).join(".");
  if (twoLevel.has(last2) && labels.length >= 3) return labels.slice(-3).join(".");
  return last2;
}

export function isIpLiteral(host) {
  return (
    /^(\d{1,3}\.){3}\d{1,3}$/.test(host) ||
    /^\[?[0-9a-f:]+\]?$/i.test(host) && host.includes(":")
  );
}

export function isPunycode(host) {
  return /(^|\.)xn--/i.test(host);
}

/**
 * Classify a single host against brand lookalikes and structural flags.
 * Returns { host, registrable, flags:[], lookalike:{brand,domain}|null }
 */
export function classifyHost(host) {
  host = (host || "").toLowerCase().replace(/^\[|\]$/g, "");
  const flags = [];
  const ipLit = isIpLiteral(host);
  // For IP literals the "registrable domain" is the literal itself, so RDAP
  // (which skips IPs) is skipped rather than querying a bogus label.
  const reg = ipLit ? host : registrableDomain(host);

  if (ipLit) flags.push("ip-literal");
  if (isPunycode(host)) flags.push("punycode");
  if (SHORTENERS.has(reg) || SHORTENERS.has(host)) flags.push("shortener");

  // Lookalike detection. Tokenise every label of the host on hyphens so that
  // "paypa1-secure" yields ["paypa1","secure"], then normalise each token
  // (digit/letter + rn→m substitution). A token that normalises exactly to a
  // brand, on a host that is NOT that brand's real domain, is a lookalike.
  let lookalike = null;
  let homoglyph = null;
  if (!flags.includes("ip-literal") && reg) {
    // Homoglyph first: a Cyrillic/Greek rendering of a brand is stronger
    // evidence than the digit-swap check below, and it subsumes it.
    homoglyph = detectHomoglyph(host, BRANDS);
    if (homoglyph) {
      flags.push("homoglyph");
      lookalike = { brand: homoglyph.brand, domain: homoglyph.domain, matchedLabel: homoglyph.shown };
    }
  }
  // A host that carries a brand's exact name but is not that brand's domain
  // (dhl-parcel-notice.example, billing-netflix-account.example). This is the
  // cheapest impersonation and the lookalike check above deliberately skips it
  // because the token is spelled correctly.
  if (!lookalike && !flags.includes("ip-literal") && reg) {
    const brandTokens = host.split(".").flatMap((l) => l.split("-")).filter(Boolean);
    for (const b of BRANDS) {
      if (reg === b.domain || host === b.domain || host.endsWith("." + b.domain)) continue;
      const regLabel = reg.split(".")[0];
      if (brandTokens.includes(b.brand) && regLabel !== b.brand) {
        flags.push("brand-domain");
        lookalike = null;
        homoglyph = null;
        break;
      }
    }
  }

  if (!lookalike && !flags.includes("ip-literal") && !flags.includes("brand-domain") && reg) {
    const primaryLabel = reg.split(".")[0];
    const tokens = host
      .split(".")
      .flatMap((l) => l.split("-"))
      .filter(Boolean);
    const normTokens = tokens.map(normaliseLabel).filter(Boolean);
    for (const b of BRANDS) {
      if (reg === b.domain || host === b.domain || host.endsWith("." + b.domain)) continue; // genuine brand domain
      const brandNorm = normaliseLabel(b.brand);
      const matchIdx = normTokens.indexOf(brandNorm);
      if (matchIdx >= 0 && tokens[matchIdx] !== b.brand) {
        lookalike = { brand: b.brand, domain: b.domain, matchedLabel: tokens[matchIdx] };
        flags.push("lookalike");
        break;
      }
    }
  }

  return { host, registrable: reg, flags, lookalike, homoglyph, shownHost: punycodeToUnicode(host) };
}

/** Extract URLs from a plain-text blob. */
function extractPlainUrls(text) {
  const urls = [];
  const re = /\b(?:https?:\/\/|www\.)[^\s<>"')\]]+/gi;
  let m;
  while ((m = re.exec(text))) {
    let u = m[0].replace(/[.,;:!?]+$/, "");
    if (u.toLowerCase().startsWith("www.")) u = "http://" + u;
    urls.push({ url: u, text: u, source: "text" });
  }
  return urls;
}

/** Extract <a href> links (with their visible text) from HTML. */
function extractHtmlLinks(html) {
  const links = [];
  const re = /<a\b[^>]*?href\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>([\s\S]*?)<\/a>/gi;
  let m;
  while ((m = re.exec(html))) {
    const href = (m[2] ?? m[3] ?? m[4] ?? "").trim();
    if (!href || /^(mailto:|tel:|#|javascript:)/i.test(href)) continue;
    const anchorText = m[5]
      .replace(/<[^>]+>/g, " ")
      .replace(/&nbsp;/g, " ")
      .replace(/\s+/g, " ")
      .trim();
    links.push({ url: href, text: anchorText || href, source: "html" });
  }
  // also catch bare urls elsewhere in html
  const stripped = html.replace(/<a\b[\s\S]*?<\/a>/gi, " ").replace(/<[^>]+>/g, " ");
  for (const u of extractPlainUrls(stripped)) links.push(u);
  return links;
}

function hostOf(url) {
  try {
    const u = new URL(url);
    return u.hostname.toLowerCase();
  } catch {
    const m = url.match(/^[a-z]+:\/\/([^/?#]+)/i) || url.match(/^([^/?#\s]+)/);
    return m ? m[1].toLowerCase().replace(/:\d+$/, "") : "";
  }
}

/** Does anchor text look like a URL/host that disagrees with the real href host? */
function textDestMismatch(link) {
  if (link.source !== "html") return null;
  const t = link.text.trim();
  // anchor text that itself contains a url or a bare domain
  const textUrlMatch = t.match(/\b((?:https?:\/\/)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s]*)?)/i);
  if (!textUrlMatch) return null;
  const shownHost = hostOf(
    textUrlMatch[1].startsWith("http") ? textUrlMatch[1] : "http://" + textUrlMatch[1]
  );
  const realHost = hostOf(link.url);
  if (!shownHost || !realHost) return null;
  if (registrableDomain(shownHost) !== registrableDomain(realHost)) {
    return { shownHost, realHost };
  }
  return null;
}

/**
 * Extract and classify all links from a body. Detects whether body is HTML.
 * Returns an array of link objects.
 */
export function extractLinks(body) {
  body = String(body || "");
  const isHtml = /<a\b|<html|<body|<div|<table|<p\b/i.test(body);
  const raw = isHtml ? extractHtmlLinks(body) : extractPlainUrls(body);

  // de-dupe by url+text
  const seen = new Set();
  const links = [];
  for (const l of raw) {
    const key = l.url + "\u0000" + l.text;
    if (seen.has(key)) continue;
    seen.add(key);
    const host = hostOf(l.url);
    const cls = classifyHost(host);
    const mismatch = textDestMismatch(l);
    if (mismatch) cls.flags.push("text-mismatch");
    links.push({
      url: l.url,
      text: l.text,
      source: l.source,
      host,
      registrable: cls.registrable,
      flags: cls.flags,
      lookalike: cls.lookalike,
      homoglyph: cls.homoglyph,
      shownHost: cls.shownHost,
      defanged: defang(l.url),
      defangedHost: defangHost(host),
      mismatch,
    });
  }
  return links;
}

export { SHORTENERS, BRANDS };
// Re-exported so callers keep one import site for host rendering.
export { punycodeToUnicode };
