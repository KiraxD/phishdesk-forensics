// core/links.js
// Extract URLs from a message body (plain text + HTML), extract anchor text so
// we can detect text/destination mismatch, and classify each host.
// No network here — pure parsing/heuristics.

import { defang, defangHost } from "./defang.js";
import { detectHomoglyph, punycodeToUnicode } from "./homoglyph.js";
import { BRANDS, isBrandDomain, brandForHost, brandsInText, brandTokens } from "./brands.js";

const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "buff.ly", "is.gd",
  "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at", "bl.ink", "tiny.cc",
  "s.id", "lnkd.in", "trib.al", "mcusercontent.com", "clck.ru", "v.gd",
  "short.gy", "shorte.st", "adf.ly", "bit.do", "soo.gd", "t.ly", "tiny.one",
  "urlz.fr", "x.co", "q.gs", "u.to", "vzturl.com", "trib.al",
]);

// Query parameters that carry a destination. When one of these holds a URL, the
// link is a redirector: the host you see is not the site you land on.
const REDIRECT_PARAMS = [
  "url", "u", "redirect", "redirect_uri", "redirect_url", "return", "returnurl",
  "return_url", "next", "continue", "target", "dest", "destination", "link",
  "goto", "out", "r", "to", "forward", "callback", "ref_url", "redirectto",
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
  const twoLevel = new Set([
    "co.uk", "com.au", "co.jp", "co.nz", "com.br", "co.in", "org.uk", "gov.uk",
    "co.za", "com.sg", "com.my", "co.id", "com.mx", "co.kr", "com.tr", "gov.in",
    "ac.in", "net.in", "org.in", "firm.in", "gen.in", "ind.in", "co.il", "com.cn",
    "com.hk", "com.tw", "com.ar", "com.co", "com.pe", "com.ng", "com.pk", "com.bd",
    "com.np", "com.lk", "co.ke", "co.th", "com.ph", "com.vn", "com.sa", "com.eg",
  ]);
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

/** Pull a URL out of a query parameter value, if there is one. */
export function embeddedUrl(url) {
  let parsed;
  try {
    parsed = new URL(url);
  } catch {
    return null;
  }
  for (const [k, v] of parsed.searchParams) {
    if (!REDIRECT_PARAMS.includes(k.toLowerCase())) continue;
    const value = String(v || "").trim();
    if (!/^(?:https?:)?\/\/|^[a-z0-9-]+(?:\.[a-z0-9-]+)+\//i.test(value)) continue;
    const absolute = value.startsWith("//") ? `https:${value}` : value.startsWith("http") ? value : `https://${value}`;
    try {
      const inner = new URL(absolute);
      return { param: k, url: absolute, host: inner.hostname.toLowerCase() };
    } catch {
      continue;
    }
  }
  return null;
}

/**
 * Classify a single host against brand lookalikes and structural flags.
 * Returns { host, registrable, flags:[], lookalike:{brand,domain}|null }
 */
export function classifyHost(host) {
  host = (host || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
  const flags = [];
  const ipLit = isIpLiteral(host);
  // For IP literals the "registrable domain" is the literal itself, so RDAP
  // (which skips IPs) is skipped rather than querying a bogus label.
  const reg = ipLit ? host : registrableDomain(host);

  if (ipLit) flags.push("ip-literal");
  if (isPunycode(host)) flags.push("punycode");
  if (SHORTENERS.has(reg) || SHORTENERS.has(host)) flags.push("shortener");

  let lookalike = null;
  let homoglyph = null;
  let brandSubdomain = null;

  if (!ipLit && reg) {
    // The host is (or is under) a brand's own domain: nothing to accuse it of.
    const owner = brandForHost(host);
    if (owner) {
      return { host, registrable: reg, flags, lookalike: null, homoglyph: null, shownHost: punycodeToUnicode(host), owner };
    }

    // Homoglyph first: a Cyrillic/Greek rendering of a brand is stronger
    // evidence than the digit-swap check below, and it subsumes it.
    homoglyph = detectHomoglyph(host, BRANDS);
    if (homoglyph) {
      flags.push("homoglyph");
      lookalike = { brand: homoglyph.brand, domain: homoglyph.domain, matchedLabel: homoglyph.shown };
    }
  }

  const labels = host.split(".").filter(Boolean);
  const regLabel = labels.length >= 2 ? labels[labels.length - 2] : labels[0] || "";
  const subLabels = labels.slice(0, Math.max(0, labels.length - 2));

  // A brand used as a *subdomain* of somebody else's domain:
  // paypal.com.account-check.example. The registrable domain belongs to the
  // attacker; the brand is decoration in front of it.
  if (!ipLit && !lookalike && subLabels.length) {
    for (const b of BRANDS) {
      if (isBrandDomain(host, b)) continue;
      // A subdomain under the brand's own name (accounts.google.example) is the
      // brand's own naming, not somebody else's domain wearing the brand.
      if (regLabel === b.brand) continue;
      const subTokens = subLabels.flatMap((l) => l.split("-"));
      if (brandTokens(b).some((tok) => subTokens.includes(tok))) {
        flags.push("brand-subdomain");
        brandSubdomain = { brand: b.brand, name: b.name, domain: b.domains[0], registrable: reg };
        break;
      }
    }
  }

  // A host that carries a brand's exact name but is not that brand's domain
  // (dhl-parcel-notice.example, billing-netflix-account.example). This is the
  // cheapest impersonation and the lookalike check above deliberately skips it
  // because the token is spelled correctly.
  if (!lookalike && !brandSubdomain && !ipLit && reg) {
    const hostTokens = host.split(".").flatMap((l) => l.split("-")).filter(Boolean);
    for (const b of BRANDS) {
      if (isBrandDomain(host, b)) continue;
      const names = brandTokens(b);
      if (names.includes(regLabel)) continue; // the registrable label is the brand's own name
      if (names.some((tok) => hostTokens.includes(tok))) {
        flags.push("brand-domain");
        break;
      }
    }
  }

  if (!lookalike && !flags.includes("ip-literal") && !flags.includes("brand-domain") && !brandSubdomain && reg) {
    const tokens = host
      .split(".")
      .flatMap((l) => l.split("-"))
      .filter(Boolean);
    const normTokens = tokens.map(normaliseLabel).filter(Boolean);
    for (const b of BRANDS) {
      if (isBrandDomain(host, b)) continue; // genuine brand domain
      const brandNorm = normaliseLabel(b.brand);
      const matchIdx = normTokens.indexOf(brandNorm);
      if (matchIdx >= 0 && tokens[matchIdx] !== b.brand) {
        lookalike = { brand: b.brand, domain: b.domains[0], matchedLabel: tokens[matchIdx] };
        flags.push("lookalike");
        break;
      }
    }
  }

  return {
    host,
    registrable: reg,
    flags,
    lookalike,
    homoglyph,
    brandSubdomain,
    shownHost: punycodeToUnicode(host),
  };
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
 * Anchor text that names a brand, on a link that goes somewhere else.
 * "Click here to review your PayPal case" -> href on an unrelated domain. The
 * link is not the brand's, whatever the words in front of it say.
 */
function anchorBrandMismatch(link) {
  if (link.source !== "html") return null;
  const t = String(link.text || "").trim();
  if (!t || t.length > 120) return null;
  const brands = brandsInText(t);
  if (!brands.length) return null;
  const realHost = hostOf(link.url);
  if (!realHost) return null;
  const owners = brands.filter((b) => isBrandDomain(realHost, b));
  if (owners.length) return null; // the link does go to that brand
  return { brands: brands.map((b) => b.name), realHost };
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
    const anchorBrand = anchorBrandMismatch(l);
    const embedded = embeddedUrl(l.url);
    if (mismatch) cls.flags.push("text-mismatch");
    if (anchorBrand) cls.flags.push("anchor-brand-mismatch");
    if (embedded) cls.flags.push("open-redirect-param");
    links.push({
      url: l.url,
      text: l.text,
      source: l.source,
      host,
      registrable: cls.registrable,
      flags: cls.flags,
      lookalike: cls.lookalike,
      homoglyph: cls.homoglyph,
      brandSubdomain: cls.brandSubdomain || null,
      mismatch,
      anchorBrand,
      embedded,
      shownHost: cls.shownHost,
      defanged: defang(l.url),
      defangedHost: defangHost(host),
    });
  }
  return links;
}

export { SHORTENERS, BRANDS, REDIRECT_PARAMS };
// Re-exported so callers keep one import site for host rendering.
export { punycodeToUnicode };
