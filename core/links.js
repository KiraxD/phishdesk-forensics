// core/links.js
// Extract URLs from a message body (plain text + HTML), extract anchor text so
// we can detect text/destination mismatch, and classify each host.
// No network here — pure parsing/heuristics.

import { defang, defangHost } from "./defang.js";
import { detectHomoglyph, punycodeToUnicode } from "./homoglyph.js";
import { BRANDS, isBrandDomain, brandForHost, brandsInText, brandTokens, isBankIn } from "./brands.js";
import { decodeEntities, htmlToText, looksHtml } from "./mime.js";

const SHORTENERS = new Set([
  "bit.ly", "tinyurl.com", "goo.gl", "t.co", "ow.ly", "buff.ly", "is.gd",
  "rebrand.ly", "cutt.ly", "rb.gy", "shorturl.at", "bl.ink", "tiny.cc",
  "s.id", "lnkd.in", "trib.al", "mcusercontent.com", "clck.ru", "v.gd",
  "short.gy", "shorte.st", "adf.ly", "bit.do", "soo.gd", "t.ly", "tiny.one",
  "urlz.fr", "x.co", "q.gs", "u.to", "vzturl.com", "trib.al",
]);

const CHEAP_TLD = /\.(?:online|site|shop|store|live|app|support|help|xyz|top|icu|vip|club|info|click|link|buzz|cfd|sbs|website|space|pro|tk|ml|ga|cf|gq|cc|in\.net)$/;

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

// Places where anyone can publish a page under somebody else's domain. The owner
// of the page is the label in front, so each one is its own "domain" here, and a
// link to one says nothing about who wrote the page.
const SHARED_HOSTS = [
  "github.io", "gitlab.io", "web.app", "firebaseapp.com", "vercel.app", "netlify.app",
  "pages.dev", "workers.dev", "r2.dev", "herokuapp.com", "onrender.com", "glitch.me",
  "weebly.com", "wixsite.com", "wixstudio.com", "webflow.io", "framer.app", "framer.website",
  "blogspot.com", "square.site", "godaddysites.com", "000webhostapp.com", "replit.app",
  "repl.co", "surge.sh", "ngrok.io", "ngrok-free.app", "trycloudflare.com", "dweb.link",
  "azurewebsites.net", "web.core.windows.net", "blob.core.windows.net", "translate.goog",
  "s3.amazonaws.com", "run.app", "amplifyapp.com", "azurestaticapps.net", "dns.army", "duckdns.org", "storage.googleapis.com", "sites.google.com", "myshopify.com", "lovable.app",
];

/** The shared hosting service a host sits on, or "". */
export function sharedHost(host) {
  const h = String(host || "").toLowerCase();
  return SHARED_HOSTS.find((s) => h === s || h.endsWith("." + s)) || "";
}

/** Form builders: a page that collects answers for whoever made it. */
export function isFormPage(url) {
  return /^https?:\/\/(?:forms\.gle\/|docs\.google\.com\/forms|forms\.office\.com|forms\.cloud\.microsoft|[\w-]+\.typeform\.com|(?:www\.)?jotform\.com|form\.jotform\.com)/i.test(String(url || ""));
}

/** Get the registrable-ish domain of a host. */
export function registrableDomain(host) {
  if (!host) return "";
  const labels = host.toLowerCase().split(".");
  if (labels.length <= 2) return host.toLowerCase();
  const shared = sharedHost(host);
  if (shared) return labels.slice(-(shared.split(".").length + 1)).join(".");
  // crude eTLD handling for common 2-level public suffixes
  const twoLevel = new Set([
    "bank.in", "fin.in", "edu.in", "nic.in", "res.in", "mil.in", "in.net", "gov.au", "org.au", "net.au",
    "ac.uk", "me.uk", "ltd.uk", "plc.uk", "gov.br", "net.br", "org.br", "com.de", "com.ua", "ac.jp", "ne.jp", "or.jp",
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
  const own = registrableDomain(parsed.hostname);
  const googleRedirect = /(^|\.)google\.[a-z.]+$/.test(parsed.hostname) && parsed.pathname === "/url";
  for (const [k, v] of parsed.searchParams) {
    if (!REDIRECT_PARAMS.includes(k.toLowerCase()) && !(googleRedirect && k === "q")) continue;
    const value = String(v || "").trim();
    if (!/^(?:https?:)?\/\/|^[a-z0-9-]+(?:\.[a-z0-9-]+)+\//i.test(value)) continue;
    const absolute = value.startsWith("//") ? `https:${value}` : value.startsWith("http") ? value : `https://${value}`;
    try {
      const inner = new URL(absolute);
      // A sign-in page that returns you to its own site is not hiding anything.
      if (registrableDomain(inner.hostname) === own) continue;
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
    const owner = brandForHost(host) || (isBankIn(host) ? { brand: "", name: "a regulated Indian bank" } : null);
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
  const regLabel = reg.split(".")[0] || "";
  const subLabels = labels.slice(0, Math.max(0, labels.length - reg.split(".").length));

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
      // amazon.de is Amazon in another country; sbi.online is anyone's for a few
      // rupees. Only endings that are sold in bulk count against the exact name.
      if (names.includes(regLabel) && !CHEAP_TLD.test(host)) continue;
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

// Scam SMS and WhatsApp messages often write the link without "https://", because
// the phone still makes it tappable. Only endings people actually register are
// read this way, so "file.js" and "e.g." stay words.
const BARE_LINK = /(^|[\s(<"':>,])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,5}(?:com|in|net|org|info|xyz|top|online|site|shop|club|live|app|co|io|me|cc|link|click|icu|vip|store|website|space|tech|biz|us|uk|ly|gd|pro|help|support|cfd|sbs|buzz|tk|ml|ga|cf|gq)(?:\/[^\s<>"')\]]*)?)(?=$|[\s)>"',;:!?.])/g;

/** Extract URLs from a plain-text blob. */
function extractPlainUrls(text) {
  const urls = [];
  const re = /\b(?:https?:\/\/|www\.)[^\s<>"')\]]+/gi;
  let m;
  const rest = text.replace(re, (u) => {
    u = u.replace(/[.,;:!?]+$/, "");
    if (u.toLowerCase().startsWith("www.")) u = "http://" + u;
    urls.push({ url: u, text: u, source: "text" });
    return " ";
  });
  BARE_LINK.lastIndex = 0;
  while ((m = BARE_LINK.exec(rest))) {
    const shown = m[2].replace(/[.,;:!?]+$/, "");
    const name = shown.split("/")[0].split(".").slice(-2)[0];
    if (name.length < 3 && !shown.includes("/")) continue;
    urls.push({ url: "http://" + shown, text: shown, source: "text" });
  }
  return urls;
}

/** Extract <a href> links (with their visible text) from HTML. */
function extractHtmlLinks(html) {
  const links = [];
  // [^<>] rather than [^>]: a broken tag ends at the next one, so a body full of
  // "<a <a <a" costs one pass instead of one pass per tag.
  const re = /<a\b[^<>]*?\bhref\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))[^<>]*>/gi;
  const lower = html.toLowerCase();
  let m;
  let stripped = "";
  let at = 0;
  while ((m = re.exec(html))) {
    stripped += html.slice(at, m.index) + " ";
    const end = re.lastIndex;
    let close = lower.indexOf("</a", end);
    const next = lower.indexOf("<a ", end);
    if (close < 0 || (next >= 0 && next < close)) close = next < 0 ? end : next;
    at = close;
    const href = decodeEntities(m[2] ?? m[3] ?? m[4] ?? "").replace(/[\t\n\r]/g, "").trim();
    if (!href || /^(mailto:|tel:|sms:|#|javascript:|data:|cid:)/i.test(href)) continue;
    if (!/^(?:https?:)?\/\/|^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:[/?#:]|$)/i.test(href)) continue; // relative or template
    const url = href.startsWith("//") ? "https:" + href : /^[a-z]+:\/\//i.test(href) ? href : "http://" + href;
    const anchorText = decodeEntities(html.slice(end, close).replace(/<[^<>]+>/g, " ")).replace(/\s+/g, " ").trim();
    links.push({ url, text: anchorText || url, source: "html" });
  }
  stripped += html.slice(at);
  // also catch bare urls elsewhere in html
  for (const u of extractPlainUrls(htmlToText(stripped))) links.push(u);
  return links;
}

/**
 * Mail security gateways rewrite links so a click passes through them. The
 * destination is inside, and that is the address worth judging.
 */
function unwrap(url) {
  try {
    const u = new URL(url);
    if (/\.safelinks\.protection\.outlook\.com$/i.test(u.hostname)) {
      const inner = u.searchParams.get("url");
      if (inner && /^https?:\/\//i.test(inner)) return inner;
    }
  } catch { /* not a URL: leave it */ }
  return url;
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
  if (t.length > 200) return null;
  const textUrlMatch = t.match(/^\W*((?:https?:\/\/)?(?:[a-z0-9-]+\.)+[a-z]{2,}(?:\/[^\s]*)?)\W*$/i);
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
  const isHtml = looksHtml(body);
  const raw = (isHtml ? extractHtmlLinks(body) : extractPlainUrls(body))
    .slice(0, 400)
    .map((l) => ({ ...l, url: unwrap(l.url) }));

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
    if (sharedHost(host)) cls.flags.push("shared-host");
    if (isFormPage(l.url)) cls.flags.push("form-page");
    if (/\.(?:apk|xapk|apks)(?:[?#]|$)/i.test(l.url)) cls.flags.push("app-download");
    else if (/\.(?:exe|msi|scr|bat|vbs|js|hta|iso|jar|ps1|lnk)(?:[?#]|$)/i.test(l.url.replace(/^https?:\/\/[^/?#]+/i, ""))) cls.flags.push("program-download");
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
