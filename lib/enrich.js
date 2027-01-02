// lib/enrich.js
// Network enrichment with strict safety rails:
//   - follow redirect chains for URLs found in the email (max 5 hops, 4s budget)
//   - RDAP domain-age lookups via https://rdap.org/domain/<domain>
// SAFETY: we NEVER contact any email address and never send anything. We only
// issue GET/HEAD to URLs that appeared in the message, and we refuse to touch
// private/loopback/reserved addresses, non-http(s) schemes, and example/test
// TLDs (the built-in samples all use .example so nothing real is reached).

import dns from "node:dns/promises";
import net from "node:net";

const FETCH_TIMEOUT_MS = 4000;
const MAX_HOPS = 5;

const RESERVED_TLDS = new Set(["example", "invalid", "test", "localhost"]);

function tld(host) {
  const parts = host.toLowerCase().split(".");
  return parts[parts.length - 1] || "";
}

function isReservedHost(host) {
  host = (host || "").toLowerCase().replace(/^\[|\]$/g, "");
  if (!host) return true;
  if (host === "localhost") return true;
  if (RESERVED_TLDS.has(tld(host))) return true;
  return false;
}

/** Is an IP address private / loopback / link-local / reserved? */
function isPrivateIp(ip) {
  if (net.isIPv4(ip)) {
    const o = ip.split(".").map(Number);
    if (o[0] === 10) return true;
    if (o[0] === 127) return true;
    if (o[0] === 0) return true;
    if (o[0] === 172 && o[1] >= 16 && o[1] <= 31) return true;
    if (o[0] === 192 && o[1] === 168) return true;
    if (o[0] === 169 && o[1] === 254) return true; // link-local + 169.254.169.254 metadata
    if (o[0] === 100 && o[1] >= 64 && o[1] <= 127) return true; // CGNAT
    if (o[0] >= 224) return true; // multicast/reserved
    // RFC 5737 documentation + RFC 2544 benchmarking ranges (used by samples)
    if (o[0] === 192 && o[1] === 0 && o[2] === 2) return true;      // 192.0.2.0/24
    if (o[0] === 198 && o[1] === 51 && o[2] === 100) return true;   // 198.51.100.0/24
    if (o[0] === 203 && o[1] === 0 && o[2] === 113) return true;    // 203.0.113.0/24
    if (o[0] === 198 && (o[1] === 18 || o[1] === 19)) return true;  // 198.18.0.0/15
    return false;
  }
  if (net.isIPv6(ip)) {
    const l = ip.toLowerCase();
    if (l === "::1" || l === "::") return true;
    if (l.startsWith("fe80") || l.startsWith("fc") || l.startsWith("fd")) return true;
    if (l.startsWith("::ffff:")) return isPrivateIp(l.replace("::ffff:", ""));
    return false;
  }
  return true;
}

/** Resolve a host and confirm every address is public before we fetch it. */
async function hostIsSafe(host) {
  host = host.replace(/^\[|\]$/g, "");
  if (isReservedHost(host)) return false;
  if (net.isIP(host)) return !isPrivateIp(host);
  try {
    const addrs = await dns.lookup(host, { all: true });
    if (!addrs.length) return false;
    return addrs.every((a) => !isPrivateIp(a.address));
  } catch {
    return false; // cannot resolve → do not fetch
  }
}

function hostOf(url) {
  try { return new URL(url).hostname.toLowerCase(); } catch { return ""; }
}

/**
 * Follow a single URL's redirect chain. Returns:
 *   { chain:[{url,status,location}], finalUrl, finalHost, hops, error, skipped }
 */
export async function followRedirects(startUrl) {
  const chain = [];
  let url = startUrl;
  const deadline = Date.now() + FETCH_TIMEOUT_MS + 1500; // small overall cushion

  for (let hop = 0; hop < MAX_HOPS; hop++) {
    let scheme;
    try { scheme = new URL(url).protocol; } catch { return { chain, error: "invalid URL", skipped: true }; }
    if (scheme !== "http:" && scheme !== "https:") {
      return { chain, finalUrl: url, finalHost: hostOf(url), hops: chain.length, error: "non-http scheme", skipped: true };
    }
    const host = hostOf(url);
    if (!(await hostIsSafe(host))) {
      return { chain, finalUrl: url, finalHost: host, hops: chain.length, skipped: true, error: `host not fetched (reserved/private/unresolvable): ${host}` };
    }
    if (Date.now() > deadline) {
      return { chain, finalUrl: url, finalHost: host, hops: chain.length, error: "time budget exhausted" };
    }

    const ac = new AbortController();
    const t = setTimeout(() => ac.abort(), FETCH_TIMEOUT_MS);
    try {
      const resp = await fetch(url, {
        method: "GET",
        redirect: "manual",
        signal: ac.signal,
        headers: { "User-Agent": "PhishingForensicsDesk/1.0 (+security-analysis; no-contact)", "Accept": "*/*" },
      });
      clearTimeout(t);
      resp.body?.cancel().catch(() => {}); // only the headers matter
      const loc = resp.headers.get("location");
      chain.push({ url, status: resp.status, location: loc || "" });
      if (resp.status >= 300 && resp.status < 400 && loc) {
        try { url = new URL(loc, url).toString(); } catch { return { chain, finalUrl: url, finalHost: host, hops: chain.length, error: "bad redirect target" }; }
        continue;
      }
      return { chain, finalUrl: url, finalHost: hostOf(url), hops: chain.length };
    } catch (e) {
      clearTimeout(t);
      const msg = e.name === "AbortError" ? "timeout (4s)" : (e.cause?.code || e.message || "fetch error");
      chain.push({ url, status: 0, location: "", error: msg });
      return { chain, finalUrl: url, finalHost: host, hops: chain.length, error: msg };
    }
  }
  return { chain, finalUrl: url, finalHost: hostOf(url), hops: chain.length, error: `stopped at ${MAX_HOPS} hops` };
}

/** RDAP domain lookup via rdap.org. Returns { created, ageDays, registrar, error }. */
export async function rdapLookup(domain) {
  domain = (domain || "").toLowerCase();
  if (!domain || isReservedHost(domain) || net.isIP(domain)) {
    return { domain, skipped: true, error: "reserved/IP domain not looked up" };
  }
  const ac = new AbortController();
  const t = setTimeout(() => ac.abort(), FETCH_TIMEOUT_MS);
  try {
    const resp = await fetch(`https://rdap.org/domain/${encodeURIComponent(domain)}`, {
      signal: ac.signal,
      redirect: "follow",
      headers: { "Accept": "application/rdap+json, application/json", "User-Agent": "PhishingForensicsDesk/1.0" },
    });
    clearTimeout(t);
    if (!resp.ok) return { domain, error: `RDAP ${resp.status}` };
    const data = await resp.json();
    const events = data.events || [];
    const reg = events.find((e) => /registration/i.test(e.eventAction || ""));
    const created = reg?.eventDate || null;
    let ageDays = null;
    if (created) ageDays = Math.floor((Date.now() - new Date(created).getTime()) / 86400000);
    const registrar =
      (data.entities || [])
        .find((e) => (e.roles || []).includes("registrar"))
        ?.vcardArray?.[1]?.find((v) => v[0] === "fn")?.[3] || "";
    return { domain, created, ageDays, registrar };
  } catch (e) {
    clearTimeout(t);
    return { domain, error: e.name === "AbortError" ? "timeout (4s)" : (e.cause?.code || e.message) };
  }
}

/**
 * Enrich a set of links: redirect chains for each unique URL and RDAP for each
 * unique registrable domain. Bounded concurrency, all best-effort.
 */
export async function enrichLinks(links, { doRedirects = true, doRdap = true } = {}) {
  const redirects = {};
  const rdap = {};

  const urls = [...new Set(links.map((l) => l.url))];
  const domains = [...new Set(links.map((l) => l.registrable).filter(Boolean))];

  async function pool(items, fn, limit = 4) {
    const results = [];
    let idx = 0;
    const workers = Array.from({ length: Math.min(limit, items.length || 1) }, async () => {
      while (idx < items.length) {
        const my = idx++;
        results[my] = await fn(items[my]);
      }
    });
    await Promise.all(workers);
    return results;
  }

  if (doRedirects) {
    await pool(urls, async (u) => { redirects[u] = await followRedirects(u); });
  }
  if (doRdap) {
    await pool(domains, async (d) => { rdap[d] = await rdapLookup(d); });
  }
  return { redirects, rdap };
}
