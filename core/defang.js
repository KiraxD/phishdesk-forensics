// lib/defang.js
// Make a URL or host safe to paste into a ticket, a chat or a report: the link
// stops being clickable and stops being auto-fetched by a chat client, while
// staying readable.
//
//   https://paypa1-secure.example/login?x=1
//   hxxps://paypa1-secure[.]example/login?x=1
//
// Also produces a short form (host only) for indicator tables.

/**
 * Defang a full URL. Scheme is neutralised (http→hxxp, https→hxxps) and every
 * dot in the authority is bracketed. Dots in the path/query are left alone so
 * the URL stays readable.
 * @param {string} url
 * @returns {string}
 */
export function defang(url) {
  const raw = String(url || "");
  if (!raw) return "";
  let out = raw.replace(/^https:\/\//i, "hxxps://").replace(/^http:\/\//i, "hxxp://");
  // Split authority from the rest and only bracket dots inside the authority.
  const m = out.match(/^([a-z]+:\/\/)?([^/?#]*)([\s\S]*)$/i);
  if (!m) return out.replace(/\./g, "[.]");
  const scheme = m[1] || "";
  const authority = (m[2] || "").replace(/\./g, "[.]");
  const rest = m[3] || "";
  return scheme + authority + rest;
}

/**
 * Defang a bare host or domain.
 * @param {string} host
 * @returns {string}
 */
export function defangHost(host) {
  return String(host || "").replace(/\./g, "[.]");
}

/** Undo a defang, so pasted indicators can be re-analysed. */
export function refang(value) {
  return String(value || "")
    .replace(/\[\.\]/g, ".")
    .replace(/\(\.\)/g, ".")
    .replace(/^hxxps:\/\//i, "https://")
    .replace(/^hxxp:\/\//i, "http://");
}
