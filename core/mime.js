// core/mime.js
// Turn the body of a raw message into what a reader would actually see.
//
// Real mail is almost never plain text after the headers: it is a tree of MIME
// parts, and the readable ones are quoted-printable or base64. Every rule in
// this engine reads words and links, so without this step a base64 body looks
// empty and a quoted-printable link ends in the middle.
//
// No dependencies and no Node builtins: this runs in the page, in the extension
// worker and in the Android WebView.

const MAX_DEPTH = 8;
const MAX_PARTS = 200;

/** base64 text to bytes, ignoring anything that is not base64. */
export function base64ToBytes(text) {
  const clean = String(text || "").replace(/[^A-Za-z0-9+/]/g, "");
  const usable = clean.length % 4 === 1 ? clean.slice(0, -1) : clean;
  const bin = atob(usable + "===".slice((usable.length + 3) % 4));
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

/** Bytes to text in the declared charset, falling back instead of throwing. */
export function decodeCharset(bytes, charset) {
  const wanted = String(charset || "utf-8").trim().toLowerCase();
  for (const label of [wanted, "utf-8"]) {
    try {
      return new TextDecoder(label).decode(bytes);
    } catch { /* unknown label: try the next one */ }
  }
  return "";
}

/** Quoted-printable to bytes. Characters that were already decoded are kept. */
export function quotedPrintableToBytes(text) {
  const joined = String(text || "").replace(/=[ \t]*\n/g, "");
  const src = new TextEncoder().encode(joined);
  const out = new Uint8Array(src.length);
  const hex = (c) => (c >= 48 && c <= 57 ? c - 48 : c >= 65 && c <= 70 ? c - 55 : c >= 97 && c <= 102 ? c - 87 : -1);
  let n = 0;
  for (let i = 0; i < src.length; i++) {
    if (src[i] === 61 && i + 2 < src.length) {
      const hi = hex(src[i + 1]);
      const lo = hex(src[i + 2]);
      if (hi >= 0 && lo >= 0) {
        out[n++] = hi * 16 + lo;
        i += 2;
        continue;
      }
    }
    out[n++] = src[i];
  }
  return out.slice(0, n);
}

/** RFC 2047 encoded words ("=?UTF-8?Q?...?=") to text, in their own charset. */
export function decodeWords(str) {
  if (!str) return str;
  return String(str)
    .replace(/(\?=)\s+(?==\?[^?]+\?[bq]\?)/gi, "$1") // whitespace between words is not content
    .replace(/=\?([^?*]+)(?:\*[^?]*)?\?([bq])\?([^?]*)\?=/gi, (whole, charset, enc, text) => {
      try {
        const bytes = enc.toLowerCase() === "b" ? base64ToBytes(text) : quotedPrintableToBytes(text.replace(/_/g, " "));
        return decodeCharset(bytes, charset);
      } catch {
        return whole;
      }
    });
}

function param(value, name) {
  const m = String(value || "").match(new RegExp(`\\b${name}\\s*=\\s*(?:"([^"]*)"|([^\\s;]+))`, "i"));
  return m ? m[1] ?? m[2] : "";
}

/** Split part text into a header map and the rest. */
function splitPart(text) {
  const src = text.replace(/^\n/, "");
  const noHeaders = text.startsWith("\n") || !/^[\w-]+:/.test(src);
  if (noHeaders) return { headers: {}, body: src };
  const end = src.indexOf("\n\n");
  const head = end < 0 ? src : src.slice(0, end);
  const headers = {};
  for (const line of head.replace(/\n[ \t]+/g, " ").split("\n")) {
    const m = line.match(/^([\w-]+)\s*:\s*(.*)$/);
    if (m && !(m[1].toLowerCase() in headers)) headers[m[1].toLowerCase()] = m[2];
  }
  return { headers, body: end < 0 ? "" : src.slice(end + 2) };
}

function decodeBytes(body, cte) {
  const enc = String(cte || "").trim().toLowerCase();
  if (enc.startsWith("base64")) return base64ToBytes(body);
  if (enc.startsWith("quoted-printable")) return quotedPrintableToBytes(body);
  return null; // 7bit / 8bit / binary: already text
}

function decodeText(body, headers) {
  try {
    const bytes = decodeBytes(body, headers["content-transfer-encoding"]);
    return bytes ? decodeCharset(bytes, param(headers["content-type"], "charset")) : body;
  } catch {
    return body;
  }
}

function walk(headers, body, visit, depth, budget) {
  if (depth > MAX_DEPTH || budget.left-- <= 0) return;
  const type = (headers["content-type"] || "text/plain").split(";")[0].trim().toLowerCase();
  const boundary = param(headers["content-type"], "boundary");
  if (type.startsWith("multipart/") && boundary) {
    const marker = `\n--${boundary}`;
    const chunks = `\n${body}`.split(marker);
    for (const chunk of chunks.slice(1)) {
      if (chunk.startsWith("--")) break; // closing marker
      const part = splitPart(chunk.replace(/^[ \t]*\n/, ""));
      walk(part.headers, part.body, visit, depth + 1, budget);
    }
    return;
  }
  if (type === "message/rfc822") {
    const inner = splitPart(body);
    walk(inner.headers, inner.body, visit, depth + 1, budget);
    return;
  }
  visit(type, headers, body);
}

/**
 * Read a message body.
 * @param {object} headers lower-case name to value, for the top-level message
 * @param {string} body raw body, LF line endings
 * @returns {{body:string, text:string, html:string, decoded:boolean}}
 *          body is what the rules should read: the HTML when there is some,
 *          otherwise the plain text.
 */
export function readBody(headers, body) {
  const texts = [];
  const htmls = [];
  walk(headers, body, (type, h, raw) => {
    if (/attachment/i.test(h["content-disposition"] || "")) return;
    if (type === "text/html") htmls.push(decodeText(raw, h));
    else if (type === "text/plain") texts.push(decodeText(raw, h));
  }, 0, { left: MAX_PARTS });

  const text = texts.join("\n");
  const html = htmls.join("\n");
  if (!text && !html) {
    // Malformed or image-only. If nothing could be read, show the raw body to the
    // rules rather than reporting on an empty message.
    const multipart = /^multipart\//i.test(headers["content-type"] || "");
    return { body: multipart ? "" : body, text: "", html: "", decoded: false };
  }
  // An HTML part that only carries an image says nothing; keep the words.
  const thin = html && htmlToText(html).length < 40;
  return { body: html ? (thin && text ? `${html}\n${text}` : html) : text, text, html, decoded: true };
}

/** Images inside a message, as bytes. Used to read QR codes; never stored. */
export function extractImages(headers, body, { max = 6, maxBytes = 3_000_000 } = {}) {
  const out = [];
  walk(headers, body, (type, h, raw) => {
    if (!type.startsWith("image/") || out.length >= max || raw.length > maxBytes * 1.4) return;
    try {
      const bytes = decodeBytes(raw, h["content-transfer-encoding"]);
      if (bytes) out.push({ type, name: decodeWords(param(h["content-type"], "name") || param(h["content-disposition"], "filename")), bytes });
    } catch { /* an unreadable image is simply not checked */ }
  }, 0, { left: MAX_PARTS });
  return out;
}

const NAMED = { nbsp: " ", amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", zwnj: "", zwj: "", shy: "", rsquo: "'", lsquo: "'", ldquo: '"', rdquo: '"', ndash: "-", mdash: "-", copy: "(c)", reg: "(r)", hellip: "..." };

export function decodeEntities(s) {
  return String(s || "").replace(/&(?:#(\d{1,7})|#x([0-9a-f]{1,6})|([a-z]{2,8}));?/gi, (whole, dec, hex, name) => {
    if (name) return NAMED[name.toLowerCase()] ?? whole;
    const code = dec ? Number(dec) : parseInt(hex, 16);
    try { return code ? String.fromCodePoint(code) : ""; } catch { return ""; }
  });
}

export function looksHtml(s) {
  return /<(?:!doctype|html|head|body|a|div|table|tr|td|p|br|span|img|form|input|font|center|style|b|strong|h[1-6]|ul|li)\b[^<>]*>/i.test(String(s || ""));
}

/** Remove <tag ...>...</tag> blocks without backtracking over the document. */
function dropBlocks(html, tag) {
  const lower = html.toLowerCase();
  const open = `<${tag}`;
  const close = `</${tag}`;
  let out = "";
  let at = 0;
  for (;;) {
    const s = lower.indexOf(open, at);
    if (s < 0) return out + html.slice(at);
    const e = lower.indexOf(close, s);
    if (e < 0) return out + html.slice(at);
    out += html.slice(at, s) + " ";
    const gt = html.indexOf(">", e);
    at = gt < 0 ? html.length : gt + 1;
  }
}

/**
 * The words of a body. Paragraph breaks survive as a blank line, because "never
 * share your OTP" has to be read as one sentence and not run into the next.
 */
export function htmlToText(body) {
  let s = String(body || "");
  if (looksHtml(s)) {
    for (const tag of ["style", "script", "title"]) s = dropBlocks(s, tag);
    s = s
      .replace(/<!--[^>]*-->/g, " ")
      .replace(/<\/?(?:p|div|td|tr|table|li|ul|h[1-6]|br)\b[^<>]*>/gi, "\u0001")
      .replace(/<[^<>]+>/g, " ");
  }
  return decodeEntities(s)
    .replace(/\r/g, "")
    .replace(/\n[ \t]*\n/g, "\u0001")
    .replace(/[^\S\u0001]+/g, " ")
    .replace(/ ?(?:\u0001 ?)+/g, "\n\n")
    .trim();
}
