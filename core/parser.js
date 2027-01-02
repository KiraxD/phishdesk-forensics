// lib/parser.js
// Raw-email parser. Produces a structured representation where every parsed
// header remembers the exact raw line number(s) it came from, so findings can
// cite the precise source line. No network, no dependencies.

import { readBody, decodeWords } from "./mime.js";
import { strip, hiddenInWords } from "./disguise.js";

/**
 * Normalise line endings and split a raw message into an array of lines.
 * Returns { lines } where lines is 0-indexed but we expose 1-based numbers.
 */
function splitLines(raw) {
  return raw.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
}

/**
 * Parse the header block, honouring RFC 5322 folding (continuation lines begin
 * with a space or tab). Returns an array of header objects:
 *   { name, rawName, value, line, endLine, rawLines: [{n, text}] }
 * `line` is the 1-based line where the header starts.
 */
function parseHeaderBlock(lines, headerEndIndex) {
  const headers = [];
  let current = null;

  for (let i = 0; i < headerEndIndex; i++) {
    const text = lines[i];
    const lineNo = i + 1;

    if (/^[ \t]/.test(text) && current) {
      // Folded continuation of the previous header.
      current.value += " " + text.replace(/^[ \t]+/, "");
      current.rawLines.push({ n: lineNo, text });
      current.endLine = lineNo;
      continue;
    }

    const m = text.match(/^([^:\s]+)\s*:\s?(.*)$/);
    if (m) {
      if (current) headers.push(current);
      current = {
        name: m[1].toLowerCase(),
        rawName: m[1],
        value: m[2],
        line: lineNo,
        endLine: lineNo,
        rawLines: [{ n: lineNo, text }],
      };
    } else if (current) {
      // Garbage line folded into current header (defensive).
      current.value += " " + text.trim();
      current.rawLines.push({ n: lineNo, text });
      current.endLine = lineNo;
    }
    // A line before any header with no colon is ignored.
  }
  if (current) headers.push(current);
  return headers;
}

/** Find the index of the blank line separating headers from body. */
function findHeaderEnd(lines) {
  for (let i = 0; i < lines.length; i++) {
    if (lines[i] === "") return i;
  }
  return lines.length; // whole thing is headers (headers-only paste)
}

/** Extract an email address and display name from a header value. */
export function parseAddress(value) {
  if (!value) return { display: "", address: "", domain: "" };
  value = value.trim();
  // "Display Name" <addr@dom> OR Display Name <addr@dom> OR addr@dom
  let display = "";
  let address = "";

  const angle = value.match(/<([^>]*)>/);
  if (angle) {
    address = angle[1].trim();
    display = value.slice(0, angle.index).trim().replace(/^"(.*)"$/, "$1").trim();
  } else {
    const bare = value.match(/[^\s<>,;]+@[^\s<>,;]+/);
    address = bare ? bare[0] : "";
    // sometimes "name addr" with no brackets
    display = value.replace(address, "").trim().replace(/^"(.*)"$/, "$1").trim();
  }
  address = address.replace(/^mailto:/i, "").trim();
  const at = address.lastIndexOf("@");
  const domain = at >= 0 ? address.slice(at + 1).toLowerCase().replace(/[>.]+$/, "") : "";
  return { display, address, domain };
}

/** Parse all addresses in a header value (To/Cc can have several). */
export function parseAddressList(value) {
  if (!value) return [];
  // naive split on commas not inside quotes/brackets
  const parts = [];
  let depth = 0, quote = false, buf = "";
  for (const ch of value) {
    if (ch === '"') quote = !quote;
    if (ch === "<") depth++;
    if (ch === ">") depth = Math.max(0, depth - 1);
    if (ch === "," && !quote && depth === 0) {
      parts.push(buf);
      buf = "";
    } else buf += ch;
  }
  if (buf.trim()) parts.push(buf);
  return parts.map(parseAddress).filter((a) => a.address);
}

/**
 * Parse an Authentication-Results header value into method results.
 * Handles e.g.:
 *   mx.example.com; spf=pass smtp.mailfrom=a.com; dkim=fail header.d=b.com; dmarc=none header.from=c.com
 */
export function parseAuthResults(value) {
  const results = [];
  // Split on ; but the first chunk is the authserv-id.
  const chunks = value.split(";").map((c) => c.trim()).filter(Boolean);
  for (const chunk of chunks) {
    const m = chunk.match(/^(spf|dkim|dmarc|arc|iprev)\s*=\s*([a-z]+)/i);
    if (!m) continue;
    const method = m[1].toLowerCase();
    const outcome = m[2].toLowerCase();
    // collect properties like header.d=, smtp.mailfrom=, header.from=
    const props = {};
    const propRe = /([a-z.]+)\s*=\s*("[^"]*"|[^\s;]+)/gi;
    let pm;
    // skip the leading "method=outcome" by starting after it
    const rest = chunk.slice(m[0].length);
    while ((pm = propRe.exec(rest))) {
      props[pm[1].toLowerCase()] = pm[2].replace(/^"(.*)"$/, "$1");
    }
    let domain =
      props["header.d"] ||
      props["smtp.mailfrom"] ||
      props["header.from"] ||
      props["header.i"] ||
      "";
    if (domain.includes("@")) domain = domain.split("@").pop();
    results.push({ method, outcome, domain: (domain || "").toLowerCase(), props });
  }
  return results;
}

/** Parse a Received-SPF header: "pass (domain of x designates ...) client-ip=..." */
export function parseReceivedSpf(value) {
  const m = value.match(/^\s*([a-z]+)/i);
  const outcome = m ? m[1].toLowerCase() : "unknown";
  const ipm = value.match(/client-ip=([0-9a-f.:]+)/i);
  const domm = value.match(/(?:domain of|envelope-from=|smtp\.mailfrom=)\s*([^\s;()]+)/i);
  let domain = domm ? domm[1] : "";
  if (domain.includes("@")) domain = domain.split("@").pop();
  return { outcome, ip: ipm ? ipm[1] : "", domain: domain.toLowerCase().replace(/[>.]+$/, "") };
}

/**
 * Parse a single Received header to extract the hops: from/by/with/date.
 */
export function parseReceived(value) {
  const from = value.match(/\bfrom\s+([^\s;]+)(?:\s+\(([^)]*)\))?/i);
  const by = value.match(/\bby\s+([^\s;]+)/i);
  const withP = value.match(/\bwith\s+([^\s;]+)/i);
  const ip = value.match(/[([]((?:\d{1,3}\.){3}\d{1,3}|[0-9a-f:]{3,})[)\]]/i);
  const dateM = value.match(/;\s*(.+)$/);
  return {
    from: from ? from[1] : "",
    fromInfo: from && from[2] ? from[2] : "",
    by: by ? by[1] : "",
    with: withP ? withP[1] : "",
    ip: ip ? ip[1] : "",
    date: dateM ? dateM[1].trim() : "",
  };
}

/** Decode MIME encoded-words in Subject/From/filenames, in their own charset. */
export function decodeEncodedWords(str) {
  return decodeWords(str);
}

/**
 * Main entry: parse a raw email into a structured object.
 */
/**
 * True when the text starts with something that looks like RFC 5322 headers:
 * two or more `Name: value` fields at the top, before any blank line.
 *
 * Folded lines belong to the field above them. Real mail nearly always starts
 * with a folded Received or Authentication-Results header, so treating a fold as
 * "not a header" would throw away every header the message has.
 */
function looksLikeHeaders(lines) {
  let seen = 0;
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (!line.trim()) break;
    if (/^[ \t]/.test(line) && seen) continue;
    if (i === 0 && /^>?From \S+/.test(line)) continue; // mbox separator
    if (/^[A-Za-z][A-Za-z0-9_-]{1,60}:(?:\s|$)/.test(line)) seen += 1;
    else return false;
    if (seen >= 2) return true;
  }
  return false;
}

export function parseEmail(raw) {
  raw = String(raw || "").replace(/^\ufeff?\s*\n/, "");
  const lines = splitLines(raw);

  // A message forwarded from a phone, a shared text or a pasted scam body often
  // has no headers at all. Give it minimal ones so the content checks run on the
  // whole text, instead of reading the first line as a header and finding an
  // empty message that looks clean.
  if (lines.length && !looksLikeHeaders(lines)) {
    const text = lines.join("\n").trim();
    if (text) {
      const parsed = parseEmail(`From: (unknown sender)\nSubject: (message)\n\n${text}`);
      parsed.bodyOnly = true;
      return parsed;
    }
  }

  const headerEnd = findHeaderEnd(lines);
  const headers = parseHeaderBlock(lines, headerEnd);
  const rawBody = lines.slice(headerEnd + 1).join("\n");

  // index by name (keep arrays; several Received etc.)
  const byName = {};
  for (const h of headers) {
    (byName[h.name] ||= []).push(h);
  }
  const first = (name) => (byName[name] ? byName[name][0] : null);
  const all = (name) => byName[name] || [];

  const content = readBody(
    {
      "content-type": first("content-type")?.value || "",
      "content-transfer-encoding": first("content-transfer-encoding")?.value || "",
    },
    rawBody
  );
  const body = content.body;

  const fromH = first("from");
  const replyToH = first("reply-to");
  const returnPathH = first("return-path");
  const toH = first("to");
  const subjectH = first("subject");
  const dateH = first("date");
  const msgIdH = first("message-id");

  const from = fromH ? { ...parseAddress(fromH.value), display: strip(decodeEncodedWords(parseAddress(fromH.value).display)), header: fromH } : null;
  const replyTo = replyToH ? { ...parseAddress(replyToH.value), header: replyToH } : null;
  const returnPath = returnPathH ? { ...parseAddress(returnPathH.value), header: returnPathH } : null;

  const received = all("received").map((h) => ({ ...parseReceived(h.value), header: h }));

  // The topmost Authentication-Results was written by the server that received
  // the message. Anything below it from another server came with the message, and
  // a sender can type "dmarc=pass" there, so only the receiver's own are read.
  const serverOf = (v) => {
    const id = v.split(";")[0].trim().split(/\s+/)[0].toLowerCase();
    return id.includes("=") ? "" : id;
  };
  const allAuth = all("authentication-results");
  const receiver = allAuth.length ? serverOf(allAuth[0].value) : "";
  const authResultsHeaders = allAuth
    .filter((h, i) => i === 0 || (receiver && serverOf(h.value) === receiver))
    .map((h) => ({ results: parseAuthResults(h.value), header: h }));
  const receivedSpf = all("received-spf").map((h) => ({ ...parseReceivedSpf(h.value), header: h }));
  const dkimSignatures = all("dkim-signature").map((h) => {
    const dm = h.value.match(/\bd=([^;\s]+)/i);
    const sm = h.value.match(/\bs=([^;\s]+)/i);
    return { domain: dm ? dm[1].toLowerCase() : "", selector: sm ? sm[1] : "", header: h };
  });

  return {
    raw,
    rawLines: lines,
    headerEnd,
    headers,
    byName,
    body,
    rawBody,
    from,
    replyTo,
    returnPath,
    to: toH ? parseAddressList(toH.value) : [],
    toHeader: toH,
    subject: subjectH ? strip(decodeEncodedWords(subjectH.value)) : "",
    disguised: {
      name: fromH ? hiddenInWords(decodeEncodedWords(parseAddress(fromH.value).display)) : 0,
      subject: subjectH ? hiddenInWords(decodeEncodedWords(subjectH.value)) : 0,
    },
    subjectHeader: subjectH,
    date: dateH ? dateH.value : "",
    dateHeader: dateH,
    messageId: msgIdH ? msgIdH.value : "",
    messageIdHeader: msgIdH,
    received,
    authResultsHeaders,
    receivedSpf,
    dkimSignatures,
    helpers: { first, all },
  };
}
