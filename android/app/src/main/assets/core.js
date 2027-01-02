var PhishDeskCore = (() => {
  var __defProp = Object.defineProperty;
  var __getOwnPropDesc = Object.getOwnPropertyDescriptor;
  var __getOwnPropNames = Object.getOwnPropertyNames;
  var __hasOwnProp = Object.prototype.hasOwnProperty;
  var __export = (target, all) => {
    for (var name in all)
      __defProp(target, name, { get: all[name], enumerable: true });
  };
  var __copyProps = (to, from, except, desc) => {
    if (from && typeof from === "object" || typeof from === "function") {
      for (let key of __getOwnPropNames(from))
        if (!__hasOwnProp.call(to, key) && key !== except)
          __defProp(to, key, { get: () => from[key], enumerable: !(desc = __getOwnPropDesc(from, key)) || desc.enumerable });
    }
    return to;
  };
  var __toCommonJS = (mod) => __copyProps(__defProp({}, "__esModule", { value: true }), mod);

  // core/index.js
  var core_exports = {};
  __export(core_exports, {
    BRANDS: () => BRANDS,
    FREE_MAIL: () => FREE_MAIL,
    KNOWN_BAD: () => KNOWN_BAD,
    RISKY_TLDS: () => RISKY_TLDS,
    SAMPLES: () => SAMPLES,
    analyze: () => analyze,
    analyzeContent: () => analyzeContent,
    analyzeTransport: () => analyzeTransport,
    brandForHost: () => brandForHost,
    brandsInText: () => brandsInText,
    buildAuthSummary: () => buildAuthSummary,
    buildComplaint: () => buildComplaint,
    buildIOCs: () => buildIOCs,
    buildSummary: () => buildSummary,
    checkUtr: () => checkUtr,
    classifyHost: () => classifyHost,
    classifyIp: () => classifyIp,
    defang: () => defang,
    defangHost: () => defangHost,
    detectHomoglyph: () => detectHomoglyph,
    detectScams: () => detectScams,
    evaluateHistory: () => evaluateHistory,
    extractAttachments: () => extractAttachments,
    extractImages: () => extractImages,
    extractLinks: () => extractLinks,
    factsFromReport: () => factsFromReport,
    findPrior: () => findPrior,
    freeMailProvider: () => freeMailProvider,
    getSample: () => getSample,
    hostShape: () => hostShape,
    htmlToText: () => htmlToText,
    iocsToCsv: () => iocsToCsv,
    isBrandDomain: () => isBrandDomain,
    isFreeMail: () => isFreeMail,
    isRiskyTld: () => isRiskyTld,
    matchKnownBad: () => matchKnownBad,
    mergeLists: () => mergeLists,
    narrate: () => narrate,
    newRecord: () => newRecord,
    parseEmail: () => parseEmail,
    punycodeToUnicode: () => punycodeToUnicode,
    readQr: () => readQr,
    receivedTime: () => receivedTime,
    refang: () => refang,
    registrableDomain: () => registrableDomain,
    senderKey: () => senderKey,
    tldOf: () => tldOf,
    updateRecord: () => updateRecord
  });

  // core/mime.js
  var MAX_DEPTH = 8;
  var MAX_PARTS = 200;
  function base64ToBytes(text) {
    const clean = String(text || "").replace(/[^A-Za-z0-9+/]/g, "");
    const usable = clean.length % 4 === 1 ? clean.slice(0, -1) : clean;
    const bin = atob(usable + "===".slice((usable.length + 3) % 4));
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
    return out;
  }
  function decodeCharset(bytes, charset) {
    const wanted = String(charset || "utf-8").trim().toLowerCase();
    for (const label of [wanted, "utf-8"]) {
      try {
        return new TextDecoder(label).decode(bytes);
      } catch {
      }
    }
    return "";
  }
  function quotedPrintableToBytes(text) {
    const joined = String(text || "").replace(/=[ \t]*\n/g, "");
    const src = new TextEncoder().encode(joined);
    const out = new Uint8Array(src.length);
    const hex = (c) => c >= 48 && c <= 57 ? c - 48 : c >= 65 && c <= 70 ? c - 55 : c >= 97 && c <= 102 ? c - 87 : -1;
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
  function decodeWords(str) {
    if (!str) return str;
    return String(str).replace(/(\?=)\s+(?==\?[^?]+\?[bq]\?)/gi, "$1").replace(/=\?([^?*]+)(?:\*[^?]*)?\?([bq])\?([^?]*)\?=/gi, (whole, charset, enc, text) => {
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
  function splitPart(text) {
    const src = text.replace(/^\n/, "");
    const noHeaders = text.startsWith("\n") || !/^[\w-]+:/.test(src);
    if (noHeaders) return { headers: {}, body: src };
    const end = src.indexOf("\n\n");
    const head = end < 0 ? src : src.slice(0, end);
    const headers = {};
    for (const line2 of head.replace(/\n[ \t]+/g, " ").split("\n")) {
      const m = line2.match(/^([\w-]+)\s*:\s*(.*)$/);
      if (m && !(m[1].toLowerCase() in headers)) headers[m[1].toLowerCase()] = m[2];
    }
    return { headers, body: end < 0 ? "" : src.slice(end + 2) };
  }
  function decodeBytes(body, cte) {
    const enc = String(cte || "").trim().toLowerCase();
    if (enc.startsWith("base64")) return base64ToBytes(body);
    if (enc.startsWith("quoted-printable")) return quotedPrintableToBytes(body);
    return null;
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
      const marker = `
--${boundary}`;
      const chunks = `
${body}`.split(marker);
      for (const chunk of chunks.slice(1)) {
        if (chunk.startsWith("--")) break;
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
  function readBody(headers, body) {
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
      const multipart = /^multipart\//i.test(headers["content-type"] || "");
      return { body: multipart ? "" : body, text: "", html: "", decoded: false };
    }
    const thin = html && htmlToText(html).length < 40;
    return { body: html ? thin && text ? `${html}
${text}` : html : text, text, html, decoded: true };
  }
  function extractImages(headers, body, { max = 6, maxBytes = 3e6 } = {}) {
    const out = [];
    walk(headers, body, (type, h, raw) => {
      if (!type.startsWith("image/") || out.length >= max || raw.length > maxBytes * 1.4) return;
      try {
        const bytes = decodeBytes(raw, h["content-transfer-encoding"]);
        if (bytes) out.push({ type, name: decodeWords(param(h["content-type"], "name") || param(h["content-disposition"], "filename")), bytes });
      } catch {
      }
    }, 0, { left: MAX_PARTS });
    return out;
  }
  var NAMED = { nbsp: " ", amp: "&", lt: "<", gt: ">", quot: '"', apos: "'", zwnj: "", zwj: "", shy: "", rsquo: "'", lsquo: "'", ldquo: '"', rdquo: '"', ndash: "-", mdash: "-", copy: "(c)", reg: "(r)", hellip: "..." };
  function decodeEntities(s) {
    return String(s || "").replace(/&(?:#(\d{1,7})|#x([0-9a-f]{1,6})|([a-z]{2,8}));?/gi, (whole, dec, hex, name) => {
      if (name) return NAMED[name.toLowerCase()] ?? whole;
      const code = dec ? Number(dec) : parseInt(hex, 16);
      try {
        return code ? String.fromCodePoint(code) : "";
      } catch {
        return "";
      }
    });
  }
  function looksHtml(s) {
    return /<(?:!doctype|html|head|body|a|div|table|tr|td|p|br|span|img|form|input|font|center|style|b|strong|h[1-6]|ul|li)\b[^<>]*>/i.test(String(s || ""));
  }
  function dropBlocks(html, tag) {
    const lower = html.toLowerCase();
    const open = `<${tag}`;
    const close = `</${tag}`;
    let out = "";
    let at = 0;
    for (; ; ) {
      const s = lower.indexOf(open, at);
      if (s < 0) return out + html.slice(at);
      const e = lower.indexOf(close, s);
      if (e < 0) return out + html.slice(at);
      out += html.slice(at, s) + " ";
      const gt = html.indexOf(">", e);
      at = gt < 0 ? html.length : gt + 1;
    }
  }
  function htmlToText(body) {
    let s = String(body || "");
    if (looksHtml(s)) {
      for (const tag of ["style", "script", "title"]) s = dropBlocks(s, tag);
      s = s.replace(/<!--[^>]*-->/g, " ").replace(/<\/?(?:p|div|td|tr|table|li|ul|h[1-6]|br)\b[^<>]*>/gi, "").replace(/<[^<>]+>/g, " ");
    }
    return decodeEntities(s).replace(/\r/g, "").replace(/\n[ \t]*\n/g, "").replace(/[^\S\u0001]+/g, " ").replace(/ ?(?:\u0001 ?)+/g, "\n\n").trim();
  }

  // core/homoglyph.js
  var BASIC = 36;
  var TMIN = 1;
  var TMAX = 26;
  var SKEW = 38;
  var DAMP = 700;
  var INITIAL_BIAS = 72;
  var INITIAL_N = 128;
  var DELIMITER = "-";
  function adapt(delta, numPoints, firstTime) {
    let d = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
    d += Math.floor(d / numPoints);
    let k = 0;
    while (d > (BASIC - TMIN) * TMAX >> 1) {
      d = Math.floor(d / (BASIC - TMIN));
      k += BASIC;
    }
    return Math.floor(k + (BASIC - TMIN + 1) * d / (d + SKEW));
  }
  function basicToDigit(code) {
    if (code >= 48 && code <= 57) return code - 22;
    if (code >= 65 && code <= 90) return code - 65;
    if (code >= 97 && code <= 122) return code - 97;
    return BASIC;
  }
  function decodeLabel(input) {
    const output = [];
    let basic = input.lastIndexOf(DELIMITER);
    if (basic < 0) basic = 0;
    for (let j = 0; j < basic; j++) {
      if (input.charCodeAt(j) >= 128) return input;
      output.push(input.charCodeAt(j));
    }
    let idx = basic > 0 ? basic + 1 : 0;
    let n = INITIAL_N;
    let bias = INITIAL_BIAS;
    let i = 0;
    while (idx < input.length) {
      const oldi = i;
      let w = 1;
      for (let k = BASIC; ; k += BASIC) {
        if (idx >= input.length) return input;
        const digit = basicToDigit(input.charCodeAt(idx++));
        if (digit >= BASIC) return input;
        i += digit * w;
        const t = k <= bias ? TMIN : k >= bias + TMAX ? TMAX : k - bias;
        if (digit < t) break;
        w *= BASIC - t;
      }
      const out = output.length + 1;
      bias = adapt(i - oldi, out, oldi === 0);
      n += Math.floor(i / out);
      i %= out;
      output.splice(i++, 0, n);
    }
    try {
      return String.fromCodePoint(...output);
    } catch {
      return input;
    }
  }
  function punycodeToUnicode(host) {
    return String(host || "").split(".").map((label) => {
      const lower = label.toLowerCase();
      if (!lower.startsWith("xn--")) return label;
      return decodeLabel(lower.slice(4));
    }).join(".");
  }
  var HOMOGLYPHS = {
    // Armenian, and the rarer Cyrillic letters
    "\u0578": "n",
    "\u057D": "u",
    "\u0585": "o",
    "\u0570": "h",
    "\u0581": "g",
    "\u0566": "q",
    "\u04CF": "l",
    "\u051B": "q",
    "\u051D": "w",
    "\u0461": "w",
    "\u04AF": "y",
    "\u0442": "t",
    // Cyrillic
    "\u0430": "a",
    "\u0435": "e",
    "\u043E": "o",
    "\u0440": "p",
    "\u0441": "c",
    "\u0443": "y",
    "\u0445": "x",
    "\u0455": "s",
    "\u0456": "i",
    "\u0458": "j",
    "\u04BB": "h",
    "\u0501": "d",
    "\u0261": "g",
    "\u043A": "k",
    "\u043C": "m",
    "\u043D": "h",
    "\u0442": "t",
    "\u0432": "b",
    "\u0433": "r",
    "\u0457": "i",
    // Greek
    "\u03B1": "a",
    "\u03BF": "o",
    "\u03B9": "i",
    "\u03BA": "k",
    "\u03BD": "v",
    "\u03C1": "p",
    "\u03C4": "t",
    "\u03C5": "u",
    "\u03B5": "e",
    "\u03C7": "x",
    "\u03B7": "n",
    "\u03B3": "y",
    "\u03C3": "o",
    "\u03B2": "b",
    "\u03BC": "u",
    // Latin extensions and common confusables
    "\u0131": "i",
    "\xED": "i",
    "\xE9": "e",
    "\xE8": "e",
    "\xEA": "e",
    "\xE0": "a",
    "\xE1": "a",
    "\xF6": "o",
    "\xF8": "o",
    "\u0161": "s",
    "\u017E": "z",
    "\u0107": "c",
    "\xFC": "u"
  };
  function skeleton(input) {
    const mapped = Array.from(String(input || "").toLowerCase()).map((ch) => HOMOGLYPHS[ch] || ch).join("");
    return mapped.replace(/rn/g, "m").replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/4/g, "a").replace(/5/g, "s").replace(/7/g, "t").replace(/[^a-z]/g, "");
  }
  function detectHomoglyph(host, brands) {
    const h = String(host || "").toLowerCase();
    if (!h) return null;
    const shown = punycodeToUnicode(h);
    const nonAscii = /[^\u0000-\u00ff]/.test(shown);
    if (!nonAscii) return null;
    const tokens = shown.split(".").flatMap((label) => label.split("-")).filter(Boolean);
    for (const b of brands) {
      const brandSkeleton = skeleton(b.brand);
      if (!brandSkeleton) continue;
      for (const token of tokens) {
        if (skeleton(token) === brandSkeleton) {
          const owned = [b.domain, ...b.domains || []].filter(Boolean);
          if (owned.some((d) => h === d || h.endsWith("." + d))) continue;
          const genuine = b.domain || (Array.isArray(b.domains) ? b.domains[0] : "");
          return { brand: b.brand, domain: genuine, shown, skeleton: skeleton(token) };
        }
      }
    }
    return null;
  }

  // core/disguise.js
  var INVISIBLE = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b\u200e\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff\u{e0000}-\u{e0fff}]/gu;
  var LATIN_JOINERS = /(?<=[A-Za-z])[\u200c\u200d]+(?=[A-Za-z])/g;
  var INSIDE_WORD = /\p{L}(?:[\u034f\u200b\u2060-\u2064\ufeff\u{e0000}-\u{e0fff}]|(?<=[A-Za-z])[\u200c\u200d](?=[A-Za-z]))+\p{L}/gu;
  var STYLED = /[\u{1d400}-\u{1d7ff}\uff21-\uff3a\uff41-\uff5a]/gu;
  function hiddenInWords(text) {
    return (String(text || "").match(INSIDE_WORD) || []).length;
  }
  function strip(text) {
    return String(text || "").replace(LATIN_JOINERS, "").replace(INVISIBLE, "").replace(STYLED, (c) => c.normalize("NFKC"));
  }
  function fold(text) {
    const t = String(text || "");
    const foreign = (t.match(/[\u0370-\u058f]/g) || []).length;
    if (!foreign || (t.match(/[a-z]/gi) || []).length < foreign) return t;
    return t.replace(/[\u0370-\u058f]/g, (c) => {
      const low = c.toLowerCase();
      const to = HOMOGLYPHS[low];
      return to ? c === low ? to : to.toUpperCase() : c;
    });
  }

  // core/parser.js
  function splitLines(raw) {
    return raw.replace(/\r\n/g, "\n").replace(/\r/g, "\n").split("\n");
  }
  function parseHeaderBlock(lines, headerEndIndex) {
    const headers = [];
    let current = null;
    for (let i = 0; i < headerEndIndex; i++) {
      const text = lines[i];
      const lineNo = i + 1;
      if (/^[ \t]/.test(text) && current) {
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
          rawLines: [{ n: lineNo, text }]
        };
      } else if (current) {
        current.value += " " + text.trim();
        current.rawLines.push({ n: lineNo, text });
        current.endLine = lineNo;
      }
    }
    if (current) headers.push(current);
    return headers;
  }
  function findHeaderEnd(lines) {
    for (let i = 0; i < lines.length; i++) {
      if (lines[i] === "") return i;
    }
    return lines.length;
  }
  function parseAddress(value) {
    if (!value) return { display: "", address: "", domain: "" };
    value = value.trim();
    let display = "";
    let address = "";
    const angle = value.match(/<([^>]*)>/);
    if (angle) {
      address = angle[1].trim();
      display = value.slice(0, angle.index).trim().replace(/^"(.*)"$/, "$1").trim();
    } else {
      const bare = value.match(/[^\s<>,;]+@[^\s<>,;]+/);
      address = bare ? bare[0] : "";
      display = value.replace(address, "").trim().replace(/^"(.*)"$/, "$1").trim();
    }
    address = address.replace(/^mailto:/i, "").trim();
    const at = address.lastIndexOf("@");
    const domain = at >= 0 ? address.slice(at + 1).toLowerCase().replace(/[>.]+$/, "") : "";
    return { display, address, domain };
  }
  function parseAddressList(value) {
    if (!value) return [];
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
  function parseAuthResults(value) {
    const results = [];
    const chunks = value.split(";").map((c) => c.trim()).filter(Boolean);
    for (const chunk of chunks) {
      const m = chunk.match(/^(spf|dkim|dmarc|arc|iprev)\s*=\s*([a-z]+)/i);
      if (!m) continue;
      const method = m[1].toLowerCase();
      const outcome = m[2].toLowerCase();
      const props = {};
      const propRe = /([a-z.]+)\s*=\s*("[^"]*"|[^\s;]+)/gi;
      let pm;
      const rest = chunk.slice(m[0].length);
      while (pm = propRe.exec(rest)) {
        props[pm[1].toLowerCase()] = pm[2].replace(/^"(.*)"$/, "$1");
      }
      let domain = props["header.d"] || props["smtp.mailfrom"] || props["header.from"] || props["header.i"] || "";
      if (domain.includes("@")) domain = domain.split("@").pop();
      results.push({ method, outcome, domain: (domain || "").toLowerCase(), props });
    }
    return results;
  }
  function parseReceivedSpf(value) {
    const m = value.match(/^\s*([a-z]+)/i);
    const outcome = m ? m[1].toLowerCase() : "unknown";
    const ipm = value.match(/client-ip=([0-9a-f.:]+)/i);
    const domm = value.match(/(?:domain of|envelope-from=|smtp\.mailfrom=)\s*([^\s;()]+)/i);
    let domain = domm ? domm[1] : "";
    if (domain.includes("@")) domain = domain.split("@").pop();
    return { outcome, ip: ipm ? ipm[1] : "", domain: domain.toLowerCase().replace(/[>.]+$/, "") };
  }
  function parseReceived(value) {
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
      date: dateM ? dateM[1].trim() : ""
    };
  }
  function decodeEncodedWords(str) {
    return decodeWords(str);
  }
  function looksLikeHeaders(lines) {
    let seen = 0;
    for (let i = 0; i < lines.length; i++) {
      const line2 = lines[i];
      if (!line2.trim()) break;
      if (/^[ \t]/.test(line2) && seen) continue;
      if (i === 0 && /^>?From \S+/.test(line2)) continue;
      if (/^[A-Za-z][A-Za-z0-9_-]{1,60}:(?:\s|$)/.test(line2)) seen += 1;
      else return false;
      if (seen >= 2) return true;
    }
    return false;
  }
  function parseEmail(raw) {
    raw = String(raw || "").replace(/^\ufeff?\s*\n/, "");
    const lines = splitLines(raw);
    if (lines.length && !looksLikeHeaders(lines)) {
      const text = lines.join("\n").trim();
      if (text) {
        const parsed = parseEmail(`From: (unknown sender)
Subject: (message)

${text}`);
        parsed.bodyOnly = true;
        return parsed;
      }
    }
    const headerEnd = findHeaderEnd(lines);
    const headers = parseHeaderBlock(lines, headerEnd);
    const rawBody = lines.slice(headerEnd + 1).join("\n");
    const byName = {};
    for (const h of headers) {
      (byName[h.name] ||= []).push(h);
    }
    const first = (name) => byName[name] ? byName[name][0] : null;
    const all = (name) => byName[name] || [];
    const content = readBody(
      {
        "content-type": first("content-type")?.value || "",
        "content-transfer-encoding": first("content-transfer-encoding")?.value || ""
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
    const serverOf = (v) => {
      const id = v.split(";")[0].trim().split(/\s+/)[0].toLowerCase();
      return id.includes("=") ? "" : id;
    };
    const allAuth = all("authentication-results");
    const receiver = allAuth.length ? serverOf(allAuth[0].value) : "";
    const authResultsHeaders = allAuth.filter((h, i) => i === 0 || receiver && serverOf(h.value) === receiver).map((h) => ({ results: parseAuthResults(h.value), header: h }));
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
        subject: subjectH ? hiddenInWords(decodeEncodedWords(subjectH.value)) : 0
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
      helpers: { first, all }
    };
  }

  // core/defang.js
  function defang(url) {
    const raw = String(url || "");
    if (!raw) return "";
    let out = raw.replace(/^https:\/\//i, "hxxps://").replace(/^http:\/\//i, "hxxp://");
    const m = out.match(/^([a-z]+:\/\/)?([^/?#]*)([\s\S]*)$/i);
    if (!m) return out.replace(/\./g, "[.]");
    const scheme = m[1] || "";
    const authority = (m[2] || "").replace(/\./g, "[.]");
    const rest = m[3] || "";
    return scheme + authority + rest;
  }
  function defangHost(host) {
    return String(host || "").replace(/\./g, "[.]");
  }
  function refang(value) {
    return String(value || "").replace(/\[\.\]/g, ".").replace(/\(\.\)/g, ".").replace(/^hxxps:\/\//i, "https://").replace(/^hxxp:\/\//i, "http://");
  }

  // core/brands.js
  var BRANDS = [
    // global tech and consumer
    { brand: "paypal", name: "PayPal", domains: ["paypal.com", "paypal.me"], kind: "wallet" },
    { brand: "microsoft", name: "Microsoft", domains: ["microsoft.com", "microsoftonline.com", "office.com", "office365.com", "live.com", "outlook.com", "microsoft365.com", "sharepoint.com", "cloud.microsoft", "windows.com", "aka.ms"], kind: "tech" },
    { brand: "office365", name: "Microsoft 365", domains: ["office.com", "office365.com", "microsoft.com"], aliases: ["office"], kind: "tech" },
    { brand: "outlook", name: "Outlook", domains: ["outlook.com", "office.com", "microsoft.com"], kind: "tech" },
    { brand: "apple", name: "Apple", domains: ["apple.com", "icloud.com"], kind: "tech" },
    { brand: "icloud", name: "iCloud", domains: ["icloud.com", "apple.com"], kind: "tech" },
    { brand: "amazon", name: "Amazon", domains: ["amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com", "amazon.jobs", "amazonpay.in", "amzn.to", "amzn.in"], kind: "retail" },
    { brand: "google", name: "Google", domains: ["google.com", "google.co.in", "accounts.google.com", "googlemail.com", "gmail.com", "google.co.uk", "googleapis.com", "forms.gle", "goo.gl", "youtube.com", "withgoogle.com"], kind: "tech" },
    { brand: "netflix", name: "Netflix", domains: ["netflix.com"], kind: "tech" },
    { brand: "facebook", name: "Facebook", domains: ["facebook.com", "fb.com", "meta.com"], kind: "tech" },
    { brand: "instagram", name: "Instagram", domains: ["instagram.com", "facebook.com", "meta.com"], kind: "tech" },
    { brand: "whatsapp", name: "WhatsApp", domains: ["whatsapp.com", "wa.me", "meta.com"], kind: "tech" },
    { brand: "linkedin", name: "LinkedIn", domains: ["linkedin.com", "lnkd.in"], kind: "tech" },
    { brand: "dropbox", name: "Dropbox", domains: ["dropbox.com"], kind: "saas" },
    { brand: "docusign", name: "DocuSign", domains: ["docusign.com", "docusign.net"], kind: "saas" },
    { brand: "adobe", name: "Adobe", domains: ["adobe.com"], kind: "saas" },
    { brand: "spotify", name: "Spotify", domains: ["spotify.com"], kind: "tech" },
    { brand: "steam", name: "Steam", domains: ["steampowered.com", "steamcommunity.com"], kind: "tech" },
    { brand: "zoom", name: "Zoom", domains: ["zoom.us", "zoom.com"], kind: "saas" },
    { brand: "slack", name: "Slack", domains: ["slack.com"], kind: "saas" },
    { brand: "github", name: "GitHub", domains: ["github.com", "githubusercontent.com"], kind: "saas" },
    { brand: "gitlab", name: "GitLab", domains: ["gitlab.com"], kind: "saas" },
    { brand: "notion", name: "Notion", domains: ["notion.so", "notion.com"], kind: "saas" },
    { brand: "salesforce", name: "Salesforce", domains: ["salesforce.com"], kind: "saas" },
    { brand: "coinbase", name: "Coinbase", domains: ["coinbase.com"], kind: "crypto" },
    { brand: "binance", name: "Binance", domains: ["binance.com"], kind: "crypto" },
    { brand: "metamask", name: "MetaMask", domains: ["metamask.io"], kind: "crypto" },
    { brand: "ledger", name: "Ledger", domains: ["ledger.com"], kind: "crypto" },
    { brand: "trustwallet", name: "Trust Wallet", domains: ["trustwallet.com"], kind: "crypto" },
    { brand: "trezor", name: "Trezor", domains: ["trezor.io"], kind: "crypto" },
    { brand: "kraken", name: "Kraken", domains: ["kraken.com"], kind: "crypto" },
    { brand: "pancakeswap", name: "PancakeSwap", domains: ["pancakeswap.finance"], kind: "crypto" },
    { brand: "electrum", name: "Electrum", domains: ["electrum.org"], kind: "crypto" },
    { brand: "mcafee", name: "McAfee", domains: ["mcafee.com"], kind: "tech" },
    { brand: "norton", name: "Norton", domains: ["norton.com", "nortonlifelock.com"], kind: "tech" },
    { brand: "protonmail", name: "Proton Mail", domains: ["proton.me", "protonmail.com"], kind: "tech" },
    { brand: "turbotax", name: "TurboTax", domains: ["intuit.com", "turbotax.com"], aliases: ["intuit"], kind: "tech" },
    { brand: "ikea", name: "IKEA", domains: ["ikea.com", "ikea.in"], kind: "retail" },
    { brand: "shein", name: "SHEIN", domains: ["shein.com", "shein.in"], kind: "retail" },
    { brand: "lidl", name: "Lidl", domains: ["lidl.com", "lidl.de"], kind: "retail" },
    { brand: "costco", name: "Costco", domains: ["costco.com"], kind: "retail" },
    { brand: "walmart", name: "Walmart", domains: ["walmart.com"], kind: "retail" },
    { brand: "cocacola", name: "Coca-Cola", domains: ["coca-cola.com", "coca-colacompany.com"], aliases: ["coca-cola"], kind: "retail" },
    { brand: "louisvuitton", name: "Louis Vuitton", domains: ["louisvuitton.com"], kind: "retail" },
    { brand: "tatamotors", name: "Tata Motors", domains: ["tatamotors.com"], kind: "retail" },
    { brand: "jiomart", name: "JioMart", domains: ["jiomart.com"], kind: "retail" },
    // US banking and payments
    { brand: "schwab", name: "Charles Schwab", domains: ["schwab.com"], kind: "bank" },
    { brand: "chase", name: "Chase", domains: ["chase.com"], kind: "bank" },
    { brand: "wellsfargo", name: "Wells Fargo", domains: ["wellsfargo.com"], kind: "bank" },
    { brand: "bankofamerica", name: "Bank of America", domains: ["bankofamerica.com"], aliases: ["bofa"], kind: "bank" },
    { brand: "citibank", name: "Citibank", domains: ["citibank.com", "citi.com"], kind: "bank" },
    { brand: "hsbc", name: "HSBC", domains: ["hsbc.com", "hsbc.co.in"], kind: "bank" },
    // couriers
    { brand: "dhl", name: "DHL", domains: ["dhl.com", "dhl.de"], kind: "courier" },
    { brand: "fedex", name: "FedEx", domains: ["fedex.com"], kind: "courier" },
    { brand: "ups", name: "UPS", domains: ["ups.com"], kind: "courier" },
    { brand: "usps", name: "USPS", domains: ["usps.com"], kind: "courier" },
    { brand: "indiapost", name: "India Post", domains: ["indiapost.gov.in", "indiapost.in"], kind: "courier" },
    { brand: "bluedart", name: "Blue Dart", domains: ["bluedart.com"], kind: "courier" },
    { brand: "delhivery", name: "Delhivery", domains: ["delhivery.com", "delhivery.in"], kind: "courier" },
    { brand: "ekart", name: "Ekart", domains: ["ekartlogistics.com"], kind: "courier" },
    // India: banks, wallets, government
    { brand: "sbi", name: "State Bank of India", domains: ["sbi.co.in", "onlinesbi.sbi", "sbiyono.sbi", "sbicard.com"], aliases: ["statebank", "onlinesbi", "sbiyono"], kind: "bank" },
    { brand: "hdfc", name: "HDFC Bank", domains: ["hdfcbank.com", "hdfc.com"], aliases: ["hdfcbank"], kind: "bank" },
    { brand: "icici", name: "ICICI Bank", domains: ["icicibank.com", "icicibank.co.in"], aliases: ["icicibank"], kind: "bank" },
    { brand: "axis", name: "Axis Bank", domains: ["axisbank.com", "axisbank.co.in"], aliases: ["axisbank"], kind: "bank" },
    { brand: "kotak", name: "Kotak Mahindra Bank", domains: ["kotak.com"], aliases: ["kotakmahindra"], kind: "bank" },
    { brand: "idfc", name: "IDFC First Bank", domains: ["idfcfirstbank.com"], aliases: ["idfcfirst"], kind: "bank" },
    { brand: "yesbank", name: "Yes Bank", domains: ["yesbank.in"], kind: "bank" },
    { brand: "pnb", name: "Punjab National Bank", domains: ["pnbindia.in"], aliases: ["punjabnationalbank"], kind: "bank" },
    { brand: "bankofbaroda", name: "Bank of Baroda", domains: ["bankofbaroda.in"], kind: "bank" },
    { brand: "canarabank", name: "Canara Bank", domains: ["canarabank.com"], aliases: ["canara"], kind: "bank" },
    { brand: "paytm", name: "Paytm", domains: ["paytm.com", "paytmbank.com"], kind: "wallet" },
    { brand: "phonepe", name: "PhonePe", domains: ["phonepe.com"], kind: "wallet" },
    { brand: "rbi", name: "Reserve Bank of India", domains: ["rbi.org.in", "rbi.in"], kind: "govt" },
    { brand: "irctc", name: "IRCTC", domains: ["irctc.co.in", "irctc.com"], kind: "govt" },
    { brand: "uidai", name: "UIDAI / Aadhaar", domains: ["uidai.gov.in", "aadhaar.uidai.gov.in"], aliases: ["aadhaar"], kind: "govt" },
    { brand: "aadhaar", name: "Aadhaar", domains: ["uidai.gov.in"], aliases: ["uidai"], kind: "govt" },
    { brand: "incometax", name: "Income Tax Department", domains: ["incometax.gov.in", "incometaxindiaefiling.gov.in"], aliases: ["incometaxindiaefiling"], kind: "govt" },
    { brand: "gst", name: "GST", domains: ["gst.gov.in"], kind: "govt" },
    { brand: "epfo", name: "EPFO", domains: ["epfindia.gov.in"], kind: "govt" },
    { brand: "parivahan", name: "Parivahan", domains: ["parivahan.gov.in"], kind: "govt" },
    { brand: "lic", name: "LIC", domains: ["licindia.in"], kind: "govt" },
    // India: consumer and fintech
    { brand: "flipkart", name: "Flipkart", domains: ["flipkart.com"], kind: "retail" },
    { brand: "myntra", name: "Myntra", domains: ["myntra.com"], kind: "retail" },
    { brand: "swiggy", name: "Swiggy", domains: ["swiggy.com", "swiggy.in"], kind: "retail" },
    { brand: "zomato", name: "Zomato", domains: ["zomato.com"], kind: "retail" },
    { brand: "cred", name: "CRED", domains: ["cred.club"], kind: "wallet" },
    { brand: "groww", name: "Groww", domains: ["groww.in"], kind: "wallet" },
    { brand: "zerodha", name: "Zerodha", domains: ["zerodha.com"], kind: "wallet" },
    { brand: "upstox", name: "Upstox", domains: ["upstox.com"], kind: "wallet" },
    // telecom
    { brand: "airtel", name: "Airtel", domains: ["airtel.in"], kind: "telco" },
    { brand: "jio", name: "Jio", domains: ["jio.com"], kind: "telco" },
    { brand: "vi", name: "Vi", domains: ["myvi.in", "vodafoneidea.com"], kind: "telco" },
    { brand: "bsnl", name: "BSNL", domains: ["bsnl.co.in"], kind: "telco" }
  ];
  var FREE_MAIL = [
    { domain: "gmail.com", name: "Gmail" },
    { domain: "googlemail.com", name: "Gmail" },
    { domain: "yahoo.com", name: "Yahoo Mail" },
    { domain: "yahoo.co.in", name: "Yahoo Mail India" },
    { domain: "yahoo.co.uk", name: "Yahoo Mail" },
    { domain: "ymail.com", name: "Yahoo Mail" },
    { domain: "rocketmail.com", name: "Yahoo Mail" },
    { domain: "outlook.com", name: "Outlook.com" },
    { domain: "hotmail.com", name: "Hotmail" },
    { domain: "live.com", name: "Outlook.com" },
    { domain: "msn.com", name: "Outlook.com" },
    { domain: "icloud.com", name: "iCloud Mail" },
    { domain: "me.com", name: "iCloud Mail" },
    { domain: "aol.com", name: "AOL Mail" },
    { domain: "protonmail.com", name: "Proton Mail" },
    { domain: "proton.me", name: "Proton Mail" },
    { domain: "gmx.com", name: "GMX" },
    { domain: "gmx.net", name: "GMX" },
    { domain: "mail.com", name: "mail.com" },
    { domain: "yandex.com", name: "Yandex Mail" },
    { domain: "yandex.ru", name: "Yandex Mail" },
    { domain: "mail.ru", name: "Mail.ru" },
    { domain: "rediffmail.com", name: "Rediffmail" },
    { domain: "rediff.com", name: "Rediffmail" },
    { domain: "zoho.com", name: "Zoho Mail" },
    { domain: "tutanota.com", name: "Tutanota" },
    { domain: "fastmail.com", name: "Fastmail" },
    { domain: "163.com", name: "NetEase Mail" },
    { domain: "126.com", name: "NetEase Mail" },
    { domain: "qq.com", name: "QQ Mail" },
    { domain: "naver.com", name: "Naver Mail" },
    // Documentation aliases for the reserved `.example` TLD. The corpus and the
    // tests must be able to exercise the free-mail rule without putting a real
    // person's address in the repository, so these resolve to the same rule.
    { domain: "gmail.example", name: "Gmail" },
    { domain: "yahoo.example", name: "Yahoo Mail" },
    { domain: "outlook.example", name: "Outlook.com" },
    { domain: "hotmail.example", name: "Hotmail" },
    { domain: "rediffmail.example", name: "Rediffmail" }
  ];
  var FREE_MAIL_SET = new Set(FREE_MAIL.map((f) => f.domain));
  function isFreeMail(host) {
    if (!host) return false;
    const h = String(host).toLowerCase();
    return FREE_MAIL_SET.has(h);
  }
  function freeMailProvider(host) {
    if (!host) return null;
    const h = String(host).toLowerCase();
    return FREE_MAIL.find((f) => f.domain === h) || null;
  }
  function brandTokens(b) {
    return [b.brand, ...b.aliases || []].filter(Boolean);
  }
  function isBankIn(host) {
    return /^(?:[a-z0-9-]+\.)+bank\.in$/.test(String(host || "").toLowerCase().replace(/\.$/, ""));
  }
  function isBrandDomain(host, b) {
    if (!host || !b) return false;
    const h = String(host).toLowerCase().replace(/\.$/, "");
    const domains = b.domains || (b.domain ? [b.domain] : []);
    if (domains.some((d) => h === d || h.endsWith("." + d))) return true;
    return b.kind === "bank" && isBankIn(h);
  }
  function brandForHost(host) {
    if (!host) return null;
    return BRANDS.find((b) => isBrandDomain(host, b)) || null;
  }
  var TEXT_MATCHERS = BRANDS.flatMap((b) => {
    const out = [];
    for (const needle of /* @__PURE__ */ new Set([b.brand, b.name.toLowerCase(), ...b.aliases || []])) {
      if (!needle || needle.length < 3) continue;
      const escaped = needle.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      out.push({ brand: b, re: new RegExp(`(^|[^a-z0-9])${escaped}([^a-z0-9]|$)`, "i") });
    }
    return out;
  });
  function brandsInText(text) {
    const t = ` ${String(text || "").toLowerCase()} `;
    const hits = [];
    for (const m of TEXT_MATCHERS) {
      if (m.re.test(t) && !hits.includes(m.brand)) hits.push(m.brand);
    }
    return hits;
  }

  // core/links.js
  var SHORTENERS = /* @__PURE__ */ new Set([
    "bit.ly",
    "tinyurl.com",
    "goo.gl",
    "t.co",
    "ow.ly",
    "buff.ly",
    "is.gd",
    "rebrand.ly",
    "cutt.ly",
    "rb.gy",
    "shorturl.at",
    "bl.ink",
    "tiny.cc",
    "s.id",
    "lnkd.in",
    "trib.al",
    "mcusercontent.com",
    "clck.ru",
    "v.gd",
    "short.gy",
    "shorte.st",
    "adf.ly",
    "bit.do",
    "soo.gd",
    "t.ly",
    "tiny.one",
    "urlz.fr",
    "x.co",
    "q.gs",
    "u.to",
    "vzturl.com",
    "trib.al"
  ]);
  var CHEAP_TLD = /\.(?:online|site|shop|store|live|app|support|help|xyz|top|icu|vip|club|info|click|link|buzz|cfd|sbs|website|space|pro|tk|ml|ga|cf|gq|cc|in\.net)$/;
  var REDIRECT_PARAMS = [
    "url",
    "u",
    "redirect",
    "redirect_uri",
    "redirect_url",
    "return",
    "returnurl",
    "return_url",
    "next",
    "continue",
    "target",
    "dest",
    "destination",
    "link",
    "goto",
    "out",
    "r",
    "to",
    "forward",
    "callback",
    "ref_url",
    "redirectto"
  ];
  function normaliseLabel(label) {
    return String(label || "").toLowerCase().replace(/rn/g, "m").replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/4/g, "a").replace(/5/g, "s").replace(/[^a-z]/g, "");
  }
  var SHARED_HOSTS = [
    "github.io",
    "gitlab.io",
    "web.app",
    "firebaseapp.com",
    "vercel.app",
    "netlify.app",
    "pages.dev",
    "workers.dev",
    "r2.dev",
    "herokuapp.com",
    "onrender.com",
    "glitch.me",
    "weebly.com",
    "wixsite.com",
    "wixstudio.com",
    "webflow.io",
    "framer.app",
    "framer.website",
    "blogspot.com",
    "square.site",
    "godaddysites.com",
    "000webhostapp.com",
    "replit.app",
    "repl.co",
    "surge.sh",
    "ngrok.io",
    "ngrok-free.app",
    "trycloudflare.com",
    "dweb.link",
    "azurewebsites.net",
    "web.core.windows.net",
    "blob.core.windows.net",
    "translate.goog",
    "s3.amazonaws.com",
    "run.app",
    "amplifyapp.com",
    "azurestaticapps.net",
    "dns.army",
    "duckdns.org",
    "storage.googleapis.com",
    "sites.google.com",
    "myshopify.com",
    "lovable.app"
  ];
  function sharedHost(host) {
    const h = String(host || "").toLowerCase();
    return SHARED_HOSTS.find((s) => h === s || h.endsWith("." + s)) || "";
  }
  function isFormPage(url) {
    return /^https?:\/\/(?:forms\.gle\/|docs\.google\.com\/forms|forms\.office\.com|forms\.cloud\.microsoft|[\w-]+\.typeform\.com|(?:www\.)?jotform\.com|form\.jotform\.com)/i.test(String(url || ""));
  }
  function registrableDomain(host) {
    if (!host) return "";
    const labels = host.toLowerCase().split(".");
    if (labels.length <= 2) return host.toLowerCase();
    const shared = sharedHost(host);
    if (shared) return labels.slice(-(shared.split(".").length + 1)).join(".");
    const twoLevel = /* @__PURE__ */ new Set([
      "bank.in",
      "fin.in",
      "edu.in",
      "nic.in",
      "res.in",
      "mil.in",
      "in.net",
      "gov.au",
      "org.au",
      "net.au",
      "ac.uk",
      "me.uk",
      "ltd.uk",
      "plc.uk",
      "gov.br",
      "net.br",
      "org.br",
      "com.de",
      "com.ua",
      "ac.jp",
      "ne.jp",
      "or.jp",
      "co.uk",
      "com.au",
      "co.jp",
      "co.nz",
      "com.br",
      "co.in",
      "org.uk",
      "gov.uk",
      "co.za",
      "com.sg",
      "com.my",
      "co.id",
      "com.mx",
      "co.kr",
      "com.tr",
      "gov.in",
      "ac.in",
      "net.in",
      "org.in",
      "firm.in",
      "gen.in",
      "ind.in",
      "co.il",
      "com.cn",
      "com.hk",
      "com.tw",
      "com.ar",
      "com.co",
      "com.pe",
      "com.ng",
      "com.pk",
      "com.bd",
      "com.np",
      "com.lk",
      "co.ke",
      "co.th",
      "com.ph",
      "com.vn",
      "com.sa",
      "com.eg"
    ]);
    const last2 = labels.slice(-2).join(".");
    if (twoLevel.has(last2) && labels.length >= 3) return labels.slice(-3).join(".");
    return last2;
  }
  function isIpLiteral(host) {
    return /^(\d{1,3}\.){3}\d{1,3}$/.test(host) || /^\[?[0-9a-f:]+\]?$/i.test(host) && host.includes(":");
  }
  function isPunycode(host) {
    return /(^|\.)xn--/i.test(host);
  }
  function embeddedUrl(url) {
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
        if (registrableDomain(inner.hostname) === own) continue;
        return { param: k, url: absolute, host: inner.hostname.toLowerCase() };
      } catch {
        continue;
      }
    }
    return null;
  }
  function classifyHost(host) {
    host = (host || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
    const flags = [];
    const ipLit = isIpLiteral(host);
    const reg = ipLit ? host : registrableDomain(host);
    if (ipLit) flags.push("ip-literal");
    if (isPunycode(host)) flags.push("punycode");
    if (SHORTENERS.has(reg) || SHORTENERS.has(host)) flags.push("shortener");
    let lookalike = null;
    let homoglyph = null;
    let brandSubdomain = null;
    if (!ipLit && reg) {
      const owner = brandForHost(host) || (isBankIn(host) ? { brand: "", name: "a regulated Indian bank" } : null);
      if (owner) {
        return { host, registrable: reg, flags, lookalike: null, homoglyph: null, shownHost: punycodeToUnicode(host), owner };
      }
      homoglyph = detectHomoglyph(host, BRANDS);
      if (homoglyph) {
        flags.push("homoglyph");
        lookalike = { brand: homoglyph.brand, domain: homoglyph.domain, matchedLabel: homoglyph.shown };
      }
    }
    const labels = host.split(".").filter(Boolean);
    const regLabel = reg.split(".")[0] || "";
    const subLabels = labels.slice(0, Math.max(0, labels.length - reg.split(".").length));
    if (!ipLit && !lookalike && subLabels.length) {
      for (const b of BRANDS) {
        if (isBrandDomain(host, b)) continue;
        if (regLabel === b.brand) continue;
        const subTokens = subLabels.flatMap((l) => l.split("-"));
        if (brandTokens(b).some((tok) => subTokens.includes(tok))) {
          flags.push("brand-subdomain");
          brandSubdomain = { brand: b.brand, name: b.name, domain: b.domains[0], registrable: reg };
          break;
        }
      }
    }
    if (!lookalike && !brandSubdomain && !ipLit && reg) {
      const hostTokens = host.split(".").flatMap((l) => l.split("-")).filter(Boolean);
      for (const b of BRANDS) {
        if (isBrandDomain(host, b)) continue;
        const names = brandTokens(b);
        if (names.includes(regLabel) && !CHEAP_TLD.test(host)) continue;
        if (names.some((tok) => hostTokens.includes(tok))) {
          flags.push("brand-domain");
          break;
        }
      }
    }
    if (!lookalike && !flags.includes("ip-literal") && !flags.includes("brand-domain") && !brandSubdomain && reg) {
      const tokens = host.split(".").flatMap((l) => l.split("-")).filter(Boolean);
      const normTokens = tokens.map(normaliseLabel).filter(Boolean);
      for (const b of BRANDS) {
        if (isBrandDomain(host, b)) continue;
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
      shownHost: punycodeToUnicode(host)
    };
  }
  var BARE_LINK = /(^|[\s(<"':>,])((?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.){1,5}(?:com|in|net|org|info|xyz|top|online|site|shop|club|live|app|co|io|me|cc|link|click|icu|vip|store|website|space|tech|biz|us|uk|ly|gd|pro|help|support|cfd|sbs|buzz|tk|ml|ga|cf|gq)(?:\/[^\s<>"')\]]*)?)(?=$|[\s)>"',;:!?.])/g;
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
    while (m = BARE_LINK.exec(rest)) {
      const shown = m[2].replace(/[.,;:!?]+$/, "");
      const name = shown.split("/")[0].split(".").slice(-2)[0];
      if (name.length < 3 && !shown.includes("/")) continue;
      urls.push({ url: "http://" + shown, text: shown, source: "text" });
    }
    return urls;
  }
  function extractHtmlLinks(html) {
    const links = [];
    const re = /<a\b[^<>]*?\bhref\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))[^<>]*>/gi;
    const lower = html.toLowerCase();
    let m;
    let stripped = "";
    let at = 0;
    while (m = re.exec(html)) {
      stripped += html.slice(at, m.index) + " ";
      const end = re.lastIndex;
      let close = lower.indexOf("</a", end);
      const next = lower.indexOf("<a ", end);
      if (close < 0 || next >= 0 && next < close) close = next < 0 ? end : next;
      at = close;
      const href = decodeEntities(m[2] ?? m[3] ?? m[4] ?? "").replace(/[\t\n\r]/g, "").trim();
      if (!href || /^(mailto:|tel:|sms:|#|javascript:|data:|cid:)/i.test(href)) continue;
      if (!/^(?:https?:)?\/\/|^[a-z0-9-]+(?:\.[a-z0-9-]+)+(?:[/?#:]|$)/i.test(href)) continue;
      const url = href.startsWith("//") ? "https:" + href : /^[a-z]+:\/\//i.test(href) ? href : "http://" + href;
      const anchorText = decodeEntities(html.slice(end, close).replace(/<[^<>]+>/g, " ")).replace(/\s+/g, " ").trim();
      links.push({ url, text: anchorText || url, source: "html" });
    }
    stripped += html.slice(at);
    for (const u of extractPlainUrls(htmlToText(stripped))) links.push(u);
    return links;
  }
  function unwrap(url) {
    try {
      const u = new URL(url);
      if (/\.safelinks\.protection\.outlook\.com$/i.test(u.hostname)) {
        const inner = u.searchParams.get("url");
        if (inner && /^https?:\/\//i.test(inner)) return inner;
      }
    } catch {
    }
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
  function textDestMismatch(link) {
    if (link.source !== "html") return null;
    const t = link.text.trim();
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
  function anchorBrandMismatch(link) {
    if (link.source !== "html") return null;
    const t = String(link.text || "").trim();
    if (!t || t.length > 120) return null;
    const brands = brandsInText(t);
    if (!brands.length) return null;
    const realHost = hostOf(link.url);
    if (!realHost) return null;
    const owners = brands.filter((b) => isBrandDomain(realHost, b));
    if (owners.length) return null;
    return { brands: brands.map((b) => b.name), realHost };
  }
  function extractLinks(body) {
    body = String(body || "");
    const isHtml = looksHtml(body);
    const raw = (isHtml ? extractHtmlLinks(body) : extractPlainUrls(body)).slice(0, 400).map((l) => ({ ...l, url: unwrap(l.url) }));
    const seen = /* @__PURE__ */ new Set();
    const links = [];
    for (const l of raw) {
      const key = l.url + "\0" + l.text;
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
        defangedHost: defangHost(host)
      });
    }
    return links;
  }

  // core/attachments.js
  var EXECUTABLE_EXT = /* @__PURE__ */ new Set([
    "exe",
    "scr",
    "com",
    "pif",
    "bat",
    "cmd",
    "msi",
    "msp",
    "vbs",
    "vbe",
    "js",
    "jse",
    "wsf",
    "wsh",
    "ps1",
    "jar",
    "hta",
    "cpl",
    "dll",
    "lnk",
    "reg",
    "app",
    "apk",
    "deb",
    "dmg",
    "iso",
    "img",
    "gadget",
    "msc",
    "sh",
    "run"
  ]);
  var DOCUMENT_EXT = /* @__PURE__ */ new Set([
    "pdf",
    "doc",
    "docx",
    "xls",
    "xlsx",
    "ppt",
    "pptx",
    "txt",
    "csv",
    "rtf",
    "jpg",
    "jpeg",
    "png",
    "gif",
    "zip",
    "rar",
    "7z",
    "html",
    "htm",
    "xml",
    "json"
  ]);
  var PAGE_EXT = /* @__PURE__ */ new Set(["html", "htm", "shtml", "xhtml", "mht", "svg"]);
  var PROFILE_EXT = /* @__PURE__ */ new Set(["mobileconfig"]);
  var MACRO_EXT = /* @__PURE__ */ new Set(["docm", "xlsm", "pptm", "dotm", "xlsb"]);
  var TYPE_FAMILY = {
    "application/pdf": ["pdf"],
    "image/jpeg": ["jpg", "jpeg"],
    "image/png": ["png"],
    "text/plain": ["txt", "csv", "log"],
    "text/html": ["html", "htm"],
    "text/csv": ["csv"],
    "application/zip": ["zip"],
    "application/msword": ["doc"],
    "application/vnd.openxmlformats-officedocument.wordprocessingml.document": ["docx"],
    "application/vnd.ms-excel": ["xls"],
    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet": ["xlsx"],
    "application/vnd.ms-powerpoint": ["ppt"],
    "application/vnd.openxmlformats-officedocument.presentationml.presentation": ["pptx"]
  };
  function typeMatchesExtension(contentType, ext) {
    const family = TYPE_FAMILY[(contentType || "").toLowerCase()];
    if (!family) return true;
    if (!ext) return true;
    return family.includes(ext.toLowerCase());
  }
  function classifyFilename(name) {
    const flags = [];
    const clean = name.trim().replace(/^["']|["']$/g, "");
    const parts = clean.toLowerCase().split(".");
    const ext = parts.length > 1 ? parts[parts.length - 1] : "";
    if (EXECUTABLE_EXT.has(ext)) flags.push("executable");
    if (MACRO_EXT.has(ext)) flags.push("macro-enabled");
    if (PAGE_EXT.has(ext)) flags.push("web-page");
    if (PROFILE_EXT.has(ext)) flags.push("device-profile");
    if (parts.length >= 3) {
      const prev = parts[parts.length - 2];
      if (DOCUMENT_EXT.has(prev) && (EXECUTABLE_EXT.has(ext) || MACRO_EXT.has(ext))) {
        flags.push("double-extension");
      }
    }
    if (/\u202e|\u202b|\u200f/.test(clean)) flags.push("rtl-override");
    return { name: clean, ext, flags };
  }
  function extractAttachments(parsed) {
    const raw = parsed.raw;
    const lines = parsed.rawLines;
    const found = [];
    const seen = /* @__PURE__ */ new Set();
    let i = 0;
    while (i < lines.length) {
      let text = lines[i];
      const startLine = i + 1;
      let j = i + 1;
      while (j < lines.length && /^[ \t]/.test(lines[j])) {
        text += " " + lines[j].replace(/^[ \t]+/, "");
        j++;
      }
      const low = text.toLowerCase();
      if (low.startsWith("content-disposition:") || low.startsWith("content-type:")) {
        const fnMatch = text.match(/filename\*?=\s*("([^"]*)"|'[^']*'|[^\s;]+)/i) || text.match(/\bname\s*=\s*("([^"]*)"|'[^']*'|[^\s;]+)/i);
        const isAttachment = low.startsWith("content-disposition:") && /attachment|inline\s*;.*filename/i.test(text);
        if (fnMatch) {
          let fn = (fnMatch[2] ?? fnMatch[1] ?? "").replace(/^["']|["']$/g, "");
          fn = decodeEncodedWords(fn).replace(/^.*''/, "");
          try {
            fn = decodeURIComponent(fn);
          } catch {
          }
          const ctMatch = text.match(/content-type:\s*([^\s;]+)/i);
          const key = fn.toLowerCase();
          if (fn && !seen.has(key)) {
            seen.add(key);
            const c = classifyFilename(fn);
            const declared = ctMatch ? ctMatch[1].toLowerCase() : "";
            if (declared && !typeMatchesExtension(declared, c.ext)) c.flags.push("type-mismatch");
            found.push({
              ...c,
              contentType: ctMatch ? ctMatch[1].toLowerCase() : "",
              isAttachment: isAttachment || !!fnMatch,
              line: startLine,
              rawLine: lines[startLine - 1]
            });
          }
        }
      }
      i = j > i ? j : i + 1;
    }
    return found;
  }

  // core/auth.js
  var EXPLAIN = {
    spf: {
      pass: "The sending server is authorised by this domain's SPF record, so the envelope sender is plausible.",
      fail: "SPF failed: the server that sent this is not authorised to send for the domain it claims. The envelope sender was forged or relayed through an unauthorised host.",
      softfail: "SPF softfail: the domain's policy says this server is probably not authorised, but it is not enforced.",
      neutral: "SPF neutral: the domain makes no claim about this sender, so SPF proves nothing here.",
      none: "No SPF result in this message, so the envelope sender is unauthenticated.",
      temperror: "SPF hit a temporary DNS error, so the result is inconclusive rather than a pass.",
      permerror: "SPF record is malformed or too permissive to evaluate, which is itself a misconfiguration attackers can ride on."
    },
    dkim: {
      pass: "A DKIM signature verified against the signing domain's published key, so the signed parts were not altered in transit.",
      fail: "DKIM failed: the signature does not verify. Either the message was modified after signing or it was signed with a key the domain does not publish.",
      none: "No DKIM signature verified, so there is no cryptographic proof the message body came from the claimed domain.",
      neutral: "DKIM returned neutral: a signature exists but the signing domain does not assert it is valid.",
      policy: "DKIM was evaluated under the domain's policy rather than verified directly.",
      temperror: "DKIM verification hit a temporary error, so the result is inconclusive.",
      permerror: "DKIM signature is malformed and cannot be verified."
    },
    dmarc: {
      pass: "DMARC passed: SPF or DKIM passed for a domain aligned with the From address, which is what stops visible-sender forgery.",
      fail: "DMARC failed: neither SPF nor DKIM aligned with the From domain. The address in the From line is not authenticated by its own domain.",
      none: "No DMARC result: the From domain publishes no policy, so nobody is enforcing alignment for it.",
      softfail: "DMARC returned a soft result: alignment is weak and the domain is not enforcing.",
      temperror: "DMARC evaluation hit a temporary error, so the result is inconclusive.",
      permerror: "DMARC record is malformed, so the domain's policy cannot be applied."
    }
  };
  var FAIL = /* @__PURE__ */ new Set(["fail", "hardfail", "reject", "permerror"]);
  var SOFT = /* @__PURE__ */ new Set(["softfail", "neutral", "quarantine", "temperror", "policy"]);
  function authState(outcome) {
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
  function buildAuthSummary(parsed, opts = {}) {
    const quick = Boolean(opts.quick);
    const byMethod = {};
    for (const arh of parsed.authResultsHeaders || []) {
      for (const r of arh.results) {
        if (!byMethod[r.method]) {
          byMethod[r.method] = {
            outcome: r.outcome,
            domain: r.domain || "",
            line: arh.header?.line || null,
            source: "Authentication-Results",
            header: arh.header
          };
        }
      }
    }
    if (!byMethod.spf && (parsed.receivedSpf || []).length) {
      const rs = parsed.receivedSpf[0];
      byMethod.spf = {
        outcome: rs.outcome,
        domain: rs.domain || "",
        line: rs.header?.line || null,
        source: "Received-SPF",
        header: rs.header
      };
    }
    if (!byMethod.dkim && (parsed.dkimSignatures || []).length) {
      byMethod.dkim = {
        outcome: "none",
        domain: parsed.dkimSignatures[0].domain || "",
        line: parsed.dkimSignatures[0].header?.line || null,
        source: "DKIM-Signature present, not verified",
        header: parsed.dkimSignatures[0].header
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
        explanation: a ? explain(method, outcome) : quick ? "This view does not expose the message headers, so " + method.toUpperCase() + " could not be checked here. Open the raw message in PhishDesk for the full check." : explain(method, outcome),
        present: Boolean(a)
      };
    };
    const spf = row("spf");
    const dkim = row("dkim");
    const dmarc = row("dmarc");
    const any = Boolean(byMethod.spf || byMethod.dkim || byMethod.dmarc);
    const allPass = spf.state === "pass" && dkim.state === "pass" && dmarc.state === "pass";
    return { spf, dkim, dmarc, any, allPass };
  }

  // core/scams.js
  var MONEY_IN = /\b(?:refund|cashback|reversal|reward|prize|receive|credited?|collect|kyc|blocked|suspended|bonus)\b/i;
  var CATEGORIES = [
    {
      key: "job",
      name: "Fake job or internship offer",
      weight: 1.25,
      nextStep: "No real employer asks for a registration, training or security fee, and none hires over WhatsApp or Telegram without an interview. Check the role on the company's own careers page and never pay to be hired.",
      patterns: [
        { re: /\b(?:work from home|work-from-home|data entry|part[- ]time job|typing job|copy paste job)\b/i, label: "work-from-home job pitch", w: 7 },
        { re: /\bearn\s*(?:up to\s*)?(?:₹|rs\.?|inr)\s*[\d,]{3,}\s*(?:per|\/)\s*(?:day|week|month)\b/i, label: "daily/monthly earning promise", w: 9 },
        { re: /\b(?:no experience|fresher[s]? welcome|any graduate|10th pass|12th pass)\b/i, label: "no-experience pitch", w: 5 },
        { re: /\b(?:ghar baithe|ghar se kaam|roz(?:ana)?)\b[^.]{0,40}\b(?:kama\w*|paise|rs|\u20b9)/i, label: "ghar baithe kamao pitch", w: 10 },
        { re: /(?:घर बैठे)[^।]{0,40}(?:कमा|पैसे)/i, label: "ghar baithe kamao pitch", w: 10 },
        { re: /\b(?:like|rate|review|subscribe)\b[^.]{0,30}\b(?:youtube|videos?|hotels?|google maps|restaurants?)\b[^.]{0,60}\b(?:earn|paid|\u20b9|rs|per (?:like|task|review))/i, label: "paid to like or rate", w: 12 },
        { re: /\b(?:prepaid|telegram|daily|merchant) tasks?\b/i, label: "task job", w: 8 },
        { re: /\b(?:registration|joining|training|security|verification)\s*(?:fee|charge|deposit)\b/i, label: "fee to join", w: 12, needs: /\b(?:jobs?|intern(?:ship)?|hir(?:e|ing)|offer letter|salary|stipend|work from home|data entry|recruit\w*|placement|vacanc\w+|position|earn|candidate)\b/i },
        { re: /\b(?:interview|hr|offer letter)\b[^.]{0,40}\b(?:whatsapp|telegram)\b/i, label: "interview over chat app", w: 8 },
        { re: /\b(?:internship|job)\b[^.]{0,60}\b(?:immediate joining|limited seats|only \d+ seats)\b/i, label: "urgency in hiring", w: 6 },
        { re: /\b(?:send|share)\s+(?:your\s+)?(?:aadhaar|pan|bank details|account number)\b/i, label: "asks for ID or bank details up front", w: 10 }
      ]
    },
    {
      key: "prize",
      name: "Lottery or prize scam",
      weight: 1,
      nextStep: "You cannot win a draw you never entered. Do not pay a 'processing' or 'customs' fee and do not share bank or card details to receive a prize.",
      patterns: [
        { re: /\b(?:you(?:'ve| have)? won|congratulations[^.]{0,30}\bwon|lucky (?:winner|draw)|jackpot)\b/i, label: "you have won", w: 12 },
        { re: /\b(?:lottery|lucky draw|kbc|prize money|mega prize)\b/i, label: "lottery or prize draw", w: 9 },
        { re: /\bclaim (?:your )?(?:prize|reward|gift)\b/i, label: "claim your prize", w: 8 },
        { re: /\b(?:you (?:have been|were|are|'ve been)|sie (?:wurden|geh[oö]ren)|vous avez [eé]t[eé]|u bent|voc[eê] foi|ha sido|sei stat[oa])\b[^.]{0,40}\b(?:selected|chosen|picked|ausgew[aä]hlt|auserw[aä]hlten|s[eé]lectionn[eé]e?|geselecteerd|uitgekozen|selecionad[oa]|seleccionad[oa]|selezionat[oa])\b/i, label: "you were chosen", w: 11, needs: /\b(?:free|win|won|prize|gift|reward|claim|product|gratis|kostenlos|gewinn\w*|produkt|cadeau|gr[aá]tis|premio|pr[eê]mio|regalo|\u20ac|\$|\u00a3)/i },
        { re: /\b(?:(?:sie|du) ha(?:ben|st)[^.]{0,30}gewonnen|gewinnspiel|gefeliciteerd|gewonnen|maak kans op|hai vinto|has ganado|ha ganado|voc[eê] ganhou|f[eé]licitations|vous avez gagn[eé])\b/i, label: "you have won", w: 12 },
        { re: /\b(?:win|free|claim|gratis|get)\b[^.]{0,40}(?:[$\u20ac\u00a3]\s?\d{2,}|\d{2,}\s?[$\u20ac\u00a3])[^.]{0,25}\b(?:gift ?card|voucher|gutschein|kit|cadeaubon|bundle)\b/i, label: "gift card for free", w: 12 },
        { re: /\b(?:mystery box|giveaway|promo code winner|loyalty (?:reward|offer|program reward)|consumer rewards?)\b/i, label: "giveaway", w: 10 },
        { re: /(?:लॉटरी|इनाम|बधाई)[^।]{0,40}(?:जीत|मिल)|\b(?:lottery|inaam|lucky draw)\b[^.]{0,30}\b(?:jeet|jeeta|mila)\w*/i, label: "you have won", w: 12 },
        { re: /\b(?:processing fee|handling charges|customs duty|tax) [^.]{0,40}\b(?:to release|to claim|before delivery)\b/i, label: "fee to release the prize", w: 12 },
        { re: /\b(?:gift (?:card|voucher) worth|iphone|smartphone)\b[^.]{0,40}\b(?:won|winner|selected)\b/i, label: "high-value gift lure", w: 8 }
      ]
    },
    {
      key: "invest",
      name: "Investment or crypto fraud",
      weight: 1,
      nextStep: "Guaranteed returns do not exist. Check any adviser on SEBI's registry, never send money to a wallet address from a chat, and treat 'daily profit' plans as theft.",
      patterns: [
        { re: /\b(?:guaranteed|assured|risk[- ]free)\s+(?:returns?|profit|income)\b/i, label: "guaranteed returns", w: 12 },
        { re: /\b(?:double your (?:money|investment)|multiply your money)\b/i, label: "double your money", w: 12 },
        { re: /\b(?:\d+(?:\.\d+)?\s*%\s*(?:daily|per day|weekly|monthly))\b/i, label: "fixed daily/weekly return", w: 11 },
        { re: /\b(?:crypto|bitcoin|usdt|ethereum|binance|wallet address|seed phrase)\b/i, label: "crypto transfer", w: 7 },
        { re: /\b(?:trading signals?|telegram (?:group|channel)|premium (?:group|tips)|portfolio manager)\b/i, label: "signals group", w: 7 },
        { re: /\b(?:verify|validate|secure|synchroni[sz]e|restore|connect|update)\b[^.]{0,20}\b(?:your )?(?:\w+ )?wallet\b|\bwallet\b[^.]{0,40}\b(?:has not (?:yet )?been verified|suspended|verification)\b/i, label: "verify your wallet", w: 13 },
        { re: /\b(?:private|secret|recovery|seed|12|24)[- ](?:or 24-)?(?:word )?(?:wallet |recovery )?phrase\b/i, label: "asks about the recovery phrase", w: 12 },
        { re: /\b(?:airdrop|claim (?:your )?(?:tokens?|usdc|usdt|btc|eth|nft)|mint (?:your|now)|token (?:launch|presale))\b/i, label: "token giveaway", w: 11 },
        { re: /\b(?:you (?:have )?(?:earned|received)|funded with|withdraw(?:al|ing)?|auszahlung|balance|transfer)\b[^.]{0,40}\b\d+(?:[.,]\d+)?\s*(?:btc|bitcoins?|eth|usdt)\b/i, label: "crypto you never owned", w: 13 },
        { re: /\b(?:invest|deposit)\s+(?:₹|rs\.?|inr)?\s*[\d,]{3,}\b[^.]{0,40}\b(?:profit|return)\b/i, label: "deposit-to-profit pitch", w: 9 }
      ]
    },
    {
      key: "courier",
      name: "Fake courier or delivery message",
      weight: 1.2,
      nextStep: "Track a parcel only on the courier's own website with the number you were actually given. No courier, customs office or India Post collects a fee through a link or a UPI ID.",
      patterns: [
        { re: /\b(?:parcel|package|shipment|consignment)\b[^.]{0,60}\b(?:held|customs|clearance|undeliverable|failed delivery|returned)\b/i, label: "parcel held or undeliverable", w: 10 },
        { re: /\b(?:redelivery|re-delivery|clearance|handling|customs)\s*(?:fee|charge|amount)\b/i, label: "fee to release the parcel", w: 12 },
        { re: /\b(?:india post|speed post|dtdc|blue ?dart|delhivery|ekart|dhl|fedex|ups|aramex)\b/i, label: "courier brand named", w: 5 },
        { re: /\b(?:pay|settle)\b[^.]{0,30}\b(?:within|in)\s*\d+\s*(?:hours|hrs|days)\b/i, label: "deadline to pay", w: 7 },
        { re: /\btracking (?:id|number|code)\b[^.]{0,40}\b(?:click|link|here)\b/i, label: "tracking link", w: 5 }
      ]
    },
    {
      key: "bank",
      name: "Bank, KYC or UPI refund scam",
      weight: 1.35,
      nextStep: "A bank never asks for KYC, a PIN, an OTP or a UPI collect approval through a link or a call. Check any request inside your own bank app, and decline a collect request you did not start.",
      patterns: [
        { re: /\b(?:kyc|re-?kyc|know your customer)\b/i, label: "KYC", w: 9 },
        { re: /(?:केवाईसी|के वाई सी)/i, label: "KYC", w: 9 },
        { re: /\b(?:khata|account|card|yono|sim)\b[^.]{0,40}\b(?:band|block) (?:ho|kar|kiya|ho gaya|hone)\b/i, label: "account will be frozen", w: 12 },
        { re: /(?:खाता|कार्ड|अकाउंट|सिम)[^।]{0,40}(?:बंद|ब्लॉक)/i, label: "account will be frozen", w: 12 },
        { re: /\b(?:pan|aadhaar|aadhar|kyc)\b[^.]{0,25}\b(?:update|link|verify)\b[^.]{0,20}\b(?:kar(?:e|en|ein|o)|karein|now|today|turant|immediately)\b/i, label: "update PAN or KYC now", w: 12 },
        { re: /\b(?:net ?banking|yono|mobile banking)\b[^.]{0,30}\b(?:is |has been |will be )?(?:locked|blocked|suspended|deactivated|expired?)\b/i, label: "netbanking is locked", w: 13 },
        { re: /\b(?:otp|pin)\b[^.]{0,20}\b(?:batao|bataiye|batayein|bata do|bhejo|share karo|share karein)\b|(?:ओटीपी|पिन)[^।]{0,20}(?:बताएं|बताइए|भेजें)/i, label: "asks to share an OTP", w: 14 },
        { re: /\breward points?\b[^.]{0,50}\b(?:expir\w+|redeem)\b/i, label: "reward points expiring", w: 9 },
        { re: /\b(?:upi|gpay|google pay|phonepe|paytm|bhim|vpa|collect request)\b/i, label: "UPI app named", w: 8 },
        { re: /\b(?:account|card)\b[^.]{0,40}\b(?:will be (?:frozen|blocked|suspended)|blocked)\b/i, label: "account will be frozen", w: 11 },
        { re: /\b(?:refund|reversal|cashback)\b[^.]{0,50}\b(?:share|enter|confirm|approve|accept)\b/i, label: "refund that needs approval", w: 12 },
        { re: /\b(?:rbi|reserve bank|npci|income tax refund)\b/i, label: "regulator named", w: 7 },
        { re: /\b(?:approve|accept) (?:the |this )?(?:upi )?(?:collect |payment )?request\b/i, label: "asks to approve a request", w: 14, needs: MONEY_IN },
        { re: /\benter (?:your )?upi (?:pin|m-?pin)\b/i, label: "asks for the UPI PIN", w: 14 },
        { re: /\bscan (?:this |the |below )?qr\b[^.]{0,90}\b(?:refund|payment|amount|upi|receive|credit|collect)\b/i, label: "scan a QR to receive money", w: 12 },
        { re: /\bshare (?:the )?otp\b/i, label: "asks to share an OTP", w: 14 },
        { re: /\b(?:debit|credit) card\b[^.]{0,40}\b(?:expiry|cvv|pin)\b/i, label: "asks for card details", w: 12 }
      ]
    },
    {
      key: "techsupport",
      name: "Tech support scam",
      weight: 1,
      nextStep: "Microsoft, Apple and your bank never cold-call or cold-email about a virus. Close the page, do not install AnyDesk or TeamViewer for a stranger, and run your own security software.",
      patterns: [
        { re: /\b(?:microsoft|windows|apple|mac|google)\s*(?:support|security|defender|technician)\b/i, label: "vendor support claimed", w: 9 },
        { re: /\b(?:your (?:computer|device|pc)|this (?:computer|device))\b[^.]{0,50}\b(?:infected|virus|compromised|at risk)\b/i, label: "device is infected", w: 12 },
        { re: /\b(?:call|dial)\b[^.]{0,40}\b(?:\+?\d[\d\s-]{8,})\b/i, label: "call this number", w: 8 },
        { re: /\b(?:anydesk|teamviewer|remote (?:access|desktop)|screen sharing)\b/i, label: "remote access tool", w: 13 },
        { re: /\b(?:subscription|licence|license)\b[^.]{0,40}\b(?:expired|renew)\b[^.]{0,40}\b(?:₹|rs\.?|inr|\$)\s*[\d,]{2,}/i, label: "renewal charge lure", w: 8 }
      ]
    },
    {
      key: "suspension",
      name: "Account suspension threat",
      weight: 1,
      nextStep: "Log in by typing the address yourself, never through the link. If an account is genuinely at risk, the provider's own app or website will say so.",
      patterns: [
        { re: /\b(?:account|profile|page)\b[^.]{0,40}\b(?:will be|has been|is being)\s*(?:suspended|disabled|deactivated|locked|closed)\b/i, label: "account will be suspended", w: 11 },
        { re: /\b(?:verify|confirm|restore|reactivate)\b[^.]{0,30}\b(?:your )?(?:account|identity|access)\b/i, label: "verify your account", w: 8 },
        { re: /\b(?:within|in)\s*(?:24|48|12)\s*hours\b/i, label: "short deadline", w: 7 },
        { re: /\b(?:final (?:warning|notice)|last (?:warning|chance)|failure to (?:comply|act))\b/i, label: "final warning", w: 9 },
        { re: /\b(?:unusual (?:activity|sign[- ]?in)|new (?:login|sign[- ]?in) (?:attempt|detected))\b/i, label: "unusual activity", w: 6 },
        { re: /\b(?:photos?|files|videos?|cloud|storage|icloud)\b[^.]{0,50}\b(?:will be (?:deleted|removed|lost)|be deleted|locked|is full|almost full)\b/i, label: "your files will be deleted", w: 12 },
        { re: /\b(?:mail ?box|quota|inbox|e-?mail account)\b[^.]{0,50}\b(?:is full|almost full|reached|exceeded|limit|upgrade|shut ?down|deactivat\w+)\b/i, label: "mailbox is full", w: 12 },
        { re: /\bpayment (?:was |has been |is |attempt )?(?:declined|failed|failure)\b/i, label: "payment declined", w: 9 },
        { re: /\b(?:phone number change|change (?:your )?phone number|number change request|update the phone number)\b/i, label: "phone number change", w: 9 },
        { re: /\b(?:senha|conta|cart[aã]o|cadastro|acesso|cpf)\b[^.]{0,50}\b(?:expir\w+|bloquead[oa]|suspens[oa]|desconect\w+|irregular|pendente|cancelad[oa])\b/i, label: "conta bloqueada (Portuguese)", w: 12 },
        { re: /\b(?:fatura|d[eé]bito|boleto|pagamento|ped[aá]gio|cobran[cç]a)\b[^.]{0,40}\b(?:em aberto|pendente|vencid[oa]|n[aã]o pag[oa]|atraso)\b/i, label: "fatura em aberto (Portuguese)", w: 12 },
        { re: /\b(?:seus|saldo|valor|pontos)\b[^.]{0,40}\b(?:pontos|expiram|liberado|bloqueado|resgat\w+|dispon[ií]vel)\b/i, label: "pontos expiram (Portuguese)", w: 12 },
        { re: /\b(?:cuenta|contrase[nñ]a|tarjeta|paquete|env[ií]o)\b[^.]{0,50}\b(?:bloquead[oa]|suspendid[oa]|caducad[oa]|pendiente|retenid[oa]|verificar)\b/i, label: "cuenta bloqueada (Spanish)", w: 12 },
        { re: /\b(?:konto|passwort|zahlung|paket|sendung|karte)\b[^.]{0,50}\b(?:gesperrt|eingeschr[aä]nkt|abgelaufen|best[aä]tigen|fehlgeschlagen|zur[uü]ckgehalten)\b/i, label: "Konto gesperrt (German)", w: 12 },
        { re: /\b(?:compte|mot de passe|colis|carte|paiement)\b[^.]{0,50}\b(?:bloqu[eé]e?|suspendue?|expir[eé]e?|en attente|v[eé]rifier|refus[eé]e?)\b/i, label: "compte bloque (French)", w: 12 },
        { re: /\b(?:rekening|wachtwoord|pakket|betaling|bankpas)\b[^.]{0,50}\b(?:geblokkeerd|verlopen|opgeschort|bevestig\w*|mislukt|vervalt)\b/i, label: "rekening geblokkeerd (Dutch)", w: 12 }
      ]
    },
    {
      key: "extortion",
      name: "Extortion or sextortion",
      weight: 1.1,
      nextStep: "Do not pay and do not reply. These are sent in bulk and the claimed recording almost never exists. Change any password you reused, turn on two-factor authentication, and report it.",
      patterns: [
        { re: /\b(?:i (?:have|recorded|hacked)|we (?:have|recorded))\b[^.]{0,60}\b(?:webcam|web cam|camera|screen|contacts|password)\b/i, label: "claims access to your device", w: 13 },
        { re: /\b(?:intimate|private|explicit|sexual)\s*(?:video|photos?|footage|recording)\b/i, label: "intimate footage claimed", w: 14 },
        { re: /\b(?:pay|send)\b[^.]{0,40}\b(?:bitcoin|btc|usdt|crypto|wallet)\b/i, label: "payment in crypto", w: 12 },
        { re: /\b(?:you have|within)\s*\d+\s*(?:hours|hrs)\b[^.]{0,40}\b(?:pay|transfer|leak|send)\b/i, label: "countdown to pay", w: 11 },
        { re: /\b(?:your (?:contacts|friends|family) will (?:see|receive)|i will (?:send|share|leak) (?:it|the video))\b/i, label: "threat to publish", w: 13 },
        { re: /\b(?:i know your password|your password is)\b/i, label: "claims to know your password", w: 12 }
      ]
    },
    {
      key: "govt",
      name: "Fake government or tax notice",
      weight: 1.1,
      nextStep: "Government notices arrive by post or inside the department's own portal. Check the department's website yourself; no tax refund, challan or Aadhaar action is completed through a link in a message.",
      patterns: [
        { re: /\b(?:income tax|it department|it notice|tds|form 16|tax refund)\b/i, label: "income tax", w: 8 },
        { re: /\b(?:e-?challan|traffic challan|motor vehicle|parivahan)\b/i, label: "traffic challan", w: 11 },
        { re: /\b(?:aadhaar|pan)\b[^.]{0,40}\b(?:suspended|blocked|deactivated|link(?:ed)?|update)\b/i, label: "Aadhaar or PAN action", w: 11 },
        { re: /\b(?:court (?:notice|summons)|legal action|fir|non-bailable|arrest warrant)\b/i, label: "legal threat", w: 11 },
        { re: /\b(?:gst|gstin|epfo|esic)\b[^.]{0,40}\b(?:notice|due|penalty)\b/i, label: "statutory notice", w: 8 },
        { re: /\b(?:pay|settle)\b[^.]{0,30}\b(?:penalty|fine|challan|due)\b[^.]{0,40}\b(?:link|here|online)\b/i, label: "pay the fine by link", w: 12 }
      ]
    },
    {
      key: "gambling",
      name: "Casino or betting lure",
      weight: 1.1,
      nextStep: "Do not sign up or deposit. Sites advertised this way take deposits and refuse withdrawals, and most are illegal in India.",
      patterns: [
        { re: /\b(?:casinos?|betting|satta|matka|slots?|roulette|spins?)\b[^.]{0,60}\b(?:bonus|free|gratis|deposit|win|jackpot|bonos?|code)\b|\b(?:bonus|free|gratis|deposit|\d+)\b[^.]{0,40}\b(?:casino|spins|slots|giros|freispiele)\b/i, label: "casino bonus", w: 13 },
        { re: /\b(?:no deposit|zonder storting|ohne einzahlung|keine einzahlung|sem dep[oó]sito|sin dep[oó]sito|sans d[eé]p[oô]t)\b/i, label: "no deposit needed", w: 9 },
        { re: /\b(?:welcome|sign[- ]?up|welkomst|willkommens?)\s?bonus\b/i, label: "welcome bonus", w: 8 },
        { re: /\b(?:online )?casino\b/i, label: "casino", w: 7 }
      ]
    },
    {
      key: "dating",
      name: "Dating or romance lure",
      weight: 1.1,
      nextStep: "Do not reply or pay to read messages. Profiles sent this way are written by the site or by someone who will later ask for money or pictures.",
      patterns: [
        { re: /\b(?:lonely|single|ukrainian|russian|hot|sexy|mature)\s+(?:wom[ae]n|girls?|ladies|singles|moms?)\b/i, label: "women waiting to meet you", w: 11 },
        { re: /\b(?:looking for|seeking|want|find)\s+(?:a |an |some )?(?:lover|hookup|casual (?:sex|dating)|affair|fling)\b|\bsex dating\b/i, label: "looking for a lover", w: 13 },
        { re: /\b(?:zoek(?:t|en)?|op zoek naar)\b[^.]{0,40}\b(?:contact|man|vrouw|date|relatie|minnaar)\b|\b(?:daten|date prikken|afspreken|durf jij)\b/i, label: "looking for contact", w: 12 },
        { re: /\b(?:suche|sucht)\b[^.]{0,30}\b(?:mann|frau|kontakt|beziehung|aff[aä]re)\b/i, label: "looking for contact", w: 12 },
        { re: /\b(?:private message|priv[eé]bericht|private nachricht)\b[^.]{0,40}\b(?:from|van|von)\b/i, label: "private message waiting", w: 7 }
      ]
    },
    {
      key: "loan",
      name: "Fake loan offer",
      weight: 1.1,
      nextStep: "Do not pay a fee or share documents. Check the lender on RBI's list, and never install a loan app from a link: fake ones copy your contacts and photos to threaten you.",
      patterns: [
        { re: /\b(?:loans?|credit (?:card|limit)|empr[eé]stimo|pr[eé]stamo|kredit)\b[^.]{0,50}\b(?:approved|pre-?approved|instant(?:ly)?|waiting|guaranteed|without (?:documents|cibil)|aprovado|hoje|aprobado|sofort)\b/i, label: "loan already approved", w: 12 },
        { re: /\b(?:pre-?approved|instant|get (?:a|your)|apply for)\b[^.]{0,30}\b(?:loan|\$?[\d,]+ credit limit)\b/i, label: "instant loan", w: 10 },
        { re: /\bloans?\b[^.]{0,20}(?:@|at)\s*\d+(?:\.\d+)?\s*%/i, label: "loan at a low rate", w: 12 },
        { re: /\b(?:no (?:credit check|cibil)|bad credit|low cibil)\b/i, label: "no credit check", w: 9 }
      ]
    },
    {
      key: "arrest",
      name: "Digital arrest scam",
      weight: 1.3,
      nextStep: "There is no such thing as a digital arrest. No police force, CBI, ED, customs or court questions anyone on a video call or takes money to clear a name. Hang up, tell someone you trust, and report it on 1930.",
      patterns: [
        { re: /\bdigital(?:ly)? arrest(?:ed)?\b|डिजिटल अरेस्ट/i, label: "digital arrest", w: 16, unless: /\b(?:awareness|beware of|no such thing as|stay safe from|what is)\b/i },
        { re: /\b(?:cbi|ncb|narcotics|enforcement directorate|cyber ?(?:crime|cell)|customs|trai|police|crime branch)\b[^.]{0,60}\b(?:officer|department|inspector|calling|case|notice|investigation)\b/i, label: "claims to be police or an agency", w: 7 },
        { re: /\b(?:parcel|package|courier|aadhaar|sim|account)\b[^.]{0,80}\b(?:drugs?|mdma|narcotics|illegal|money laundering|contraband)\b/i, label: "your name is tied to a crime", w: 12 },
        { re: /\b(?:join|stay on|come on|attend)\b[^.]{0,30}\b(?:skype|video call|zoom|whatsapp call)\b/i, label: "stay on a video call", w: 9, needs: /\b(?:police|cbi|arrest|warrant|officer|court|customs|case)\b/i },
        { re: /\b(?:do not|don'?t|dont) (?:tell|inform|contact|disclose (?:this )?to)\b[^.]{0,20}\b(?:anyone|anybody|family|bank)\b/i, label: "told to keep it secret", w: 10 },
        { re: /\b(?:arrest warrant|non[- ]bailable|warrant (?:has been )?issued)\b|गिरफ्तारी वारंट|गिरफ़्तारी/i, label: "arrest warrant", w: 11 }
      ]
    },
    {
      key: "utility",
      name: "Electricity or gas disconnection scam",
      weight: 1.3,
      nextStep: "Do not call the number in the message. Check the bill in your electricity board's own app or on the number printed on an old bill. No board cuts supply the same night over a text.",
      patterns: [
        { re: /\b(?:electricity|power|light|bijli|gas)\b[^.]{0,60}\b(?:disconnect(?:ed|ion)?|cut(?: off)?|kat (?:jay?ega|jay?egi|diya jay?ega)|band ho)\b/i, label: "supply will be cut", w: 13 },
        { re: /(?:बिजली|गैस)[^।]{0,60}(?:काट|कट जाए|बंद)/i, label: "supply will be cut", w: 13 },
        { re: /\b(?:previous|last) month(?:'s)? bill\b[^.]{0,30}\bnot (?:been )?(?:updated|paid)\b/i, label: "last bill not updated", w: 10 },
        { re: /\b(?:electricity|power|bijli|lineman)\b[^.]{0,20}\b(?:officer|adhikari|department)\b|बिजली (?:अधिकारी|विभाग)|अधिकारी (?:को|से)[^।]{0,20}(?:कॉल|संपर्क)/i, label: "call the officer", w: 8 },
        { re: /\b(?:tonight|aaj raat)\b|आज रात/i, label: "tonight", w: 5 }
      ]
    },
    {
      key: "apk",
      name: "Fake app install (APK) scam",
      weight: 1.3,
      nextStep: "Do not install it. An app file sent in a message can read your OTPs and drain your account. Banks and government schemes publish apps only on the Play Store or App Store.",
      patterns: [
        { re: /\b[\w-]+\.apk\b/i, label: "app file sent in a message", w: 14 },
        { re: /\b(?:install|download)\b[^.]{0,30}\b(?:app|application|apk)\b[^.]{0,40}\b(?:receive|claim|get|update|kyc|verify|payment|subsidy)\b/i, label: "install an app to get money", w: 9 },
        { re: /\b(?:pm[- ]?kisan|pm awas|ladli behna|ayushman|subsidy|yojana)\b|(?:योजना|सब्सिडी)/i, label: "government scheme named", w: 6 },
        { re: /\b(?:shaadi|wedding|marriage)\b[^.]{0,30}\b(?:invitation|card|invite)\b[^.]{0,30}\.apk/i, label: "wedding card as an app", w: 14 }
      ]
    },
    {
      key: "family",
      name: "Fake family or friend emergency",
      weight: 1.2,
      nextStep: "Call the person on the number you already have for them. If you cannot reach them, ask a question only they could answer before sending anything.",
      patterns: [
        { re: /\b(?:this is my (?:new|temporary) (?:number|phone)|my phone (?:is |got )?(?:broke|broken|lost|damaged)|lost my phone|naya number)\b/i, label: "new number, old phone gone", w: 10 },
        { re: /\b(?:hi|hello|hey) (?:mum|mom|dad|papa|mummy|uncle|aunty)\b/i, label: "family greeting", w: 5 },
        { re: /\b(?:accident|hospital|police station|emergency)\b[^.]{0,80}\b(?:send|transfer|need|bhej(?:o|do)?)\b[^.]{0,30}(?:money|paise|rs|\u20b9|urgent)/i, label: "emergency that needs money", w: 13 },
        { re: /\b(?:send|transfer|pay|lend|bhej)\w*\b[^.]{0,40}\b(?:urgent(?:ly)?|right now|abhi|immediately)\b/i, label: "send money now", w: 6 }
      ]
    }
  ];
  var MIN_SCORE = 10;
  function quoteFor(text, re) {
    const m = text.match(re);
    if (!m) return "";
    const idx = Math.max(0, m.index - 50);
    const snippet = text.slice(idx, m.index + m[0].length + 50).replace(/\s+/g, " ").trim();
    return snippet.length > 200 ? snippet.slice(0, 200) + "\u2026" : snippet;
  }
  function detectScams(parts) {
    const subject = String(parts.subject || "").replace(/^\((?:screenshot|message|no subject)\)$/, "");
    const body = String(parts.bodyText || "");
    const text = `${subject}
${body}`;
    const scored = [];
    for (const cat of CATEGORIES) {
      const hits = [];
      let raw = 0;
      for (const p of cat.patterns) {
        if (!p.re.test(text)) continue;
        if (p.needs && !p.needs.test(text)) continue;
        if (p.unless && p.unless.test(text)) continue;
        hits.push({ label: p.label, weight: p.w, quote: quoteFor(text, p.re) });
        raw += p.w;
      }
      if (!hits.length) continue;
      const score = Math.round(raw * cat.weight);
      if (score < MIN_SCORE) continue;
      scored.push({
        key: cat.key,
        name: cat.name,
        score,
        hits: hits.sort((a, b) => b.weight - a.weight),
        nextStep: cat.nextStep,
        // Two independent hits, or one that is decisive on its own.
        strong: hits.length >= 2 || hits.some((h) => h.weight >= 12)
      });
    }
    scored.sort((a, b) => b.score - a.score);
    const primary = scored.length && scored[0].strong ? scored[0] : null;
    return { primary, all: scored.slice(0, 4) };
  }

  // core/netrep.js
  function ipv4ToInt(ip) {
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
  var HOSTING_CIDRS = [
    // Amazon AWS / CloudFront
    "3.0.0.0/8",
    "13.32.0.0/15",
    "13.224.0.0/14",
    "18.0.0.0/8",
    "34.192.0.0/10",
    "35.152.0.0/13",
    "52.0.0.0/8",
    "54.0.0.0/8",
    // Google Cloud / Google
    "34.64.0.0/10",
    "35.184.0.0/13",
    "35.192.0.0/12",
    "35.208.0.0/12",
    "104.154.0.0/15",
    "104.196.0.0/14",
    "130.211.0.0/22",
    "146.148.0.0/17",
    // Microsoft Azure
    "13.64.0.0/11",
    "20.0.0.0/8",
    "40.64.0.0/10",
    "40.74.0.0/15",
    "51.104.0.0/13",
    "52.96.0.0/12",
    "104.40.0.0/13",
    // DigitalOcean
    "104.131.0.0/16",
    "159.89.0.0/16",
    "167.99.0.0/16",
    "165.227.0.0/16",
    "138.197.0.0/16",
    "206.189.0.0/16",
    "143.198.0.0/16",
    "164.90.0.0/16",
    // Linode / Akamai
    "45.33.0.0/17",
    "45.56.0.0/17",
    "96.126.96.0/19",
    "172.104.0.0/15",
    "139.162.0.0/16",
    // Vultr / Choopa
    "45.32.0.0/16",
    "108.61.0.0/16",
    "149.28.0.0/16",
    "207.246.64.0/18",
    // Hetzner
    "5.9.0.0/16",
    "78.46.0.0/15",
    "88.99.0.0/16",
    "116.202.0.0/16",
    "159.69.0.0/16",
    "176.9.0.0/16",
    // OVH
    "51.38.0.0/16",
    "54.36.0.0/15",
    "137.74.0.0/16",
    "145.239.0.0/16",
    "149.202.0.0/16",
    // Contabo
    "5.189.128.0/18",
    "144.91.64.0/18",
    "173.212.192.0/18",
    // Oracle Cloud
    "130.61.0.0/16",
    "132.145.0.0/16",
    "140.238.0.0/16",
    "150.136.0.0/16",
    "152.67.0.0/16",
    // Alibaba Cloud
    "47.74.0.0/15",
    "47.88.0.0/16",
    "8.208.0.0/12",
    // Cloudflare and Fastly (CDN address space)
    "104.16.0.0/13",
    "172.64.0.0/13",
    "151.101.0.0/16",
    "199.232.0.0/16",
    // Bulk mail providers commonly abused
    "167.89.0.0/17",
    "198.37.144.0/20",
    "209.61.151.0/24"
  ];
  var HOSTING_RANGES = HOSTING_CIDRS.map(cidrToRange).filter(Boolean);
  var HOSTING_HOST_PATTERNS = [
    /amazonaws\.com$/i,
    /compute\.amazonaws/i,
    /googleusercontent\.com$/i,
    /1e100\.net$/i,
    /cloudapp\.(?:azure|net)$/i,
    /azure\.com$/i,
    /digitalocean/i,
    /linode/i,
    /vultr/i,
    /ovh\.(?:net|com)$/i,
    /hetzner/i,
    /contabo/i,
    /oraclecloud/i,
    /aliyun/i,
    /tencentyun/i,
    /hostinger/i,
    /namecheap/i,
    /vps/i,
    /dedicated/i,
    /server\d+\./i,
    /^ip-?\d+[-.]\d+[-.]\d+[-.]\d+/i,
    /sendgrid/i,
    /mailgun/i,
    /sparkpost/i,
    /mailchimp/i,
    /sendinblue/i,
    /brevo/i
  ];
  var RESIDENTIAL_HOST_PATTERNS = [
    /dynamic/i,
    /\bdsl\b/i,
    /\bppp\b/i,
    /broadband/i,
    /\bcable\b/i,
    /\bpool\b/i,
    /\bdhcp\b/i,
    /\bres\./i,
    /customer/i,
    /^cust/i,
    /\bhome\b/i,
    /adsl/i,
    /dial-?up/i,
    /static-\d+/i,
    /\buser\b/i,
    /wireless/i,
    /mobile/i,
    /\b4g\b/i,
    /\b5g\b/i
  ];
  function classifyIp(ip, host = "") {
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
  var RISKY_TLDS = /* @__PURE__ */ new Set([
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    // free registrations
    "top",
    "xyz",
    "click",
    "link",
    "buzz",
    "icu",
    "cam",
    "rest",
    "fit",
    "cfd",
    "sbs",
    "monster",
    "quest",
    "lol",
    "autos",
    "bond",
    "beauty",
    "hair",
    "makeup",
    "skin",
    "zip",
    "mov",
    "country",
    "stream",
    "download",
    "racing",
    "win",
    "loan",
    "review",
    "party",
    "science",
    "gdn",
    "work",
    "men",
    "date",
    "faith",
    "trade",
    "webcam",
    "accountant",
    "cricket",
    "ren",
    "mom",
    "boats",
    "info",
    "biz",
    "su",
    "cc",
    "ws"
  ]);
  function tldOf(host) {
    const parts = String(host || "").toLowerCase().replace(/\.$/, "").split(".");
    return parts.length > 1 ? parts[parts.length - 1] : "";
  }
  function isRiskyTld(host) {
    return RISKY_TLDS.has(tldOf(host));
  }
  function hostShape(host) {
    const h = String(host || "").toLowerCase();
    const out = [];
    if (!h) return out;
    const labels = h.split(".").filter(Boolean);
    if (labels.length >= 5) out.push(`${labels.length} labels deep`);
    const regLabel = labels.length >= 2 ? labels[labels.length - 2] : labels[0] || "";
    if (regLabel.length >= 24) out.push(`registrable label is ${regLabel.length} characters`);
    const hyphens = (regLabel.match(/-/g) || []).length;
    if (hyphens >= 2) out.push(`${hyphens} hyphens in the registrable label`);
    const digits2 = (regLabel.match(/\d/g) || []).length;
    if (digits2 >= 3) out.push(`${digits2} digits in the registrable label`);
    if (/^(?:[a-z0-9]{1,3}-){3,}/.test(regLabel)) out.push("dash-separated keyword chain");
    return out;
  }
  function looksInternalRelay(host) {
    const h = String(host || "").toLowerCase().trim();
    if (!h) return false;
    if (h === "localhost" || h === "unknown") return true;
    if (/\.(?:local|internal|intranet|lan|corp|home|localdomain)$/.test(h)) return true;
    if (/^(?:mail|smtp|mx|relay|exchange|gw|gateway|webmail|localhost)$/.test(h)) return true;
    if (/^(?:internal|corp|intranet)[-.]/.test(h)) return true;
    return false;
  }

  // core/transport.js
  function headerEvidence(header, note) {
    if (!header) return null;
    return {
      kind: "header",
      header: header.rawName || header.name,
      line: header.line,
      endLine: header.endLine,
      text: header.rawLines.map((l) => l.text).join("\n"),
      lines: header.rawLines.map((l) => l.n),
      note: note || ""
    };
  }
  function receivedTime(value) {
    const m = String(value || "").match(/;\s*([^;]+)$/);
    const raw = (m ? m[1] : String(value || "")).trim();
    if (!raw) return null;
    const cleaned = raw.replace(/\s*\([^)]*\)\s*$/, "");
    const t = Date.parse(cleaned);
    return Number.isFinite(t) ? t : null;
  }
  function headerTime(value) {
    if (!value) return null;
    const t = Date.parse(String(value).replace(/\s*\([^)]*\)\s*$/, "").trim());
    return Number.isFinite(t) ? t : null;
  }
  var GAP_MS = 45 * 60 * 1e3;
  var INVERSION_MS = 2 * 60 * 1e3;
  var DATE_SKEW_MS = 24 * 60 * 60 * 1e3;
  function minutes(ms) {
    const m = Math.round(ms / 6e4);
    if (m < 120) return `${m} minutes`;
    const h = Math.round(m / 60);
    if (h < 48) return `${h} hours`;
    return `${Math.round(h / 24)} days`;
  }
  function analyzeTransport(parsed) {
    const hops = parsed.received || [];
    const hits = [];
    const times = hops.map((h) => receivedTime(h.value ?? h.header?.value ?? ""));
    const ips = hops.map((h) => h.ip || "");
    const classes = hops.map((h, i) => classifyIp(ips[i], h.from));
    if (hops.length === 1) {
      hits.push({
        key: "receivedSingleHop",
        category: "transport",
        title: "Only one Received hop",
        detail: "The message was handed over in a single hop. A sender with its own mail infrastructure normally shows at least an outbound relay and the receiving server, so a lone hop points at a single scripted sender.",
        evidence: headerEvidence(hops[0].header, "the only hop")
      });
    }
    let gapReported = false;
    let inversionReported = false;
    for (let i = 0; i < times.length - 1; i++) {
      const newer = times[i];
      const older = times[i + 1];
      if (newer == null || older == null) continue;
      const delta = newer - older;
      if (delta > GAP_MS && !gapReported) {
        gapReported = true;
        hits.push({
          key: "receivedTimeGap",
          category: "transport",
          title: `Received hops are ${minutes(delta)} apart`,
          detail: `The message sat for about ${minutes(delta)} between two relays (${hops[i + 1].from || "unknown"} and ${hops[i].from || "unknown"}). Long holds are common when a message is queued by a compromised mailbox or a slow open relay, and unusual in direct delivery.`,
          evidence: headerEvidence(hops[i].header, `${minutes(delta)} after the hop below it`)
        });
      }
      if (-delta > INVERSION_MS && !inversionReported) {
        inversionReported = true;
        hits.push({
          key: "receivedDateInversion",
          category: "transport",
          title: "Received timestamps run backwards",
          detail: `A later relay stamped this message ${minutes(-delta)} earlier than the relay before it (${hops[i].from || "unknown"} vs ${hops[i + 1].from || "unknown"}). Clocks drift by seconds, not by ${minutes(-delta)}: the chain was written by something that did not track real handover times.`,
          evidence: headerEvidence(hops[i].header, "stamped earlier than the hop below it")
        });
      }
    }
    const dateHeader = headerTime(parsed.date);
    const firstStamp = times[0];
    if (dateHeader != null && firstStamp != null && Math.abs(firstStamp - dateHeader) > DATE_SKEW_MS) {
      const behind = dateHeader - firstStamp;
      hits.push({
        key: "dateHeaderSkew",
        category: "transport",
        title: `Date header is ${minutes(Math.abs(behind))} ${behind > 0 ? "ahead of" : "behind"} the first relay stamp`,
        detail: `The sender's Date header and the receiving server's first Received stamp disagree by about ${minutes(Math.abs(behind))}. A sender whose clock is that far out is usually a scripted or misconfigured sender rather than a real mail system.`,
        evidence: headerEvidence(parsed.dateHeader, `Date: ${parsed.date}`)
      });
    }
    const internal = hops.filter((h) => looksInternalRelay(h.from));
    if (internal.length && hops.length > 1) {
      hits.push({
        key: "internalRelayName",
        category: "transport",
        title: `Relay name looks internal: ${internal[0].from}`,
        detail: `One hop is announced as "${internal[0].from}", which is not a public mail hostname. When a message claiming an external origin passes through a host named like that, it was handed in by something on the sender's own network rather than by the domain it names.`,
        evidence: headerEvidence(internal[0].header, `from ${internal[0].from}`)
      });
    }
    const entryIdx = hops.length - 1;
    const entryClass = entryIdx >= 0 ? classes[entryIdx] : { class: "unknown", reason: "" };
    if (entryClass.class === "hosting") {
      hits.push({
        key: "hostingSendingIp",
        category: "transport",
        title: `Message entered from a hosting address (${ips[entryIdx] || "no IP"})`,
        detail: `The earliest hop came from ${ips[entryIdx] || "an unnamed host"}, ${entryClass.reason}. Rented servers are where most one-shot phishing runs, but every bulk sender uses them too, so this only counts against a message that is not authenticated as the domain it claims.`,
        evidence: headerEvidence(hops[entryIdx]?.header, entryClass.reason)
      });
    } else if (entryClass.class === "residential") {
      hits.push({
        key: "residentialSendingIp",
        category: "transport",
        title: `Message entered from a consumer line (${ips[entryIdx] || "no IP"})`,
        detail: `The earliest hop came from ${ips[entryIdx] || "an unnamed host"}, ${entryClass.reason}. An organisation does not send from a home broadband line, so a message claiming to be one and arriving this way was sent by an individual or a compromised machine.`,
        evidence: headerEvidence(hops[entryIdx]?.header, entryClass.reason)
      });
    }
    const summary = {
      hopCount: hops.length,
      timedHops: times.filter((t) => t != null).length,
      entryIp: ips[entryIdx] || "",
      entryClass: entryClass.class,
      entryReason: entryClass.reason,
      hostingIps: ips.filter((ip, i) => ip && classes[i].class === "hosting"),
      residentialIps: ips.filter((ip, i) => ip && classes[i].class === "residential"),
      spanMinutes: times[0] != null && times[times.length - 1] != null ? Math.round((times[0] - times[times.length - 1]) / 6e4) : null
    };
    return { hits, summary };
  }

  // core/content.js
  var QUOTE = 170;
  function quoteAround(text, index, length) {
    const start = Math.max(0, index - 60);
    const end = Math.min(text.length, index + length + 60);
    const snippet = String(text).slice(start, end).replace(/\s+/g, " ").trim();
    return snippet.length > QUOTE ? snippet.slice(0, QUOTE) + "\u2026" : snippet;
  }
  function hit(key, title, detail, evidence, meta = {}) {
    return { key, category: "content", title, detail, evidence, meta };
  }
  function detectPasswordField(html) {
    const m = String(html || "").match(/<input\b[^<>]*\btype\s*=\s*["']?password["']?[^<>]*>/i);
    if (!m) return null;
    return hit(
      "passwordField",
      "Message contains a password field",
      'The HTML body carries an <input type="password"> field. A password box in an email is a login page pasted into a message: whatever is typed into it goes wherever the form points, not to the organisation it imitates.',
      { kind: "text", ref: "body (HTML)", text: quoteAround(html, m.index, m[0].length) }
    );
  }
  function detectExternalForm(html, fromDomain) {
    const forms = [...String(html || "").matchAll(/<form\b[^<>]*\baction\s*=\s*["']([^"']+)["'][^<>]*>/gi)];
    for (const f of forms) {
      const action = f[1].trim();
      if (!action || /^#|^javascript:|^mailto:/i.test(action)) continue;
      let host = "";
      try {
        host = new URL(action, "https://placeholder.invalid").hostname.toLowerCase();
      } catch {
        continue;
      }
      if (!host || host === "placeholder.invalid") continue;
      const sameDomain = fromDomain && (host === fromDomain || host.endsWith("." + fromDomain));
      if (sameDomain) continue;
      return hit(
        "formToExternalHost",
        `Message contains a form that submits to ${host}`,
        `The body includes a <form> whose action points at ${host}, not at the sender's own domain (${fromDomain || "none given"}). A form in an email that posts to a third-party host is collecting whatever is typed into it.`,
        { kind: "url", ref: action, text: quoteAround(html, f.index, f[0].length) },
        { collects: /<input\b[^<>]*\b(?:type\s*=\s*["']?password|name\s*=\s*["']?[^"'<>]*(?:pass|pwd|otp|pin|cvv|card|account|user|login|email))/i.test(String(html).slice(f.index)) }
      );
    }
    return null;
  }
  function detectLoginLure(bodyText) {
    const t = String(bodyText || "");
    const patterns = [
      /\b(?:sign|log)[- ]?in\b[^.]{0,70}\b(?:to (?:view|verify|confirm|continue|unlock|restore|release|read|access|see)|below|here)\b/i,
      /\b(?:verify|confirm|unlock|restore|reactivate|re-?activate)\b[^.]{0,40}\b(?:your )?(?:account|identity|access|profile|mailbox)\b[^.]{0,50}\b(?:click|here|below|link)\b/i,
      /\b(?:click|tap)\b[^.]{0,30}\b(?:to|and)\b[^.]{0,20}\b(?:sign|log)[- ]?in\b/i
    ];
    for (const re of patterns) {
      const m = t.match(re);
      if (m) {
        return hit(
          "loginLure",
          "Message pushes the reader to sign in through a link",
          `The wording asks the reader to sign in or re-verify an account by following a link ("${m[0].slice(0, 80)}"). Genuine providers do send password-reset mail; the difference is whether the sender authenticated as the domain it names, which the auth section answers.`,
          { kind: "text", ref: "body", text: quoteAround(t, m.index, m[0].length) }
        );
      }
    }
    return null;
  }
  var WALLET_PATTERNS = [
    { re: /\bbc1[a-z0-9]{25,62}\b/i, kind: "Bitcoin (bech32)" },
    { re: /\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b/, kind: "Bitcoin (legacy)" },
    { re: /\b0x[a-fA-F0-9]{40}\b/, kind: "Ethereum-style" },
    { re: /\bT[1-9A-HJ-NP-Za-km-z]{33}\b/, kind: "Tron (USDT)" },
    { re: /\b(?:bc1|ltc1)?[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}\b/, kind: "Litecoin-style" }
  ];
  function detectWalletAddress(bodyText) {
    const t = String(bodyText || "");
    for (const p of WALLET_PATTERNS) {
      const m = t.match(p.re);
      if (!m) continue;
      const near = /(pay|send|transfer|deposit|wallet|address|payment|fee|btc|usdt|bitcoin|eth)/i.test(
        quoteAround(t, m.index, m[0].length)
      );
      return {
        hit: hit(
          "walletAddress",
          `Message carries a crypto wallet address (${p.kind})`,
          `A ${p.kind} address appears in the message (${m[0].slice(0, 44)}${m[0].length > 44 ? "\u2026" : ""}). Payments to a wallet address cannot be recalled and the owner cannot be identified, which is why extortion and fake-investment mail ask for one.`,
          { kind: "text", ref: "body", text: quoteAround(t, m.index, m[0].length) }
        ),
        wallet: m[0],
        payingContext: near
      };
    }
    return null;
  }
  function detectBankAccountRequest(bodyText) {
    const t = String(bodyText || "");
    const ifsc = t.match(/\b[A-Z]{4}0[A-Z0-9]{6}\b/);
    const acct = t.match(/\b(?:a\/c|account)\s*(?:no\.?|number)?\s*[:#-]?\s*\d{9,18}\b/i);
    const iban = t.match(/\b[A-Z]{2}\d{2}[A-Z0-9]{10,30}\b/);
    if (ifsc && acct) {
      return hit(
        "paymentAccountRequest",
        "Message gives a bank account and IFSC to pay into",
        `The message supplies an account number and IFSC (${ifsc[0]}) to send money to. Payment instructions delivered by email instead of through an invoice system are the standard shape of invoice and payroll fraud.`,
        { kind: "text", ref: "body", text: quoteAround(t, Math.min(ifsc.index, acct.index), 90) }
      );
    }
    if (iban && /(transfer|payment|remit|pay)/i.test(quoteAround(t, iban.index, iban[0].length))) {
      return hit(
        "paymentAccountRequest",
        "Message gives an IBAN to pay into",
        `The message supplies an IBAN (${iban[0]}) for a payment. Bank details delivered by email, rather than on an invoice you already expected, are the standard shape of invoice fraud.`,
        { kind: "text", ref: "body", text: quoteAround(t, iban.index, iban[0].length) }
      );
    }
    return null;
  }
  var UPI_HANDLES = [
    "okhdfcbank",
    "okicici",
    "oksbi",
    "okaxis",
    "ybl",
    "ibl",
    "axl",
    "paytm",
    "upi",
    "apl",
    "airtel",
    "fbl",
    "jupiteraxis",
    "naviaxis",
    "slc",
    "yesg",
    "okbizaxis",
    "axisb",
    "hsbc",
    "icici",
    "sbi",
    "kotak",
    "idfcbank",
    "barodampay",
    "cnrb",
    "pthdfc",
    "ptaxis",
    "ptsbi",
    "waaxis",
    "wahdfcbank",
    "waicici",
    "wasbi"
  ];
  function detectUpi(bodyText) {
    const t = String(bodyText || "");
    const handleAlt = UPI_HANDLES.join("|");
    const re = new RegExp(`\\b([a-z0-9][a-z0-9._-]{1,40})@(${handleAlt})\\b`, "i");
    const m = t.match(re);
    if (!m) return null;
    return {
      hit: hit(
        "upiVpa",
        `Message carries a UPI ID (${m[1]}@${m[2]})`,
        `The message gives a UPI address to pay or collect from (${m[1]}@${m[2]}). A UPI transfer leaves the account immediately and cannot be reversed, which is why refund and KYC scams route money this way instead of through a bank form.`,
        { kind: "text", ref: "body", text: quoteAround(t, m.index, m[0].length) }
      ),
      vpa: m[0]
    };
  }
  function detectUpiCollect(bodyText) {
    const t = String(bodyText || "");
    const moneyContext = /\b(?:refund|payment|amount|receive|credit|upi|pay|transfer|collect|cashback|money|rupees|rs\.?|inr)\b/i.test(t);
    const patterns = [
      { re: /\b(?:approve|accept|authori[sz]e)\b[^.]{0,30}\b(?:collect|mandate)\b/i, label: "approve a collect request" },
      { re: /\b(?:approve|accept|authori[sz]e)\b[^.]{0,30}\b(?:payment|request)\b/i, label: "approve a collect request", needsReward: true },
      { re: /\b(?:enter|share|type)\b[^.]{0,20}\b(?:upi|m-?pin|pin)\b/i, label: "enter a UPI PIN" },
      { re: /\bscan\b[^.]{0,20}\b(?:qr|code)\b/i, label: "scan a QR code", needsMoney: true },
      { re: /\b(?:money will be|amount will be)\b[^.]{0,40}\b(?:debited|deducted)\b/i, label: "money will be debited" }
    ];
    for (const p of patterns) {
      if (p.needsMoney && !moneyContext) continue;
      if (p.needsReward && !/\b(?:refund|cashback|reversal|reward|prize|receive|credited?|kyc|blocked|bonus)\b/i.test(t)) continue;
      const m = t.match(p.re);
      if (m) {
        return hit(
          "upiCollect",
          `Message asks the reader to ${p.label}`,
          `The wording asks the reader to ${p.label} ("${m[0].slice(0, 70)}"). In UPI, approving a collect request or entering a PIN *sends* money; no refund, cashback or KYC update ever needs it.`,
          { kind: "text", ref: "body", text: quoteAround(t, m.index, m[0].length) }
        );
      }
    }
    return null;
  }
  function detectMacroPrompt(bodyText) {
    const t = String(bodyText || "");
    const m = t.match(/\b(?:enable|allow)\b[^.]{0,30}\b(?:macro|macros|editing|content|active ?x)\b|\bif (?:prompted|asked)\b[^.]{0,40}\b(?:enable|allow)\b/i);
    if (!m) return null;
    return hit(
      "macroPrompt",
      "Message tells the reader to enable macros or editing",
      `The body instructs the reader to enable macros or editing ("${m[0].slice(0, 70)}"). Macro-enabled documents run code on open, so that instruction is the payload's trigger, not a formatting note.`,
      { kind: "text", ref: "body", text: quoteAround(t, m.index, m[0].length) }
    );
  }
  var PHONE_CANDIDATE = /\+?\d[\d\s().-]{6,18}\d/g;
  var CALL_VERB = /\b(?:call|dial|phone|ring|contact|reach)\b/i;
  var PRESSURE = /(immediately|right away|urgent|within \d+ ?(?:minutes|hours)|asap|to (?:avoid|prevent|stop|cancel|unlock|verify|confirm|release|claim)|before your|before it is)/i;
  function digits(s) {
    return String(s || "").replace(/\D/g, "");
  }
  function findPhoneNumbers(text) {
    const t = String(text || "");
    const out = [];
    for (const m of t.matchAll(PHONE_CANDIDATE)) {
      const raw = m[0].trim();
      const n = digits(raw);
      if (n.length < 8 || n.length > 15) continue;
      const start = m.index;
      const end = start + raw.length;
      const before = t.slice(Math.max(0, start - 70), start);
      const after = t.slice(end, end + 70);
      out.push({ raw, digits: n, start, end, context: `${before}${raw}${after}`, nearCallVerb: CALL_VERB.test(before) || CALL_VERB.test(after) });
    }
    return out;
  }
  function detectCallbackPressure(bodyText) {
    const t = String(bodyText || "");
    const candidates = findPhoneNumbers(t).filter((c) => c.nearCallVerb);
    for (const c of candidates) {
      const window = quoteAround(t, c.start, c.end - c.start);
      const pressured = PRESSURE.test(window);
      if (!pressured) continue;
      return {
        hit: hit(
          "callbackPressure",
          `Message pushes a phone callback (${c.raw})`,
          `The message points the reader at a phone number (${c.raw}) and puts a clock on the call. A number supplied by the message is controlled by whoever sent it; the number printed on your own card or statement is the only one worth calling.`,
          { kind: "text", ref: "body", text: window }
        ),
        number: c.raw,
        pressured
      };
    }
    return null;
  }
  function detectChatAppCallback(bodyText) {
    const t = String(bodyText || "");
    const m = t.match(/\b(?:whatsapp|telegram|wa\.me|t\.me|signal)\b[^.]{0,60}(?:\+?\d[\d\s().-]{7,}\d|@[a-z0-9_]{4,})/i) || t.match(/\b(?:message|contact|reach|chat)\b[^.]{0,25}\b(?:us|me|them)?\b[^.]{0,15}\b(?:on|via|through)\b[^.]{0,15}\b(?:whatsapp|telegram)\b/i);
    if (!m) return null;
    return hit(
      "chatAppCallback",
      "Message moves the conversation to WhatsApp or Telegram",
      `The message asks for contact over WhatsApp or Telegram ("${m[0].slice(0, 70)}"). Chat apps are where fake recruitment, fake support and investment fraud run: no audit trail, no company record, and an account that disappears.`,
      { kind: "text", ref: "body", text: quoteAround(t, m.index, m[0].length) }
    );
  }
  function detectQrCode(html, bodyText, attachments = []) {
    const t = String(bodyText || "");
    const h = String(html || "");
    const textHit = t.match(/\b(?:scan|scanning)\b[^.]{0,25}\b(?:qr|code|barcode)\b/i);
    const imgHit = h.match(/<img\b[^<>]*\b(?:src|alt)\s*=\s*["'][^"'<>]*\bqr(?:[-_ ]?code)?\b[^"'<>]*["'][^<>]*>/i);
    const fileHit = attachments.find((a) => /\bqr\b|qrcode/i.test(a.name || ""));
    if (!textHit && !imgHit && !fileHit) return null;
    const what = fileHit ? `the attached image "${fileHit.name}"` : imgHit ? "an embedded image" : "the wording";
    return {
      hit: hit(
        "qrInBody",
        "Message carries a QR code to scan",
        `The message points at a QR code (${what}). A QR code is a link you cannot read before opening it: it hides the destination from mail filters, from link previews, and from you.`,
        textHit ? { kind: "text", ref: "body", text: quoteAround(t, textHit.index, textHit[0].length) } : { kind: "attachment", ref: fileHit?.name || "embedded image", text: (imgHit || "")[0] || "" }
      ),
      hasText: Boolean(textHit),
      file: fileHit?.name || ""
    };
  }
  var ODD_CHARSETS = /* @__PURE__ */ new Set([
    "iso-2022-jp",
    "shift_jis",
    "euc-kr",
    "gb2312",
    "gbk",
    "gb18030",
    "big5",
    "koi8-r",
    "koi8-u",
    "windows-1251",
    "iso-8859-5",
    "tis-620",
    "iso-8859-7",
    "iso-8859-6",
    "iso-8859-8",
    "utf-7"
  ]);
  function detectEncodingAnomalies(parsed, bodyText, html) {
    const out = [];
    const ct = parsed.helpers?.first("content-type")?.value || "";
    const cs = (ct.match(/charset\s*=\s*["']?([\w-]+)/i) || [])[1];
    if (cs && ODD_CHARSETS.has(cs.toLowerCase())) {
      out.push(hit(
        "oddCharset",
        `Message declares an unusual charset (${cs})`,
        `The Content-Type declares charset "${cs}", a legacy or regional encoding that a normal business sender rarely uses and that some filters and mail clients decode differently.`,
        { kind: "header", header: "Content-Type", line: parsed.helpers?.first("content-type")?.line, text: ct }
      ));
    }
    const body = String(parsed.body || "");
    const compact = body.replace(/\s+/g, "");
    if (compact.length > 240 && /^[A-Za-z0-9+/=]+$/.test(compact) && !/[a-z]{4,}/i.test(String(bodyText || ""))) {
      out.push(hit(
        "base64Body",
        "Body is base64 with no readable text",
        "The body is a single base64 blob with no plain text. Content that only decodes in a specific client is a way to show one message to a reader and a different one to a filter.",
        { kind: "text", ref: "body", text: compact.slice(0, 80) + "\u2026" }
      ));
    }
    const entityFlood = (String(html || "").match(/&#x?[0-9a-f]{2,6};/gi) || []).length;
    if (entityFlood >= 40) {
      out.push(hit(
        "entityFlood",
        `Body encodes text as ${entityFlood} HTML entities`,
        `The HTML body writes its text as ${entityFlood} numeric character references. That is a deliberate way to keep words out of a plain-text scan while still rendering normally.`,
        { kind: "text", ref: "body (HTML)", text: `${entityFlood} numeric entities` }
      ));
    }
    return out;
  }
  function detectMixedScript(bodyText, subject = "") {
    const text = `${subject}
${String(bodyText || "")}`;
    const words = text.split(/[\s<>"'/\\()[\]{}]+/).filter((w) => w.length >= 3 && w.length <= 40);
    const bad = [];
    for (const w of words) {
      const hasLatin = /[a-zA-Z]/.test(w);
      const hasCyrGreek = /[\u0370-\u058f]/.test(w);
      if (hasLatin && hasCyrGreek) bad.push(w);
    }
    if (!bad.length) return null;
    const sample = bad[0];
    const idx = text.indexOf(sample);
    return hit(
      "mixedScriptBody",
      `Word mixes Latin and Cyrillic/Greek letters: ${sample}`,
      `The text contains ${bad.length} word${bad.length === 1 ? "" : "s"} that mix Latin letters with Cyrillic or Greek ones (${bad.slice(0, 3).join(", ")}). They render almost identically to the Latin spelling, which is how a lookalike brand name or domain is made to look genuine.`,
      { kind: "text", ref: "body", text: quoteAround(text, idx < 0 ? 0 : idx, sample.length) }
    );
  }
  function detectGenericGreeting(bodyText) {
    const t = String(bodyText || "");
    const m = t.match(/\bdear\s+(?:valued\s+)?(?:customer|user|client|member|cardholder|account holder|sir\s*\/\s*madam|sir or madam|customer)\b/i);
    if (!m) return null;
    return hit(
      "genericGreeting",
      `Generic greeting: "${m[0]}"`,
      `The message opens with "${m[0]}" rather than the reader's name. A sender that actually holds the account has the name on file; bulk impersonation does not.`,
      { kind: "text", ref: "body", text: quoteAround(t, m.index, m[0].length) }
    );
  }
  function detectShouting(subject, bodyText) {
    const out = [];
    const s = String(subject || "").trim();
    const sWords = s.split(/\s+/).filter((w) => /[a-z]/i.test(w));
    const sCaps = sWords.filter((w) => w.length >= 3 && w === w.toUpperCase());
    if (sWords.length >= 3 && sCaps.length / sWords.length >= 0.6) {
      out.push(hit(
        "allCapsSubject",
        "Subject line is in capitals",
        `The subject is written in capitals ("${s.slice(0, 70)}"). Shouting is how bulk pressure mail gets read before it is judged; marketing uses it too, so it is weighted down for bulk senders.`,
        { kind: "text", ref: "subject", text: s.slice(0, 120) }
      ));
    }
    const t = String(bodyText || "");
    const bWords = t.split(/\s+/).filter((w) => /[a-z]/i.test(w) && w.length >= 3);
    const bCaps = bWords.filter((w) => w === w.toUpperCase());
    if (bWords.length >= 20 && bCaps.length >= 8 && bCaps.length / bWords.length >= 0.2) {
      out.push(hit(
        "allCapsBody",
        `Body shouts in capitals (${bCaps.length} words)`,
        `${bCaps.length} of ${bWords.length} words in the body are fully capitalised. Sustained shouting is a pressure device, not how a company writes about an account.`,
        { kind: "text", ref: "body", text: bCaps.slice(0, 6).join(", ") }
      ));
    }
    return out;
  }
  function detectExclamation(bodyText, subject) {
    const text = `${subject || ""}
${bodyText || ""}`;
    const runs = (text.match(/!{2,}/g) || []).length;
    const total = (text.match(/!/g) || []).length;
    if (!runs && total < 4) return null;
    return hit(
      "exclamationRun",
      `Excessive exclamation marks (${total})`,
      `The message uses ${total} exclamation mark${total === 1 ? "" : "s"}${runs ? `, including ${runs} run${runs === 1 ? "" : "s"} of more than one` : ""}. A bank, a courier and a tax department do not punctuate like this.`,
      { kind: "text", ref: "body", text: (text.match(/[^.!?]{0,60}!{2,}[^.!?]{0,20}/) || [""])[0].trim().slice(0, 120) }
    );
  }
  function detectBrandCasing(text) {
    const t = String(text || "");
    const words = [...new Set(t.split(/[\s<>"'/\\()[\]{},;:]+/).filter((w) => w.length >= 4 && w.length <= 24))];
    for (const w of words) {
      if (!/^[A-Za-z0-9.]+$/.test(w)) continue;
      const norm = normaliseLabel(w);
      if (!norm) continue;
      for (const b of BRANDS) {
        const brandNorm = normaliseLabel(b.brand);
        if (brandNorm.length < 4) continue;
        if (norm !== brandNorm) continue;
        if (w.toLowerCase() === b.brand) continue;
        const idx = t.indexOf(w);
        return hit(
          "brandCasingAnomaly",
          `Brand name written to look right but not be right: "${w}"`,
          `"${w}" reads as ${b.name} but is not spelled the way ${b.name} spells it. A brand name built from lookalike characters is used to get past the eye and past exact-match filters at the same time.`,
          { kind: "text", ref: "body", text: quoteAround(t, idx < 0 ? 0 : idx, w.length) }
        );
      }
    }
    return null;
  }
  function detectSpacedLetters(bodyText) {
    const t = String(bodyText || "");
    const m = t.match(/(?:\b[A-Za-z]\s){6,}[A-Za-z]\b/);
    if (!m) return null;
    return hit(
      "spacedLetters",
      "Letters are spaced out to break word matching",
      `Part of the text is written with spaces between every letter ("${m[0].trim().slice(0, 40)}"). It renders as a word to a reader and as separate characters to a filter.`,
      { kind: "text", ref: "body", text: quoteAround(t, m.index, m[0].length) }
    );
  }
  function analyzeContent(ctx) {
    const { parsed, bodyText, askText = bodyText, html, subject, fromDomain, attachments = [] } = ctx;
    const hits = [];
    const facts = { wallets: [], upiIds: [], phones: [], hasPasswordField: false, hasQr: false };
    const pf = detectPasswordField(html);
    if (pf) {
      hits.push(pf);
      facts.hasPasswordField = true;
    }
    const form = detectExternalForm(html, fromDomain);
    if (form) hits.push(form);
    const lure = detectLoginLure(bodyText);
    if (lure) hits.push(lure);
    const wallet = detectWalletAddress(bodyText);
    if (wallet) {
      facts.wallets.push(wallet.wallet);
      if (wallet.payingContext) hits.push(wallet.hit);
    }
    const bank = detectBankAccountRequest(bodyText);
    if (bank) hits.push(bank);
    const upi = detectUpi(bodyText);
    if (upi) {
      facts.upiIds.push(upi.vpa);
      hits.push(upi.hit);
    }
    const collect = detectUpiCollect(askText);
    if (collect) hits.push(collect);
    const macro = detectMacroPrompt(bodyText);
    if (macro) hits.push(macro);
    const call = detectCallbackPressure(bodyText);
    if (call) {
      facts.phones.push(call.number);
      if (call.pressured) hits.push(call.hit);
    }
    const chat = detectChatAppCallback(bodyText);
    if (chat) hits.push(chat);
    const qr = detectQrCode(html, bodyText, attachments);
    if (qr) {
      hits.push(qr.hit);
      facts.hasQr = true;
    }
    for (const h of detectEncodingAnomalies(parsed, bodyText, html)) hits.push(h);
    const mixed = detectMixedScript(ctx.originalText ?? bodyText, subject);
    if (mixed) hits.push(mixed);
    const greeting = detectGenericGreeting(bodyText);
    if (greeting) hits.push(greeting);
    for (const h of detectShouting(subject, bodyText)) hits.push(h);
    const excl = detectExclamation(bodyText, subject);
    if (excl) hits.push(excl);
    const casing = detectBrandCasing(`${subject}
${bodyText}`);
    if (casing) hits.push(casing);
    const spaced = detectSpacedLetters(bodyText);
    if (spaced) hits.push(spaced);
    return { hits, facts };
  }

  // core/knownbad.js
  var KNOWN_BAD = {
    version: "2027-01-01",
    note: "Seed list. Documentation-reserved names and structural fragments only. Extend it with your own feed; the shape is the contract.",
    domains: [
      "paypa1-secure.example",
      "secure-login-verify.example",
      "account-review-center.example",
      "kyc-update-portal.example",
      "parcel-fee-pay.example",
      "sbi-kyc-verify.example"
    ],
    ips: [],
    wallets: [],
    upi: ["refund.collect@okaxis", "kyc.verify@ybl"],
    senders: ["no-reply@mail-delivery92.example"],
    subject: [
      "your account has been limited",
      "final warning: account closure",
      "your parcel is held at customs"
    ],
    paths: [
      "/kyc-verify",
      "/account-verify",
      "/secure-login",
      "/customs-fee",
      "/parcel-fee",
      "/claim-prize",
      "/upi-collect",
      "/wp-content/uploads/session"
    ]
  };
  function normHost(h) {
    return String(h || "").toLowerCase().replace(/\.$/, "");
  }
  function normList(list) {
    return Array.isArray(list) ? list.map((x) => String(x || "").toLowerCase().trim()).filter(Boolean) : [];
  }
  function matchKnownBad(input, list = KNOWN_BAD) {
    const domains = normList(list.domains);
    const ips = normList(list.ips);
    const wallets = normList(list.wallets);
    const upis = normList(list.upi);
    const senders = normList(list.senders);
    const subjects = normList(list.subject);
    const paths = normList(list.paths);
    const hits = [];
    const matched = { domains: [], ips: [], wallets: [], upi: [], senders: [], subject: [], paths: [] };
    const hosts = (input.hosts || []).map(normHost).filter(Boolean);
    if (input.fromDomain) hosts.push(normHost(input.fromDomain));
    for (const h of new Set(hosts)) {
      const hit2 = domains.find((d) => h === d || h.endsWith("." + d));
      if (hit2) matched.domains.push(h);
    }
    if (matched.domains.length) {
      const d = matched.domains[0];
      hits.push({
        key: "knownBadDomain",
        category: "reputation",
        title: `Listed indicator: ${d}`,
        detail: `${d} appears on the indicator list bundled with this build (or one you added to it). A listed host is the strongest single signal the engine can report, short of a confirmed credential form.`,
        evidence: { kind: "url", ref: d, text: `matched list entry: ${d}` }
      });
    }
    for (const ip of (input.ips || []).map((x) => String(x || "").trim())) {
      if (ip && ips.includes(ip.toLowerCase())) matched.ips.push(ip);
    }
    if (matched.ips.length) {
      hits.push({
        key: "knownBadIp",
        category: "reputation",
        title: `Sending IP is on the indicator list: ${matched.ips[0]}`,
        detail: `A relay in this message (${matched.ips.join(", ")}) is a listed indicator.`,
        evidence: { kind: "header", header: "Received", text: matched.ips.join(", ") }
      });
    }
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
        evidence: { kind: "text", ref: "body", text: matched.wallets.join(", ") }
      });
    }
    for (const u of input.upiIds || []) {
      if (u && upis.includes(String(u).toLowerCase())) matched.upi.push(u);
    }
    if (matched.upi.length) {
      hits.push({
        key: "knownBadUpi",
        category: "reputation",
        title: `UPI ID is on the indicator list: ${matched.upi[0]}`,
        detail: "The UPI address this message asks you to pay or approve is a listed indicator.",
        evidence: { kind: "text", ref: "body", text: matched.upi.join(", ") }
      });
    }
    const from = String(input.fromAddress || "").toLowerCase();
    if (from && senders.includes(from)) {
      matched.senders.push(from);
      hits.push({
        key: "knownBadSender",
        category: "reputation",
        title: `Sender address is on the indicator list: ${from}`,
        detail: `${from} is a listed sender address.`,
        evidence: { kind: "header", header: "From", text: from }
      });
    }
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
        evidence: { kind: "text", ref: "subject", text: subject.slice(0, 160) }
      });
    }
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
        evidence: { kind: "url", ref: matched.paths[0], text: matched.paths.join(", ") }
      });
    }
    return { hits, matched, listVersion: list.version || "custom", bodyLength: bodyLower.length };
  }
  function mergeLists(base, extra) {
    if (!extra) return base;
    const out = { ...base, version: extra.version || base.version };
    for (const k of ["domains", "ips", "wallets", "upi", "senders", "subject", "paths"]) {
      out[k] = [.../* @__PURE__ */ new Set([...base[k] || [], ...extra[k] || []])];
    }
    return out;
  }

  // core/history.js
  var RECORD_VERSION = 1;
  var MAX_DOMAINS = 12;
  var MAX_LINK_DOMAINS = 40;
  var MAX_VERDICTS = 10;
  function senderKey(fromAddress) {
    const a = String(fromAddress || "").trim().toLowerCase();
    return a || "";
  }
  function nameKey(name) {
    const n = String(name || "").trim().toLowerCase().replace(/\s+/g, " ");
    return n.length >= 5 && !n.includes("@") ? n : "";
  }
  function findPrior(store, address, name) {
    const key = senderKey(address);
    if (!key) return null;
    if (store?.[key]) return store[key];
    const wanted = nameKey(name);
    const twin = wanted && Object.values(store || {}).find((r) => r?.count && nameKey(r.name) === wanted);
    return twin || newRecord(key);
  }
  function newRecord(key, now = Date.now()) {
    return {
      v: RECORD_VERSION,
      key,
      firstSeen: now,
      lastSeen: now,
      count: 0,
      domains: [],
      linkDomains: [],
      pressureAvg: 0,
      sawMoneyRequest: false,
      verdicts: []
    };
  }
  function pushCapped(list, value, cap) {
    if (!value) return list;
    const next = list.includes(value) ? list : [...list, value];
    return next.slice(-cap);
  }
  function updateRecord(record, obs, now = Date.now()) {
    const key = senderKey(obs.fromAddress);
    const r = record && record.key === key ? { ...record } : newRecord(key, now);
    const count = (r.count || 0) + 1;
    const pressure = Number(obs.pressureCount || 0);
    const pressureAvg = ((r.pressureAvg || 0) * (count - 1) + pressure) / count;
    return {
      v: RECORD_VERSION,
      key,
      name: String(obs.fromName || r.name || "").slice(0, 80),
      firstSeen: r.firstSeen || now,
      lastSeen: now,
      count,
      domains: pushCapped(r.domains || [], String(obs.fromDomain || "").toLowerCase(), MAX_DOMAINS),
      linkDomains: (obs.linkDomains || []).reduce(
        (acc, d) => pushCapped(acc, String(d || "").toLowerCase(), MAX_LINK_DOMAINS),
        r.linkDomains || []
      ),
      pressureAvg: Math.round(pressureAvg * 100) / 100,
      sawMoneyRequest: Boolean(r.sawMoneyRequest || obs.moneyRequest),
      verdicts: [...r.verdicts || [], obs.verdict || ""].filter(Boolean).slice(-MAX_VERDICTS)
    };
  }
  function evaluateHistory(record, obs) {
    const hits = [];
    if (!record || !record.count) {
      return {
        hits: [
          {
            key: "firstContact",
            category: "history",
            title: "First message from this sender on this device",
            detail: "This address has not written to this device before. Most first messages are ordinary \u2014 a new sender is normal \u2014 so this is context, not an accusation. It matters when the message also asks for money, a password or a decision.",
            evidence: { kind: "text", ref: "local history", text: `no earlier message from ${senderKey(obs.fromAddress)}` }
          }
        ],
        isFirst: true
      };
    }
    const known = (record.domains || []).filter(Boolean);
    const domain = String(obs.fromDomain || "").toLowerCase();
    if (record.key !== senderKey(obs.fromAddress) && known.length && domain && !known.includes(domain)) {
      hits.push({
        key: "senderDomainChanged",
        category: "history",
        title: `Same name as a sender you know, different address (${domain})`,
        detail: `"${record.name}" has written to this device before from ${record.key}. This message uses the same name but comes from ${senderKey(obs.fromAddress)}. People do change address, and impostors copy names, so confirm it on a channel you already use.`,
        evidence: {
          kind: "text",
          ref: "local history",
          text: `known: ${record.key}
this message: ${senderKey(obs.fromAddress)}`
        }
      });
      return { hits, isFirst: false };
    }
    const pressure = Number(obs.pressureCount || 0);
    const baseline = Number(record.pressureAvg || 0);
    if (pressure >= 3 && pressure >= baseline + 2) {
      hits.push({
        key: "toneShift",
        category: "history",
        title: "Sudden change of tone from a sender you know",
        detail: `Earlier messages from this address carried about ${baseline.toFixed(1)} pressure cue${baseline === 1 ? "" : "s"} on average; this one carries ${pressure}. A sender whose register changes that sharply is often a compromised mailbox being used by someone else.`,
        evidence: { kind: "text", ref: "local history", text: `baseline ${baseline} \u2192 now ${pressure} pressure cues` }
      });
    }
    if (obs.moneyRequest && !record.sawMoneyRequest) {
      hits.push({
        key: "firstMoneyRequest",
        category: "history",
        title: "First money request from this sender",
        detail: `This address has written ${record.count} time${record.count === 1 ? "" : "s"} before without asking for a payment; this message does. A first payment request on a known thread is the point where invoice fraud lands, and it is worth confirming on a channel you already trust.`,
        evidence: { kind: "text", ref: "local history", text: `no earlier payment request from ${senderKey(obs.fromAddress)}` }
      });
    }
    const knownLinks = record.linkDomains || [];
    const fresh = (obs.linkDomains || []).filter((d) => d && !knownLinks.includes(d));
    if (knownLinks.length >= 3 && fresh.length && record.count >= 2) {
      hits.push({
        key: "newLinkDomain",
        category: "history",
        title: `Link to a domain this sender has never used (${fresh[0]})`,
        detail: `Earlier messages from this address linked to ${knownLinks.slice(0, 3).join(", ")}; this one links to ${fresh.slice(0, 3).join(", ")}. A known sender suddenly pointing at a new domain is the usual shape of a hijacked account or a spoofed display name.`,
        evidence: { kind: "url", ref: fresh[0], text: `new for this sender: ${fresh.slice(0, 3).join(", ")}` }
      });
    }
    return { hits, isFirst: false };
  }

  // core/advice.js
  var SECRET = "(?:otp|one[- ]time (?:code|password|pin)|password|passcode|pin|cvv|card (?:number|details)|bank details|verification code|security code|credentials)";
  var WARN = new RegExp(
    "\\b(?:never|do not|don['\u2019]?t|will not|won['\u2019]?t|not to|does not|doesn['\u2019]?t)\\b[^.!?,;]{0,30}\\b(?:share|disclose|reveal|ask|asks|request|requests|give|send|provide|enter)\\b[^.!?]{0,90}\\b" + SECRET + "\\b",
    "i"
  );
  var WARN_BACK = new RegExp(
    "\\b" + SECRET + "\\b[^.!?,;]{0,40}\\b(?:never|do not|don['\u2019]?t|should not|must not)\\b[^.!?,;]{0,20}\\b(?:share|disclose|reveal|be shared)\\b|\\b" + SECRET + "\\b[^.!?]{0,40}\\b(?:kisi|kisiko)\\b[^.!?]{0,30}\\b(?:na|mat|nahi|nahin)\\b|(?:\u0913\u091F\u0940\u092A\u0940|\u092A\u093F\u0928|\u092A\u093E\u0938\u0935\u0930\u094D\u0921|otp)[^.!?\u0964]{0,60}(?:\u0938\u093E\u091D\u093E|\u0936\u0947\u092F\u0930|\u092C\u0924\u093E\u090F\u0902|\u092C\u0924\u093E\u090F\u0901|\u092C\u0924\u093E\u092F\u0947)[^.!?\u0964]{0,10}(?:\u0928|\u0928\u093E|\u0928\u0939\u0940\u0902|\u092E\u0924)",
    "i"
  );
  var CONDITIONAL = /\b(?:if|unless|until|otherwise|failure|agar|warna)\b|अगर|वरना/i;
  var HANDOVER = /\b(?:share|give|tell|show)\b[^.!?]{0,25}\b(?:otp|code|pin)\b[^.!?]{0,12}\b\d{3,8}\b[^.!?]{0,40}\b(?:agent|driver|partner|executive|captain|courier|rider|delivery)\b|\b(?:otp|code|pin)\b[^.!?]{0,12}\b\d{3,8}\b[^.!?]{0,60}\b(?:agent|driver|partner|executive|captain|rider|delivery)\b/i;
  function withoutAdvice(text) {
    return String(text || "").split(/(?<=[.!?।])\s+|\n{2,}/).filter((s) => {
      if (HANDOVER.test(s) && !/\b(?:call|reply|whatsapp|http)/i.test(s)) return false;
      if (CONDITIONAL.test(s)) return true;
      return !(WARN.test(s) || WARN_BACK.test(s));
    }).join(" \n\n");
  }

  // core/qr.js
  var money = (v) => {
    const n = Number(String(v || "").replace(/,/g, ""));
    return Number.isFinite(n) && n > 0 ? n : null;
  };
  function readQr(text) {
    const raw = String(text || "").trim();
    if (!raw) return null;
    if (/^upi:\/\//i.test(raw)) {
      const query = new URLSearchParams(raw.split("?").slice(1).join("?"));
      const get = (k) => (query.get(k) || "").trim().slice(0, 120);
      const action = (raw.match(/^upi:\/\/([a-z]+)/i) || [])[1]?.toLowerCase() || "pay";
      const mandate = action === "mandate";
      const payee = get("pn");
      const vpa = get("pa");
      const amount = money(get("am"));
      const who = payee ? `${payee} (${vpa || "no UPI ID"})` : vpa || "an unnamed account";
      const sum = amount ? `\u20B9${amount.toLocaleString("en-IN")}` : "an amount you type in";
      return {
        kind: "upi",
        raw,
        mandate,
        payee,
        vpa,
        amount,
        note: get("tn"),
        title: mandate ? `This QR sets up an automatic payment to ${who}` : `This QR pays ${sum} to ${who}`,
        detail: mandate ? "Approving it lets them take money again later without asking. Only do this for a subscription you chose yourself." : "Scanning and entering your PIN sends money out of your account. A QR code can never put money into it. The name shown here is typed by whoever made the code, so check the name your own app shows."
      };
    }
    if (/^https?:\/\//i.test(raw) || /^www\./i.test(raw)) {
      const url = /^www\./i.test(raw) ? `http://${raw}` : raw;
      let host = "";
      try {
        host = new URL(url).hostname.toLowerCase();
      } catch {
      }
      return {
        kind: "url",
        raw,
        url,
        host,
        title: `This QR opens ${host || "a web address"}`,
        detail: `Full address: ${defang(url).slice(0, 300)}`
      };
    }
    return { kind: "text", raw, title: "This QR holds plain text", detail: raw.slice(0, 300) };
  }

  // core/analyzer.js
  var PRESSURE_PATTERNS = [
    { re: /\burgent(?:ly)?\b/i, label: "urgent" },
    { re: /\bimmediate(?:ly)?\b/i, label: "immediate action" },
    { re: /\baction (?:is )?required\b/i, label: "action required" },
    { re: /\bverify your (?:account|identity|information)\b/i, label: "verify your account" },
    { re: /\bconfirm your (?:account|identity|password|details)\b/i, label: "confirm your identity" },
    { re: /\b(?:account|access) (?:has been |is |will be )?(?:suspend|lock|disabl|restrict|clos)/i, label: "account suspended/locked" },
    { re: /\bunusual (?:activity|sign[- ]?in|login)\b/i, label: "unusual activity" },
    { re: /\bwithin \d+ ?(?:hours|hrs|days|minutes)\b/i, label: "time-limited deadline" },
    { re: /\bfinal notice\b/i, label: "final notice" },
    { re: /\bact now\b/i, label: "act now" },
    { re: /\bclick (?:here|below|the link)\b/i, label: "click here" },
    { re: /\bfailure to\b/i, label: "failure to (threat)" },
    { re: /\bpassword (?:has )?expir/i, label: "password expired" },
    { re: /\bupdate your (?:payment|billing|card)\b/i, label: "update your payment" },
    { re: /\bsecurity alert\b/i, label: "security alert" },
    { re: /\bunauthoriz(?:ed|e)\b/i, label: "unauthorized access" },
    { re: /\bre[- ]?activate\b/i, label: "reactivate" },
    { re: /\bvalidate your\b/i, label: "validate your (account)" },
    { re: /\bavoid (?:suspension|closure|deactivation)\b/i, label: "avoid suspension" },
    { re: /\byour account will be\b/i, label: "your account will be\u2026" },
    { re: /\blast chance\b/i, label: "last chance" },
    { re: /\bexpires? (?:today|tonight|in \d+)\b/i, label: "expires soon" }
  ];
  var CREDENTIAL_HIGH = /\b(card number|card details|cvv|cvc|one[- ]time (?:code|pin)|otp|pin(?: number)?|ssn|social security|aadhaar|seed phrase|recovery phrase|bank account (?:details|number)|ifsc)\b/i;
  var CODE_DELIVERY = /\b(?:your|the)\s+(?:one[- ]time\s+)?(?:code|otp|pin)\s+(?:is|:)\s*[A-Z0-9-]{4,8}\b/i;
  var LURE = /\b(?:log ?in|sign ?in|password|mailbox|quota|storage|verify|verification|account|shared (?:a |an )?\S{0,40} ?with you|document shared|invoice|payment|conta|senha|fatura|pagamento|entrega|ped[aá]gio|cuenta|contrase\u00f1a|factura|paquete|konto|rechnung|passwort|paket|compte|facture|colis|payroll|salary|wallet|refund|kyc|delivery|voicemail|e-?sign)\b/i;
  var FORM_LURE = /\b(?:password|net ?banking|user ?id|otp|pin|cvv|card|account (?:number|details)|bank details|aadhaar|pan (?:card|number)|ifsc|upi)\b/i;
  var ACCOUNT_TALK = /\b(?:your (?:\w+ ){0,2}(?:account|order|payment|subscription|storage|password|parcel|package|delivery|invoice|card|wallet|mailbox|membership|refund|profile)|sign[- ]?in|log ?in|verify|suspended|expire[sd]?|unauthori[sz]ed|limited|renew(?:al)?)\b/i;
  var BEC_PATTERNS = [
    { re: /\b(?:buy|purchase|get|pick up|need|send)\b[^.]{0,60}\b(?:gift cards?|(?:google play|itunes|apple|amazon|steam|razer)\s+(?:gift )?(?:cards?|vouchers?|codes?))\b/i, label: "gift card request" },
    { re: /\bwire transfer\b/i, label: "wire transfer" },
    { re: /\b(?:reply|send|share|text)\b[^.]{0,25}\b(?:the )?(?:codes?|photos? of the cards?)\b[^.]{0,10}$/im, label: "asks for the card codes back" },
    { re: /\bbank (?:details|account) (?:have |has )?(?:changed|updated)\b/i, label: "bank details changed" },
    { re: /\b(?:cannot|can't|unable to) (?:call|talk)\b/i, label: "cannot take a call" },
    { re: /\bare you at your desk\b/i, label: "are you at your desk" },
    { re: /\b(?:reimburse|refund) you\b/i, label: "promise of reimbursement" },
    { re: /\bkeep this (?:between us|confidential)\b/i, label: "secrecy request" }
  ];
  var THREAT_PATTERNS = [
    { re: /\baccount will be (?:closed|terminated|frozen|suspended|blocked|deactivated)\b/i, label: "account will be closed" },
    { re: /\b(?:legal action|prosecut|law ?suit|lawsuit|court proceedings)\b/i, label: "legal action threatened" },
    { re: /\b(?:permanently|irreversibly) (?:deleted|blocked|disabled|closed)\b/i, label: "permanent loss threatened" },
    { re: /\b(?:lose|losing) (?:access|your account|all your)\b/i, label: "loss of access threatened" },
    { re: /\b(?:fine|penalty|late fee|surcharge) (?:of|will be|applicable|applied)\b/i, label: "financial penalty threatened" },
    { re: /\b(?:failure to (?:comply|act|respond|verify))\b/i, label: "failure-to-comply threat" },
    { re: /\b(?:your (?:account|data|files) (?:has|have) been (?:flagged|marked|reported))\b/i, label: "account flagged" },
    { re: /\b(?:will be (?:shared|reported|forwarded) to (?:the )?(?:police|authorities|credit bureau))\b/i, label: "report threat" }
  ];
  var WEIGHTS = {
    // authentication
    dmarcFail: 24,
    spfFail: 16,
    dkimFail: 12,
    spfSoft: 6,
    noAuth: 6,
    // identity
    returnPathMismatch: 6,
    replyToMismatch: 11,
    displayNameBrandSpoof: 18,
    fromDisplayLooksLikeAddress: 14,
    senderBrandImpersonation: 30,
    dkimDomainMismatch: 10,
    messageIdDomainMismatch: 1,
    freeMailBrandClaim: 14,
    // links
    lookalikeLink: 26,
    brandDomainLink: 22,
    homoglyphLink: 26,
    punycodeLink: 18,
    ipLiteralLink: 20,
    shortenerLink: 7,
    textDestMismatch: 20,
    freshDomain7: 24,
    freshDomain30: 14,
    freshDomain90: 7,
    brandSubdomain: 28,
    sharedHostLink: 6,
    sharedHostLure: 24,
    formPageLink: 4,
    formPageLure: 26,
    appDownload: 30,
    programDownload: 24,
    anchorBrandMismatch: 18,
    riskyTld: 6,
    openRedirectParam: 12,
    redirectChainLong: 6,
    senderDomainFresh: 22,
    senderDomainShape: 6,
    senderRiskyTld: 8,
    // attachments
    executableAttachment: 28,
    doubleExtensionAttachment: 32,
    macroAttachment: 16,
    rtlAttachment: 20,
    pageAttachment: 20,
    profileAttachment: 28,
    typeMismatchAttachment: 12,
    // content
    pressurePerHit: 5,
    pressureCap: 18,
    credentialRequest: 20,
    credentialRequestHigh: 28,
    credentialRequestWithLink: 12,
    becRequest: 22,
    splitWordsHeader: 26,
    splitWordsBody: 16,
    randomFiller: 10,
    senderNoDomain: 10,
    brandClaim: 16,
    obfuscatedBody: 9,
    hiddenText: 3,
    threatPerHit: 5,
    threatCap: 14,
    passwordField: 26,
    formToExternalHost: 16,
    loginLure: 8,
    walletAddress: 20,
    paymentAccountRequest: 14,
    upiVpa: 12,
    upiCollect: 16,
    macroPrompt: 10,
    callbackPressure: 7,
    chatAppCallback: 8,
    qrInBody: 7,
    oddCharset: 4,
    base64Body: 6,
    entityFlood: 7,
    mixedScriptBody: 18,
    genericGreeting: 4,
    allCapsSubject: 3,
    allCapsBody: 3,
    exclamationRun: 3,
    brandCasingAnomaly: 6,
    spacedLetters: 4,
    // transport
    privateHop: 2,
    receivedFromMismatch: 2,
    receivedSingleHop: 2,
    receivedTimeGap: 3,
    receivedDateInversion: 5,
    dateHeaderSkew: 4,
    internalRelayName: 2,
    hostingSendingIp: 3,
    residentialSendingIp: 6,
    // bundled indicator list
    knownBadDomain: 45,
    knownBadIp: 40,
    knownBadWallet: 40,
    knownBadUpi: 40,
    knownBadSender: 40,
    knownBadSubject: 14,
    knownBadPath: 12,
    // the whole Received chain together can never add more than this
    transportCap: 10,
    // a message needs one finding of at least this weight to be called suspicious
    solidSign: 10,
    // sender history held on this device
    firstContact: 2,
    senderDomainChanged: 12,
    toneShift: 8,
    firstMoneyRequest: 10,
    newLinkDomain: 9,
    // reassuring (negative) — only applied when the identity is not impersonated
    spfPass: -6,
    dkimPass: -6,
    dmarcPass: -8,
    allAuthPass: -5,
    returnPathAligned: -4,
    bulkSender: -6
  };
  var AMBIGUOUS_BRANDS = /* @__PURE__ */ new Set(["apple", "chase", "zoom", "slack", "notion", "steam", "axis", "cred", "vi", "ups", "lic", "outlook", "office365"]);
  function mkFinding(o) {
    return {
      id: o.id,
      category: o.category,
      title: o.title,
      detail: o.detail,
      weight: Math.round(o.weight * 10) / 10,
      severity: o.severity || severityForWeight(o.weight),
      evidence: o.evidence || null
    };
  }
  function severityForWeight(w) {
    if (w <= -1) return "good";
    if (w >= 28) return "critical";
    if (w >= 16) return "high";
    if (w >= 8) return "medium";
    if (w > 0) return "low";
    return "info";
  }
  function headerEvidence2(header, note) {
    if (!header) return null;
    return {
      kind: "header",
      header: header.rawName || header.name,
      line: header.line,
      endLine: header.endLine,
      text: header.rawLines.map((l) => l.text).join("\n"),
      lines: header.rawLines.map((l) => l.n),
      note: note || ""
    };
  }
  var PRIVATE_IP = /^(?:10\.|127\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.|::1|fe80:)/i;
  function isPrivateIp(ip) {
    return Boolean(ip) && PRIVATE_IP.test(String(ip).trim());
  }
  function analyze(raw, enrich = {}, opts = {}) {
    const p = parseEmail(raw);
    const noEnvelope = !p.from?.address && !p.received.length && !p.authResultsHeaders.length;
    const quick = Boolean(opts.quick) || noEnvelope;
    const findings = [];
    const redirects = enrich.redirects || {};
    const rdap = enrich.rdap || {};
    const shownText = htmlToText(p.body.slice(0, 4e5)).slice(0, 6e4);
    const originalText = strip(shownText);
    const bodyText = fold(originalText);
    const askText = withoutAdvice(bodyText);
    const haystack = (p.subject + "\n" + bodyText).toLowerCase();
    const fromDomain = p.from?.domain || "";
    const rpDomain = p.returnPath?.domain || "";
    const replyDomain = p.replyTo?.domain || "";
    const fromCls = fromDomain ? classifyHost(fromDomain) : { flags: [], lookalike: null };
    const senderImpersonates = Boolean(fromCls.lookalike) || (fromCls.flags || []).includes("brand-domain");
    const listUnsub = p.helpers.all("list-unsubscribe").length > 0;
    const precedence = (p.helpers.first("precedence")?.value || "").toLowerCase();
    const mailingList = precedence.includes("list") || ["list-id", "list-post", "mailing-list", "x-mailing-list", "x-mailman-version", "x-beenthere"].some((h) => p.helpers.all(h).length);
    const bulk = listUnsub || mailingList || precedence.includes("bulk") || precedence.includes("list");
    const pressureFactor = bulk ? 0.5 : 1;
    const shortenerFactor = bulk ? 0.4 : 1;
    const authByMethod = {};
    for (const arh of p.authResultsHeaders) {
      for (const r of arh.results) {
        if (!authByMethod[r.method]) {
          authByMethod[r.method] = { ...r, header: arh.header };
        }
      }
    }
    if (!authByMethod.spf && p.receivedSpf.length) {
      const rs = p.receivedSpf[0];
      authByMethod.spf = { method: "spf", outcome: rs.outcome, domain: rs.domain, header: rs.header };
    }
    const creditFindings = [];
    const authSummary = { spf: null, dkim: null, dmarc: null };
    const PASS = /* @__PURE__ */ new Set(["pass"]);
    const FAIL2 = /* @__PURE__ */ new Set(["fail", "hardfail", "permerror", "reject"]);
    const SOFT2 = /* @__PURE__ */ new Set(["softfail", "neutral", "none", "temperror", "quarantine", "policy"]);
    for (const method of ["spf", "dkim", "dmarc"]) {
      const a = authByMethod[method];
      if (!a) continue;
      authSummary[method] = { outcome: a.outcome, domain: a.domain };
      const ev = headerEvidence2(a.header, `${method}=${a.outcome}${a.domain ? " (" + a.domain + ")" : ""}`);
      if (PASS.has(a.outcome)) {
        const w = method === "spf" ? WEIGHTS.spfPass : method === "dkim" ? WEIGHTS.dkimPass : WEIGHTS.dmarcPass;
        const f = mkFinding({
          id: `auth-${method}-pass`,
          category: "auth",
          title: `${method.toUpperCase()} passed${a.domain ? " for " + a.domain : ""}`,
          detail: `${method.toUpperCase()} authentication returned "pass"${a.domain ? ` for domain ${a.domain}` : ""}. This is a legitimacy signal only when that domain is the one the message claims to come from.`,
          weight: w,
          evidence: ev
        });
        findings.push(f);
        creditFindings.push(f);
      } else if (FAIL2.has(a.outcome)) {
        const w = method === "spf" ? WEIGHTS.spfFail : method === "dkim" ? WEIGHTS.dkimFail : WEIGHTS.dmarcFail;
        findings.push(mkFinding({
          id: `auth-${method}-fail`,
          category: "auth",
          title: `${method.toUpperCase()} FAILED${a.domain ? " for " + a.domain : ""}`,
          detail: `${method.toUpperCase()} returned "${a.outcome}". A sender who cannot authenticate as the domain they claim is a strong forgery indicator.`,
          weight: w,
          evidence: ev
        }));
      } else if (SOFT2.has(a.outcome) && method === "spf") {
        findings.push(mkFinding({
          id: `auth-spf-soft`,
          category: "auth",
          title: `SPF inconclusive (${a.outcome})`,
          detail: `SPF returned "${a.outcome}", meaning the sending server is not clearly authorised by the claimed domain.`,
          weight: WEIGHTS.spfSoft,
          evidence: ev
        }));
      } else {
        findings.push(mkFinding({
          id: `auth-${method}-other`,
          category: "auth",
          title: `${method.toUpperCase()} result: ${a.outcome}`,
          detail: `${method.toUpperCase()} returned "${a.outcome}".`,
          weight: method === "dmarc" ? 4 : 2,
          evidence: ev
        }));
      }
    }
    const allPass = authSummary.spf?.outcome === "pass" && authSummary.dkim?.outcome === "pass" && authSummary.dmarc?.outcome === "pass";
    if (allPass) {
      const f = mkFinding({
        id: "auth-all-pass",
        category: "auth",
        title: "SPF, DKIM and DMARC all passed",
        detail: "All three authentication mechanisms aligned and passed for the sender's own domain \u2014 consistent with a genuinely authorised sender.",
        weight: WEIGHTS.allAuthPass,
        evidence: headerEvidence2(p.authResultsHeaders[0]?.header, "combined result")
      });
      findings.push(f);
      creditFindings.push(f);
    }
    if (!quick && !authByMethod.spf && !authByMethod.dkim && !authByMethod.dmarc) {
      findings.push(mkFinding({
        id: "auth-none",
        category: "auth",
        title: "No authentication results present",
        detail: "The message carries no Authentication-Results or Received-SPF header, so SPF/DKIM/DMARC could not be evaluated from the message itself. A legitimate transactional sender almost always authenticates.",
        weight: WEIGHTS.noAuth,
        evidence: null
      }));
    }
    if (fromDomain && rpDomain) {
      if (registrableDomain(fromDomain) !== registrableDomain(rpDomain)) {
        if (!mailingList)
          findings.push(mkFinding({
            id: "id-returnpath-mismatch",
            category: "identity",
            title: "Return-Path domain differs from From domain",
            detail: `The visible sender is ${p.from.address} (${fromDomain}) but the envelope Return-Path is ${p.returnPath.address} (${rpDomain}). Bounces and the true origin point elsewhere than the claimed sender.`,
            weight: WEIGHTS.returnPathMismatch,
            evidence: headerEvidence2(p.returnPath.header, `Return-Path domain ${rpDomain} \u2260 From domain ${fromDomain}`)
          }));
      } else {
        const f = mkFinding({
          id: "id-returnpath-aligned",
          category: "identity",
          title: "Return-Path aligns with From",
          detail: `Return-Path (${rpDomain}) and From (${fromDomain}) share the same registrable domain.`,
          weight: WEIGHTS.returnPathAligned,
          evidence: headerEvidence2(p.returnPath.header, "aligned")
        });
        findings.push(f);
        creditFindings.push(f);
      }
    }
    if (fromDomain && replyDomain && !mailingList && registrableDomain(fromDomain) !== registrableDomain(replyDomain)) {
      findings.push(mkFinding({
        id: "id-replyto-mismatch",
        category: "identity",
        title: "Reply-To points to a different domain",
        detail: `Replies would go to ${p.replyTo.address} (${replyDomain}), not the From domain ${fromDomain}. A common trick to harvest responses away from the spoofed brand, and the signature move in invoice and CEO fraud.`,
        weight: WEIGHTS.replyToMismatch,
        evidence: headerEvidence2(p.replyTo.header, `Reply-To ${replyDomain} \u2260 From ${fromDomain}`)
      }));
    }
    if (fromDomain && senderImpersonates) {
      const brand = fromCls.lookalike?.brand || "";
      findings.push(mkFinding({
        id: "id-sender-brand",
        category: "identity",
        title: brand ? `Sender domain impersonates ${brand}: ${fromDomain}` : `Sender domain imitates a known brand: ${fromDomain}`,
        detail: `The From domain "${fromDomain}" contains the name of ${brand || "a known brand"} but is not ${fromCls.lookalike?.domain || "that brand's real domain"}. An organisation's own mail never comes from a lookalike of its name.`,
        weight: WEIGHTS.senderBrandImpersonation,
        evidence: headerEvidence2(p.from.header, `${fromDomain} imitates ${brand || "a brand"}`)
      }));
    }
    let displaySpoof = false;
    let freeMailClaim = false;
    if (p.from?.display) {
      const disp = fold(p.from.display);
      const dispLower = disp.toLowerCase();
      const invoked = brandsInText(disp).filter(
        (b) => !(fromDomain && isBrandDomain(fromDomain, b))
      );
      const brand = invoked[0];
      if (brand && fromDomain) {
        const domainTokens = fromDomain.split(".").flatMap((l) => l.split("-"));
        const agrees = domainTokens.includes(brand.brand);
        if (!agrees) {
          findings.push(mkFinding({
            id: "id-displayname-spoof",
            category: "identity",
            title: `Display name claims "${brand.name}" but domain is ${fromDomain}`,
            detail: `The From display name invokes ${brand.name} ("${disp}") while the actual address domain is ${fromDomain}, which is not a domain ${brand.name} sends from (${brand.domains.slice(0, 2).join(", ")}). Display names are free text: a client shows the name and hides the domain, which makes this the cheapest impersonation there is.`,
            weight: WEIGHTS.displayNameBrandSpoof,
            evidence: headerEvidence2(p.from.header, `display "${disp}" vs domain ${fromDomain}`)
          }));
          displaySpoof = true;
        }
      }
      const dispAddr = dispLower.match(/[^\s@]+@[^\s@]+\.[a-z]{2,}/);
      if (dispAddr && p.from.address && !dispAddr[0].includes(fromDomain)) {
        findings.push(mkFinding({
          id: "id-displayname-fakeaddr",
          category: "identity",
          title: "Display name shows a different email address",
          detail: `The display name reads like "${dispAddr[0]}" but the real address is ${p.from.address}. Clients often show only the display name.`,
          weight: WEIGHTS.fromDisplayLooksLikeAddress,
          evidence: headerEvidence2(p.from.header, "display-name shows a false address")
        }));
      }
    }
    if (fromDomain && isFreeMail(fromDomain)) {
      const provider = freeMailProvider(fromDomain);
      const disp = p.from?.display || "";
      const companyWords = /\b(bank|support|service|services|team|helpdesk|help desk|security|billing|accounts?|payroll|hr|recruit|recruitment|official|department|pvt|ltd|limited|inc|llc|corp|corporation|company|foundation|university|college|council|ministry|govt|government|refund|refunds|delivery|courier|logistics|verify|verification|kyc)\b/i;
      const brands = brandsInText(disp);
      if (brands.length || companyWords.test(disp)) {
        findings.push(mkFinding({
          id: "id-freemail-claim",
          category: "identity",
          title: `Organisation name sent from a free mailbox (${provider?.name || fromDomain})`,
          detail: `${disp ? `The display name "${disp}" claims` : "The message claims"} an organisation, but it was sent from ${fromDomain}, a free consumer mailbox${provider ? ` at ${provider.name}` : ""}. A bank, a courier or a support desk writes from its own domain, never from a personal mailbox, because a personal mailbox is free, disposable and unverifiable.`,
          weight: WEIGHTS.freeMailBrandClaim,
          evidence: headerEvidence2(p.from.header, `From domain ${fromDomain} is a free mailbox provider`)
        }));
        freeMailClaim = true;
      }
    }
    if (p.from?.address && !p.from.address.startsWith("(") && fromDomain && !fromDomain.includes(".") && p.received.length) {
      findings.push(mkFinding({
        id: "id-sender-no-domain",
        category: "identity",
        title: `Sender address is not a real one: ${p.from.address}`,
        detail: `"${fromDomain}" is not an internet domain, so nobody can write back to this address. Working mail systems do not send like that.`,
        weight: WEIGHTS.senderNoDomain,
        evidence: headerEvidence2(p.from.header, fromDomain)
      }));
    }
    const senderReg = fromDomain ? registrableDomain(fromDomain) : "";
    const senderRdap = senderReg ? rdap[senderReg] || rdap[fromDomain] : null;
    if (senderReg && senderRdap && typeof senderRdap.ageDays === "number" && senderRdap.ageDays >= 0 && !senderImpersonates) {
      const age = senderRdap.ageDays;
      if (age <= 30) {
        findings.push(mkFinding({
          id: "id-sender-domain-fresh",
          category: "identity",
          title: `Sender domain is ${age} days old: ${senderReg}`,
          detail: `${senderReg} was registered on ${senderRdap.created} \u2014 ${age} days before this message. A domain that new cannot have the account history, the sender reputation or the customer relationship the message claims.`,
          weight: WEIGHTS.senderDomainFresh,
          evidence: headerEvidence2(p.from.header, `${senderReg} registered ${senderRdap.created}`)
        }));
      } else if (age <= 90) {
        findings.push(mkFinding({
          id: "id-sender-domain-recent",
          category: "identity",
          title: `Sender domain is recently registered: ${senderReg} (${age} days)`,
          detail: `${senderReg} was registered on ${senderRdap.created}, ${age} days ago. Recent registration is not proof of anything on its own, but combined with a payment or credential request it is how throwaway infrastructure looks.`,
          weight: 10,
          evidence: headerEvidence2(p.from.header, `${senderReg} registered ${senderRdap.created}`)
        }));
      }
    }
    if (senderReg && !senderImpersonates && !isFreeMail(fromDomain)) {
      const shape = hostShape(senderReg);
      if (shape.length >= 2) {
        findings.push(mkFinding({
          id: "id-sender-domain-shape",
          category: "identity",
          title: `Sender domain has a throwaway shape: ${senderReg}`,
          detail: `The sender domain ${senderReg} shows ${shape.join("; ")}. Domains built that way are registered in bulk for short-lived campaigns; a company that has been trading for years does not need them.`,
          weight: WEIGHTS.senderDomainShape,
          evidence: headerEvidence2(p.from.header, shape.join("; "))
        }));
      }
      if (isRiskyTld(senderReg)) {
        findings.push(mkFinding({
          id: "id-sender-domain-tld",
          category: "identity",
          title: `Sender domain uses a high-abuse TLD (.${tldOf(senderReg)})`,
          detail: `The sender domain ends in .${tldOf(senderReg)}, a TLD that is free or cheap to register in bulk and carries a disproportionate share of phishing. Ordinary sites use it too, so this counts as supporting evidence rather than proof.`,
          weight: WEIGHTS.senderRiskyTld,
          evidence: headerEvidence2(p.from.header, `.${tldOf(senderReg)}`)
        }));
      }
    }
    if (fromDomain && p.dkimSignatures.length && authSummary.dmarc?.outcome === "pass") {
      const signed = p.dkimSignatures.map((d) => d.domain).filter(Boolean);
      const mismatch = signed.find((d) => registrableDomain(d) !== registrableDomain(fromDomain));
      if (mismatch) {
        findings.push(mkFinding({
          id: "id-dkim-domain",
          category: "identity",
          title: `DKIM signed by an unrelated domain (${mismatch})`,
          detail: `The message is signed by ${mismatch}, not by ${fromDomain}. A signature that verifies for a different domain proves only that someone signed it, not that the From domain sent it.`,
          weight: WEIGHTS.dkimDomainMismatch,
          evidence: headerEvidence2(p.dkimSignatures.find((d) => d.domain === mismatch)?.header, `d=${mismatch}`)
        }));
      }
    }
    if (fromDomain && p.messageId) {
      const mid = p.messageId.match(/@([^>\s]+)/);
      if (mid && registrableDomain(mid[1].toLowerCase()) !== registrableDomain(fromDomain)) {
        findings.push(mkFinding({
          id: "id-messageid-domain",
          category: "identity",
          title: "Message-ID belongs to a different domain",
          detail: `The Message-ID is issued by ${mid[1]} while the sender claims ${fromDomain}. Legitimate mail infrastructure usually stamps its own domain here.`,
          weight: WEIGHTS.messageIdDomainMismatch,
          evidence: headerEvidence2(p.messageIdHeader, `Message-ID domain ${mid[1]}`)
        }));
      }
    }
    const hops = p.received || [];
    const privateHops = hops.filter((h) => isPrivateIp(h.ip));
    if (privateHops.length && hops.length > 1) {
      findings.push(mkFinding({
        id: "transport-private-hop",
        category: "transport",
        title: "Received chain contains a private-address hop",
        detail: `A Received header records a private or loopback address (${privateHops[0].ip}). A message that claims to originate from an external domain but passed through a private hop was relayed by something on the sender's own network, not by the domain it names.`,
        weight: WEIGHTS.privateHop,
        evidence: headerEvidence2(privateHops[0].header, `hop ip ${privateHops[0].ip}`)
      }));
    }
    if (hops.length && fromDomain) {
      const firstFrom = hops[hops.length - 1]?.from || "";
      if (firstFrom && registrableDomain(firstFrom.toLowerCase()) && registrableDomain(firstFrom.toLowerCase()) !== registrableDomain(fromDomain)) {
        findings.push(mkFinding({
          id: "transport-from-mismatch",
          category: "transport",
          title: "First Received hop is not the sender's domain",
          detail: `The earliest hop records "${firstFrom}" while the From domain is ${fromDomain}. The message entered the mail stream from a host unrelated to the sender it claims.`,
          weight: WEIGHTS.receivedFromMismatch,
          evidence: headerEvidence2(hops[hops.length - 1].header, `from ${firstFrom}`)
        }));
      }
    }
    const qr = (opts.qr || []).map((t) => typeof t === "string" ? readQr(t) : t).filter(Boolean);
    const qrLinks = qr.filter((q) => q.kind === "url").flatMap((q) => extractLinks(q.url)).map((l) => ({ ...l, source: "qr" }));
    const links = [...extractLinks(p.body), ...qrLinks].map((l) => {
      const red = redirects[l.url];
      const domainInfo = rdap[l.registrable] || rdap[l.host];
      return { ...l, redirect: red || null, rdap: domainInfo || null };
    });
    for (const l of links) {
      if (l.homoglyph) {
        findings.push(mkFinding({
          id: `link-homoglyph-${l.host}`,
          category: "links",
          title: `Homoglyph domain: ${l.host} renders as ${l.homoglyph.shown}`,
          detail: `The host renders as "${l.homoglyph.shown}" using non-Latin characters that read as Latin letters, and those letters fold to "${l.homoglyph.brand}". The genuine domain is ${l.homoglyph.domain}. This is a deliberate homograph impersonation, not a typo.`,
          weight: WEIGHTS.homoglyphLink,
          evidence: { kind: "url", ref: l.url, text: `${l.host}
renders as  ${l.homoglyph.shown}` }
        }));
      } else if (l.lookalike) {
        findings.push(mkFinding({
          id: `link-lookalike-${l.host}`,
          category: "links",
          title: `Lookalike domain: ${l.host} imitates ${l.lookalike.brand}`,
          detail: `The host "${l.host}" normalises to "${l.lookalike.brand}" (digit/letter and rn\u2192m substitution) but is not the real ${l.lookalike.domain}. This is a deliberate brand-impersonation domain.`,
          weight: WEIGHTS.lookalikeLink,
          evidence: { kind: "url", ref: l.url, text: `${l.host}  \u2192  normalises to ${l.lookalike.brand}`, note: `real brand: ${l.lookalike.domain}` }
        }));
      } else if ((l.flags || []).includes("brand-domain")) {
        findings.push(mkFinding({
          id: `link-branddomain-${l.host}`,
          category: "links",
          title: `Link host carries a brand name it does not own: ${l.host}`,
          detail: `The link goes to "${l.host}", which uses the name of a well-known brand but is not that brand's domain. Brand names in someone else's domain are the cheapest impersonation there is.`,
          weight: WEIGHTS.brandDomainLink,
          evidence: { kind: "url", ref: l.url, text: l.host }
        }));
      } else if (l.brandSubdomain) {
        const bs = l.brandSubdomain;
        findings.push(mkFinding({
          id: `link-brandsub-${l.host}`,
          category: "links",
          title: `Brand used as a subdomain of someone else's domain: ${l.host}`,
          detail: `The host reads as ${bs.name} but the registrable domain is ${bs.registrable}, which belongs to whoever registered it \u2014 not to ${bs.name} (${bs.domain}). Everything to the left of a domain is free text: "${bs.brand}." in front of a domain is decoration, and the domain is where the click lands.`,
          // "paypal.com.verify.example" spells out the real address to be mistaken
          // for it. A bare word in front, like a news site's "apple." section, is
          // common and counts fully only next to account talk.
          weight: BRANDS.some((b) => b.domains.some((d) => `.${l.host}`.includes(`.${d}.`) || l.host.includes(`-${d}.`))) || ACCOUNT_TALK.test(`${p.subject}
${bodyText.slice(0, 1500)}`) || noEnvelope ? WEIGHTS.brandSubdomain : 8,
          evidence: { kind: "url", ref: l.url, text: `${l.host}
registrable domain: ${bs.registrable}`, note: `${bs.name} owns ${bs.domain}` }
        }));
      }
      if (l.flags.includes("punycode") && !l.homoglyph) {
        findings.push(mkFinding({
          id: `link-puny-${l.host}`,
          category: "links",
          title: `Punycode (xn--) host: ${l.host}`,
          detail: `The host uses punycode encoding, which can render as a lookalike of a real domain using non-Latin characters (homograph attack).`,
          weight: WEIGHTS.punycodeLink,
          evidence: { kind: "url", ref: l.url, text: l.host }
        }));
      }
      if (l.flags.includes("ip-literal")) {
        findings.push(mkFinding({
          id: `link-ip-${l.host}`,
          category: "links",
          title: `Link points directly to an IP address: ${l.host}`,
          detail: `Legitimate brands link to named domains, not raw IP literals. IP-literal links evade domain reputation and hide ownership.`,
          weight: WEIGHTS.ipLiteralLink,
          evidence: { kind: "url", ref: l.url, text: l.host }
        }));
      }
      if (l.flags.includes("shortener")) {
        findings.push(mkFinding({
          id: `link-short-${l.host}`,
          category: "links",
          title: `URL shortener used: ${l.host}`,
          detail: `Shorteners hide the true destination${l.redirect?.finalHost ? ` (this one resolved to ${l.redirect.finalHost})` : ""}. Common in phishing to bypass link inspection.`,
          weight: Math.round(WEIGHTS.shortenerLink * shortenerFactor * 10) / 10,
          evidence: { kind: "url", ref: l.url, text: l.host, note: l.redirect?.finalHost ? `final host: ${l.redirect.finalHost}` : "" }
        }));
      }
      if (l.mismatch) {
        findings.push(mkFinding({
          id: `link-textmismatch-${l.host}`,
          category: "links",
          title: `Link text hides its real destination`,
          detail: `The link is displayed as "${l.text}" (host ${l.mismatch.shownHost}) but actually points to ${l.mismatch.realHost}. The visible text and the href disagree.`,
          // Newsletters print one address and link through a click counter, so a
          // mismatch is only strong when the printed address is a known brand's.
          weight: brandForHost(l.mismatch.shownHost) || isBankIn(l.mismatch.shownHost) ? WEIGHTS.textDestMismatch : 6,
          evidence: { kind: "url", ref: l.url, text: `shown: ${l.mismatch.shownHost}
real:  ${l.mismatch.realHost}` }
        }));
      }
      if (l.anchorBrand) {
        findings.push(mkFinding({
          id: `link-anchorbrand-${l.host}`,
          category: "links",
          title: `Link text names ${l.anchorBrand.brands.join(" / ")} but goes to ${l.anchorBrand.realHost}`,
          detail: `The words on the link say ${l.anchorBrand.brands.join(" / ")}; the link itself goes to ${l.anchorBrand.realHost}. Anchor text is what a reader trusts and the href is what runs, and this link makes them disagree.`,
          // A news link that mentions a brand is ordinary. It matters when the
          // message is also talking about the reader's account.
          weight: !mailingList && links.length <= 12 && ACCOUNT_TALK.test(`${p.subject}
${bodyText.slice(0, 2e3)}`) ? WEIGHTS.anchorBrandMismatch : 4,
          evidence: { kind: "url", ref: l.url, text: `shown: ${l.text.slice(0, 90)}
real:  ${l.anchorBrand.realHost}` }
        }));
      }
      if (isRiskyTld(l.host)) {
        findings.push(mkFinding({
          id: `link-tld-${l.host}`,
          category: "links",
          title: `Link uses a high-abuse TLD (.${tldOf(l.host)})`,
          detail: `The link points at a .${tldOf(l.host)} domain. These TLDs are free or cheap in bulk and carry a disproportionate share of phishing; ordinary sites use them too, so this is supporting evidence rather than proof.`,
          weight: WEIGHTS.riskyTld,
          evidence: { kind: "url", ref: l.url, text: l.host }
        }));
      }
      if (l.flags.includes("app-download") || l.flags.includes("program-download")) {
        const app = l.flags.includes("app-download");
        findings.push(mkFinding({
          id: `link-download-${l.host}`,
          category: "links",
          title: app ? `Link downloads an Android app outside the Play Store: ${l.host}` : `Link downloads a program: ${l.host}`,
          detail: app ? "The link goes straight to an .apk file. An app installed this way skips every store check and can read SMS and OTPs, which is how fake bank, challan and scheme apps empty accounts." : "The link goes straight to a file that runs when it is opened. Legitimate senders point to a download page, not to the program itself.",
          weight: app ? WEIGHTS.appDownload : WEIGHTS.programDownload,
          evidence: { kind: "url", ref: l.url, text: l.url.slice(0, 160) }
        }));
      }
      const hosted = l.flags.includes("shared-host") && !(fromDomain && registrableDomain(fromDomain) === l.registrable);
      if (hosted || l.flags.includes("form-page")) {
        const form = l.flags.includes("form-page");
        const lure = form ? FORM_LURE.test(askText) : LURE.test(`${p.subject}
${askText}
${l.url}`);
        findings.push(mkFinding({
          id: `link-${form ? "form" : "sharedhost"}-${l.host}`,
          category: "links",
          title: form ? `Link opens a form anyone can make: ${l.host}` : `Link opens a page on free hosting: ${l.host}`,
          detail: form ? `Anyone can build a form on ${l.host}, and the answers go to whoever made it. ${lure ? "This message asks for account or payment details there, which no bank or employer collects through a public form." : "That is ordinary for surveys and sign-ups; never type a password or bank details into one."}` : `${l.host} is a free hosting service where anyone can publish in minutes, so the address says nothing about who made the page. ${lure ? "A message about an account, a file or a payment that leads there is a common way to host a fake login page." : "Plenty of honest sites use it too, so this counts lightly."}`,
          weight: form ? lure ? WEIGHTS.formPageLure : WEIGHTS.formPageLink : lure ? WEIGHTS.sharedHostLure : WEIGHTS.sharedHostLink * pressureFactor,
          evidence: { kind: "url", ref: l.url, text: l.host }
        }));
      }
      if (l.embedded) {
        findings.push(mkFinding({
          id: `link-openredirect-${l.host}`,
          category: "links",
          title: `Link hides its destination in a "${l.embedded.param}" parameter`,
          detail: `The link points at ${l.host} but carries another address inside its "${l.embedded.param}" parameter, which resolves to ${l.embedded.host}. Whatever the visible host is, the reader lands wherever that parameter says \u2014 and the host can be a genuine site being used as a redirector.`,
          weight: WEIGHTS.openRedirectParam,
          evidence: { kind: "url", ref: l.url, text: `parameter ${l.embedded.param} \u2192 ${l.embedded.host}` }
        }));
      }
      if (l.redirect && Array.isArray(l.redirect.chain) && l.redirect.chain.length >= 3) {
        const hopsSeen = l.redirect.chain.map((c) => {
          try {
            return new URL(c.url).hostname;
          } catch {
            return "";
          }
        }).filter(Boolean);
        const distinct = [...new Set(hopsSeen.map((h) => registrableDomain(h)))];
        if (distinct.length >= 2) {
          findings.push(mkFinding({
            id: `link-redirectchain-${l.host}`,
            category: "links",
            title: `Link passes through ${l.redirect.chain.length} redirects across ${distinct.length} domains`,
            detail: `Following the link took ${l.redirect.chain.length} hops: ${hopsSeen.slice(0, 5).join(" \u2192 ")}. Chained redirects across unrelated domains are used to wear out a link scanner and to keep the final page out of the first hop's reputation.`,
            weight: WEIGHTS.redirectChainLong,
            evidence: { kind: "url", ref: l.url, text: hopsSeen.slice(0, 5).join("\n\u2192 ") }
          }));
        }
      }
      if (l.rdap && typeof l.rdap.ageDays === "number" && l.rdap.ageDays >= 0) {
        const age = l.rdap.ageDays;
        let w = 0, band = "";
        if (age <= 7) {
          w = WEIGHTS.freshDomain7;
          band = "\u2264 7 days";
        } else if (age <= 30) {
          w = WEIGHTS.freshDomain30;
          band = "\u2264 30 days";
        } else if (age <= 90) {
          w = WEIGHTS.freshDomain90;
          band = "\u2264 90 days";
        }
        if (w > 0) {
          findings.push(mkFinding({
            id: `link-freshdomain-${l.registrable}`,
            category: "links",
            title: `Freshly registered domain: ${l.registrable} (${age} days old)`,
            detail: `${l.registrable} was registered on ${l.rdap.created} \u2014 only ${age} days ago (${band}). Phishing infrastructure is typically brand-new.`,
            weight: w,
            evidence: { kind: "url", ref: l.url, text: `${l.registrable} registered ${l.rdap.created}`, note: `RDAP age: ${age} days` }
          }));
        }
      }
    }
    let brandClaim = null;
    if (!displaySpoof && !senderImpersonates && !mailingList && (fromDomain || links.length)) {
      const opening = `${fold(p.subject)}
${bodyText.slice(0, 500)}`;
      const named = brandsInText(opening).filter((b) => !AMBIGUOUS_BRANDS.has(b.brand));
      const wears = (host, b) => String(host).split(/[.-]/).includes(b.brand);
      const owned = named.some((b) => [fromDomain, ...links.map((l) => l.host)].some((h) => h && (isBrandDomain(h, b) || wears(h, b))));
      if (named.length && !owned && links.length && links.length <= 15 && ACCOUNT_TALK.test(opening)) {
        brandClaim = named[0];
        findings.push(mkFinding({
          id: "id-brand-claim",
          category: "identity",
          title: `Writes about your ${brandClaim.name} account, but nothing in it belongs to ${brandClaim.name}`,
          detail: `The message talks about an account or order with ${brandClaim.name}, yet ${fromDomain ? `it was sent from ${fromDomain} and ` : ""}none of its links go to ${brandClaim.domains.slice(0, 2).join(" or ")}. The real company links to its own site.`,
          weight: WEIGHTS.brandClaim,
          evidence: { kind: "text", ref: "subject and opening", text: opening.slice(0, 160) }
        }));
      }
    }
    const riskyLink = findings.some((f) => /^link-(?:download|form|sharedhost)-/.test(f.id) && f.weight >= 20);
    const attachments = extractAttachments(p);
    for (const a of attachments) {
      if (a.flags.includes("double-extension")) {
        findings.push(mkFinding({
          id: `att-double-${a.name}`,
          category: "attachments",
          title: `Double-extension attachment: ${a.name}`,
          detail: `"${a.name}" disguises an executable as a document (e.g. .pdf.exe). This is a classic malware-delivery pattern.`,
          weight: WEIGHTS.doubleExtensionAttachment,
          evidence: { kind: "attachment", ref: a.name, line: a.line, text: a.rawLine }
        }));
      } else if (a.flags.includes("executable")) {
        findings.push(mkFinding({
          id: `att-exe-${a.name}`,
          category: "attachments",
          title: `Executable attachment: ${a.name}`,
          detail: `"${a.name}" is a directly executable file type (.${a.ext}). Legitimate business email rarely attaches executables.`,
          weight: WEIGHTS.executableAttachment,
          evidence: { kind: "attachment", ref: a.name, line: a.line, text: a.rawLine }
        }));
      }
      if (a.flags.includes("web-page") || a.flags.includes("device-profile")) {
        const profile = a.flags.includes("device-profile");
        findings.push(mkFinding({
          id: `att-${profile ? "profile" : "page"}-${a.name}`,
          category: "attachments",
          title: profile ? `Attachment changes iPhone settings: ${a.name}` : `Web page sent as an attachment: ${a.name}`,
          detail: profile ? "A .mobileconfig file installs settings that can redirect your traffic or mail. Only an employer's IT team has a reason to send one, and they say so first." : "Opening it shows a page from your own device, where link checks and the browser's warnings do not apply. Fake login pages are often sent this way.",
          weight: profile ? WEIGHTS.profileAttachment : WEIGHTS.pageAttachment,
          evidence: { kind: "attachment", ref: a.name, line: a.line, text: a.rawLine }
        }));
      }
      if (a.flags.includes("macro-enabled")) {
        findings.push(mkFinding({
          id: `att-macro-${a.name}`,
          category: "attachments",
          title: `Macro-enabled document: ${a.name}`,
          detail: `"${a.name}" is a macro-enabled Office file (.${a.ext}), frequently used to run malicious code on open.`,
          weight: WEIGHTS.macroAttachment,
          evidence: { kind: "attachment", ref: a.name, line: a.line, text: a.rawLine }
        }));
      }
      if (a.flags.includes("rtl-override")) {
        findings.push(mkFinding({
          id: `att-rtl-${a.name}`,
          category: "attachments",
          title: `Right-to-left override in filename: ${a.name}`,
          detail: `The filename contains a Unicode RTL-override character used to visually reverse the extension (e.g. show "\u2026fdp.exe" as "\u2026exe.pdf").`,
          weight: WEIGHTS.rtlAttachment,
          evidence: { kind: "attachment", ref: a.name, line: a.line, text: a.rawLine }
        }));
      }
      if (a.flags.includes("type-mismatch")) {
        findings.push(mkFinding({
          id: `att-typemismatch-${a.name}`,
          category: "attachments",
          title: `Attachment type does not match its name: ${a.name}`,
          detail: `The declared content type (${a.contentType}) does not match the ".${a.ext}" extension. Clients that trust the declared type may open something other than what the name suggests.`,
          weight: WEIGHTS.typeMismatchAttachment,
          evidence: { kind: "attachment", ref: a.name, line: a.line, text: a.rawLine }
        }));
      }
    }
    const pressureHits = [];
    for (const pat of PRESSURE_PATTERNS) {
      const m = haystack.match(pat.re);
      if (m) pressureHits.push({ label: pat.label, sample: m[0] });
    }
    if (pressureHits.length) {
      const raw2 = pressureHits.length * WEIGHTS.pressurePerHit;
      const w = Math.min(WEIGHTS.pressureCap, raw2) * pressureFactor;
      findings.push(mkFinding({
        id: "content-pressure",
        category: "content",
        title: `Pressure / urgency language (${pressureHits.length} cue${pressureHits.length > 1 ? "s" : ""})`,
        detail: `Detected manipulation cues: ${pressureHits.map((h) => `"${h.label}"`).join(", ")}. Urgency and threat language push targets to act before thinking.${bulk ? " Weighted down: this is bulk mail, where some urgency is normal marketing." : ""}`,
        weight: w,
        evidence: { kind: "text", ref: "body", text: pressureHits.map((h) => `\u2022 ${h.label} \u2014 matched "${h.sample}"`).join("\n") }
      }));
    }
    const SECRET2 = "(?:password|passcode|passphrase|one[- ]time (?:code|password|pin)|otp|\\bpin\\b|cvv|cvc|card number|card details|\\bssn\\b|social security|aadhaar|(?:net ?banking|bank) (?:user ?id|login|password)|seed phrase|recovery phrase|security code|bank account (?:details|number)|ifsc)";
    const ASK = "(?:enter|re-?enter|confirm|verify|update|provide|submit|validate|supply|reply with|sign in with|log in with|share)";
    const askForward = new RegExp(ASK + "[^.]{0,60}" + SECRET2, "i");
    const askBackward = new RegExp(SECRET2 + "[^.]{0,40}(?:is required|needed|to continue|to proceed)", "i");
    const asksForSecret = (askForward.test(askText) || askBackward.test(askText)) && !CODE_DELIVERY.test(askText);
    if (asksForSecret) {
      const term = (askText.match(new RegExp(SECRET2, "i")) || [])[0] || "credentials";
      const withLink = links.length > 0;
      const highSensitivity = CREDENTIAL_HIGH.test(askText);
      findings.push(mkFinding({
        id: "content-credential-request",
        category: "content",
        title: `Message asks the reader to supply a secret (${term.toLowerCase()})`,
        detail: `The message asks the reader to enter or confirm "${term.toLowerCase()}"${withLink ? " through a link in the message" : ""}. No legitimate service asks for ${highSensitivity ? "a card number, one-time code or account credential" : "a password or one-time code"} by email; this is the payload of most credential phishing.`,
        weight: (highSensitivity ? WEIGHTS.credentialRequestHigh : WEIGHTS.credentialRequest) + (withLink ? WEIGHTS.credentialRequestWithLink : 0) - (mailingList ? 20 : 0),
        evidence: { kind: "text", ref: "body", text: (askText.match(new RegExp(`[^.]{0,80}${SECRET2}[^.]{0,40}`, "i")) || [])[0] || term }
      }));
    }
    const becHits = BEC_PATTERNS.filter((pat) => pat.re.test(haystack)).map((pat) => pat.label);
    if (becHits.length) {
      findings.push(mkFinding({
        id: "content-bec",
        category: "content",
        title: `Business email compromise pattern (${becHits.join(", ")})`,
        detail: `The message asks for money or payment details moved by conversation (${becHits.join(", ")}). ${replyDomain && registrableDomain(replyDomain) !== registrableDomain(fromDomain) ? "Replies are routed to a different domain, which is how the fraudster keeps the thread." : "This is the shape of invoice and CEO fraud, not of a normal transaction."}`,
        weight: mailingList || bulk && allPass ? 6 : WEIGHTS.becRequest,
        evidence: { kind: "text", ref: "body", text: becHits.join(", ") }
      }));
    }
    const hiddenHere = p.disguised ? p.disguised.name + p.disguised.subject : 0;
    const hiddenInBody = hiddenInWords(shownText);
    if (hiddenHere || hiddenInBody >= 4) {
      findings.push(mkFinding({
        id: "content-split-words",
        category: "content",
        title: hiddenHere ? "Invisible characters inside the sender name or subject" : `Invisible characters inside ${hiddenInBody} words`,
        detail: "Characters that draw nothing were placed in the middle of words. You read a normal name; a filter sees broken pieces. The only use for that is to avoid being recognised.",
        weight: hiddenHere ? WEIGHTS.splitWordsHeader : WEIGHTS.splitWordsBody,
        evidence: { kind: "text", ref: hiddenHere ? "From and Subject" : "body", text: hiddenHere ? `reads as: ${p.from?.display || ""} | ${p.subject}` : bodyText.slice(0, 160) }
      }));
    }
    const noise = bodyText.match(/(?:^|\s)(?=\S*\d)(?=\S*[a-z])(?=\S*[A-Z])[A-Za-z0-9]{100,}(?=\s|$)/);
    if (noise) {
      findings.push(mkFinding({
        id: "content-random-filler",
        category: "content",
        title: "Long random filler in the text",
        detail: "The message carries a long run of random letters and digits that means nothing to a reader. Bulk senders add it so that no two copies look the same to a spam filter.",
        weight: WEIGHTS.randomFiller,
        evidence: { kind: "text", ref: "body", text: noise[0].trim().slice(0, 80) + "\u2026" }
      }));
    }
    const hiddenText = /font-size\s*:\s*0(?:px)?\s*[;"']|display\s*:\s*none/i.test(p.body) && bodyText.length > 40;
    if (hiddenText) {
      findings.push(mkFinding({
        id: "content-hidden-text",
        category: "content",
        title: "Body contains hidden text",
        detail: `Part of the message is styled to be invisible (zero font size, white on white, or display:none) while still carrying text. Hidden copy is used to slip past keyword filters and language models.`,
        weight: WEIGHTS.hiddenText,
        evidence: { kind: "text", ref: "body", text: bodyText.slice(0, 160) }
      }));
    }
    const zeroWidth = (p.body.match(/[\u200b-\u200d\ufeff]/g) || []).length;
    if (zeroWidth >= 3) {
      findings.push(mkFinding({
        id: "content-zero-width",
        category: "content",
        title: `Zero-width characters in the body (${zeroWidth})`,
        detail: `The body contains ${zeroWidth} zero-width characters, which are invisible to a reader but break up keywords so filters and comparisons miss them.`,
        weight: WEIGHTS.obfuscatedBody,
        evidence: { kind: "text", ref: "body", text: `${zeroWidth} zero-width characters` }
      }));
    }
    const threatHits = THREAT_PATTERNS.filter((pat) => pat.re.test(haystack)).map((pat) => pat.label);
    if (threatHits.length) {
      const w = Math.min(WEIGHTS.threatCap, threatHits.length * WEIGHTS.threatPerHit) * pressureFactor;
      findings.push(mkFinding({
        id: "content-threat",
        category: "content",
        title: `Threat wording (${threatHits.length} cue${threatHits.length > 1 ? "s" : ""})`,
        detail: `The message names what the reader loses by not complying: ${threatHits.map((h) => `"${h}"`).join(", ")}. A threat converts a request into an emergency, which is the point.${bulk ? " Weighted down: this is bulk mail, where some of this wording is marketing." : ""}`,
        weight: w,
        evidence: { kind: "text", ref: "body", text: threatHits.join(", ") }
      }));
    }
    const bodyFacts = analyzeContent({
      parsed: p,
      bodyText,
      originalText,
      askText,
      html: p.body,
      subject: p.subject,
      fromDomain,
      attachments
    });
    for (const q of qr.filter((x) => x.kind === "upi")) {
      const promisesMoney = /\b(?:refund|cashback|reward|prize|receive|won|credited?|claim|bonus|lottery)\b|(?:रिफंड|इनाम|कैशबैक)/i.test(`${p.subject}
${askText}`);
      findings.push(mkFinding({
        id: `qr-upi-${q.mandate ? "mandate" : "pay"}`,
        category: "content",
        title: q.title,
        detail: promisesMoney ? `The message promises you money, but the code takes money from you. ${q.detail}` : q.detail,
        weight: promisesMoney ? 44 : q.mandate ? 18 : 0,
        evidence: { kind: "text", ref: "QR code", text: q.raw.slice(0, 200) }
      }));
    }
    const linkLooksBad = links.some(
      (l) => ["homoglyph", "lookalike", "brand-domain", "brand-subdomain", "text-mismatch", "open-redirect-param", "ip-literal"].some((f) => l.flags.includes(f))
    );
    const moneyAsk = bodyFacts.hits.some((h) => ["walletAddress", "upiVpa", "upiCollect", "paymentAccountRequest"].includes(h.key));
    for (const h of bodyFacts.hits) {
      let w = WEIGHTS[h.key] ?? 4;
      let note = "";
      if (h.key === "loginLure") {
        if (!links.length) continue;
        if (allPass && !linkLooksBad) {
          w = 2;
          note = " Counted low: the sender authenticated as its own domain and no link in the message looks wrong.";
        }
      }
      if (h.key === "formToExternalHost" && !h.meta.collects) {
        w = 3;
        note = " Counted low: nothing in the form asks for a password, a card or an account.";
      }
      if (h.key === "qrInBody" && !moneyAsk && !bodyFacts.facts.hasPasswordField) {
        w = 4;
        note = " Counted low: a QR code with no payment or login request attached is ordinary in set-up and event mail.";
      }
      if (h.key === "upiVpa") {
        const receipt = /\b(?:paid|payment (?:successful|received|done)|transaction|receipt|debited|credited|order)\b/i.test(bodyText) && !/\b(?:pay to|send|transfer|collect|approve|accept|scan)\b/i.test(bodyText);
        if (receipt) {
          w = 3;
          note = " Counted low: the message reads as a payment receipt, not a request to pay.";
        }
      }
      if (h.key === "paymentAccountRequest") {
        const changed = /\b(?:changed|updated|new (?:account|bank)|revised|instead of)\b/i.test(bodyText);
        if (allPass && !changed) {
          w = 4;
          note = " Counted low: the sender authenticated as its own domain and does not claim the details changed, and an invoice carrying bank details is normal.";
        }
      }
      if (["genericGreeting", "allCapsSubject", "allCapsBody", "exclamationRun"].includes(h.key)) {
        w = w * pressureFactor;
        if (bulk) note = " Weighted down: this is bulk mail, where capitals and exclamation marks are normal.";
      }
      findings.push(mkFinding({
        id: `content-${h.key}`,
        category: h.category,
        title: h.title,
        detail: h.detail + note,
        weight: w,
        evidence: h.evidence
      }));
    }
    const transport = analyzeTransport(p);
    for (const h of transport.hits) {
      let w = WEIGHTS[h.key] ?? 4;
      let note = "";
      if (h.key === "hostingSendingIp") {
        if (allPass) continue;
        note = " Not counted as authenticated: the message did not pass SPF, DKIM and DMARC for the domain it claims.";
      }
      if (h.key === "residentialSendingIp" && allPass) {
        w = w * 0.5;
        note = " Counted lower: the sender authenticated as its own domain, which a small business on a home line also does.";
      }
      findings.push(mkFinding({
        id: `transport-${h.key}`,
        category: "transport",
        title: h.title,
        detail: h.detail + note,
        weight: w,
        evidence: h.evidence
      }));
    }
    const reputation = matchKnownBad(
      {
        fromAddress: p.from?.address || "",
        fromDomain,
        hosts: links.map((l) => l.host),
        ips: p.received.map((h) => h.ip).filter(Boolean),
        subject: p.subject,
        bodyText,
        wallets: bodyFacts.facts.wallets,
        upiIds: bodyFacts.facts.upiIds,
        urls: links.map((l) => l.url)
      },
      opts.knownBadList || KNOWN_BAD
    );
    for (const h of reputation.hits) {
      findings.push(mkFinding({
        id: `rep-${h.key}`,
        category: "reputation",
        title: h.title,
        detail: h.detail,
        weight: WEIGHTS[h.key] ?? 20,
        evidence: h.evidence
      }));
    }
    let history = null;
    if (opts.history && p.from?.address) {
      history = evaluateHistory(opts.history, {
        fromAddress: p.from.address,
        fromName: p.from.display,
        fromDomain,
        linkDomains: [...new Set(links.map((l) => l.registrable).filter(Boolean))],
        pressureCount: pressureHits.length + threatHits.length,
        moneyRequest: moneyAsk || becHits.length > 0
      });
      for (const h of history.hits) {
        findings.push(mkFinding({
          id: `history-${h.key}`,
          category: "history",
          title: h.title,
          detail: h.detail,
          weight: WEIGHTS[h.key] ?? 5,
          evidence: h.evidence
        }));
      }
    }
    if (bulk && !senderImpersonates) {
      findings.push(mkFinding({
        id: "context-bulk",
        category: "context",
        title: "Bulk / marketing mail",
        detail: `The message declares itself as bulk mail (${listUnsub ? "List-Unsubscribe" : "Precedence"}). Urgency wording and shorteners are damped because marketing uses both legitimately.`,
        weight: WEIGHTS.bulkSender,
        evidence: headerEvidence2(p.helpers.first("list-unsubscribe") || p.helpers.first("precedence"), "bulk marker")
      }));
    }
    if (!authByMethod.spf && !authByMethod.dkim && !authByMethod.dmarc && fromDomain && replyDomain && !mailingList && registrableDomain(fromDomain) !== registrableDomain(replyDomain)) {
      findings.push(mkFinding({
        id: "content-unauth-diverted",
        category: "identity",
        title: "No authentication at all, and replies are diverted",
        detail: `The message carries no SPF, DKIM or DMARC result, and Reply-To points away from the From domain (${replyDomain}). An unauthenticated sender who also redirects replies has both the means and the motive of a forger.`,
        weight: 16,
        evidence: headerEvidence2(p.replyTo.header, `Reply-To ${replyDomain}`)
      }));
    }
    const scam = detectScams({ subject: fold(p.subject), bodyText: askText });
    if (scam.primary) {
      const p0 = scam.primary;
      const decisive = p0.hits.some((h) => h.weight >= 12);
      const lone = p0.hits.length === 1 && p0.hits[0].weight < 13;
      const full = lone ? 20 : decisive ? Math.max(34, Math.min(40, Math.round(p0.score * 0.7))) : Math.max(22, Math.min(34, Math.round(p0.score * 0.7)));
      const diluted = mailingList || bulk && bodyText.length > 3e3 || bodyText.length > 8e3 || links.length > 25;
      const weight = diluted ? Math.round(full * 0.35) : full;
      findings.push(mkFinding({
        id: `scam-${p0.key}`,
        category: "scam",
        title: `Scam pattern: ${p0.name}`,
        detail: `The message matches ${p0.hits.length} part${p0.hits.length === 1 ? "" : "s"} of a known ${p0.name.toLowerCase()} pattern (${p0.hits.map((h) => h.label).join(", ")}). ${p0.nextStep}`,
        weight,
        evidence: { kind: "text", ref: "matched lines", text: p0.hits.map((h) => `\u2022 ${h.label}: \u201C${h.quote}\u201D`).join("\n") }
      }));
    } else if (scam.all.length) {
      const p0 = scam.all[0];
      findings.push(mkFinding({
        id: `scam-weak-${p0.key}`,
        category: "scam",
        title: `Possible ${p0.name.toLowerCase()} wording`,
        detail: `Some phrasing resembles a ${p0.name.toLowerCase()} (${p0.hits.map((h) => h.label).join(", ")}), but there is not enough of it to call the message a scam.`,
        weight: Math.min(8, Math.round(p0.score * 0.25)),
        evidence: { kind: "text", ref: "matched lines", text: p0.hits.slice(0, 2).map((h) => `\u2022 ${h.label}: \u201C${h.quote}\u201D`).join("\n") }
      }));
    }
    const decisiveContent = bodyFacts.hits.some(
      (h) => ["passwordField", "walletAddress", "upiCollect"].includes(h.key) || h.key === "formToExternalHost" && h.meta.collects
    ) || becHits.length > 0 && isFreeMail(fromDomain);
    const listedIndicator = reputation.hits.length > 0;
    const identityContradicted = senderImpersonates || displaySpoof || freeMailClaim || asksForSecret || decisiveContent || listedIndicator || linkLooksBad || Boolean(scam.primary) || riskyLink || Boolean(brandClaim);
    if (!identityContradicted && !brandForHost(fromDomain) && !isBankIn(fromDomain)) {
      for (const f of creditFindings) {
        if (f.weight < 0) f.weight = Math.round(f.weight * 4) / 10;
      }
    }
    if (identityContradicted) {
      for (const f of creditFindings) {
        if (f.weight < 0) {
          f.weight = 0;
          f.detail += " Not counted here: the message contradicts the identity it claims, so authenticating its own domain proves nothing.";
        }
      }
    }
    const chain = findings.filter((f) => f.category === "transport" && f.weight > 0);
    const chainTotal = chain.reduce((sum2, f) => sum2 + f.weight, 0);
    const chainCap = allPass || mailingList ? WEIGHTS.transportCap / 2 : WEIGHTS.transportCap;
    if (chainTotal > chainCap) {
      for (const f of chain) f.weight = Math.round(f.weight * chainCap * 10 / chainTotal) / 10;
    }
    const seenKinds = {};
    for (const f of findings) {
      if (f.category !== "links" || f.weight <= 0) continue;
      const kind = f.id.split("-")[1];
      seenKinds[kind] = (seenKinds[kind] || 0) + 1;
      if (seenKinds[kind] > (kind === "tld" ? 1 : 2)) f.weight = 0;
    }
    const positive = findings.filter((f) => f.weight > 0).reduce((s, f) => s + f.weight, 0);
    const negative = findings.filter((f) => f.weight < 0).reduce((s, f) => s + f.weight, 0);
    const solid = findings.some((f) => f.weight >= WEIGHTS.solidSign);
    const sum = Math.round(positive + negative);
    const net = solid ? sum : Math.min(sum, 17);
    let verdict, confidence;
    if (net >= 40) {
      verdict = "phishing";
      confidence = clamp(Math.round(76 + (net - 40) * 0.5), 76, 99);
    } else if (net >= 18) {
      verdict = "suspicious";
      confidence = clamp(Math.round(58 + (net - 18) * 0.75), 58, 84);
    } else {
      verdict = "clean";
      confidence = clamp(Math.round(84 + (18 - net) * 0.45), 84, 99);
    }
    const explanation = buildExplanation({ verdict, confidence, net, findings, p, links, attachments });
    const authSummaryRows = buildAuthSummary(p, { quick });
    return {
      verdict,
      quick,
      authSummary: authSummaryRows,
      scam,
      confidence,
      score: net,
      transport: transport.summary,
      contentFacts: bodyFacts.facts,
      reputation: { matched: reputation.matched, listVersion: reputation.listVersion },
      history: history ? { isFirst: history.isFirst, keys: history.hits.map((h) => h.key) } : null,
      signalCount: findings.filter((f) => f.weight > 0).length,
      explanation,
      scoreBreakdown: { positive, negative: -negative, net },
      likelihood: Math.round(1 / (1 + Math.exp(-(net - 32) / 12)) * 1e3) / 1e3,
      findings: findings.sort((a, b) => Math.abs(b.weight) - Math.abs(a.weight)),
      parsed: {
        from: p.from,
        replyTo: p.replyTo,
        returnPath: p.returnPath,
        to: p.to,
        subject: p.subject,
        date: p.date,
        messageId: p.messageId,
        received: p.received,
        auth: authSummary,
        bulk,
        authHeaders: p.authResultsHeaders.map((a) => headerEvidence2(a.header)),
        receivedSpf: p.receivedSpf.map((r) => ({ outcome: r.outcome, ip: r.ip, domain: r.domain, line: r.header.line })),
        dkimSignatures: p.dkimSignatures.map((d) => ({ domain: d.domain, selector: d.selector, line: d.header.line })),
        headerCount: p.headers.length,
        bodyIsHtml: /<a\b|<html|<body/i.test(p.body)
      },
      links,
      attachments,
      qr,
      pressureHits,
      headers: p.headers.map((h) => ({ name: h.rawName, value: h.value, line: h.line, raw: h.rawLines.map((l) => l.text).join("\n") }))
    };
  }
  function clamp(v, lo, hi) {
    return Math.max(lo, Math.min(hi, v));
  }
  function buildExplanation({ verdict, confidence, net, findings, p, links, attachments }) {
    const bad = findings.filter((f) => f.weight > 0).sort((a, b) => b.weight - a.weight);
    const good = findings.filter((f) => f.weight < 0);
    const lines = [];
    const subject = p.subject ? `\u201C${p.subject}\u201D` : "this message";
    const sender = p.from?.address ? `${p.from.address}` : "an undisclosed sender";
    if (verdict === "phishing") {
      lines.push(`This message is assessed as **phishing** with ${confidence}% confidence. The weighted evidence score is ${net}, driven by ${bad.length} suspicious signal${bad.length !== 1 ? "s" : ""}.`);
    } else if (verdict === "suspicious") {
      lines.push(`This message is **suspicious** (${confidence}% confidence, score ${net}). It shows ${bad.length} concerning signal${bad.length !== 1 ? "s" : ""} but not an overwhelming case \u2014 treat with caution and verify out-of-band.`);
    } else {
      lines.push(`This message looks **clean** (${confidence}% confidence, score ${net}). No decisive forgery, lookalike or malware indicators were found${good.length ? ` and ${good.length} legitimacy signal${good.length !== 1 ? "s" : ""} were present` : ""}.`);
    }
    if (bad.length) {
      lines.push(`The strongest reasons are:`);
      for (const f of bad.slice(0, 5)) {
        lines.push(`- **${f.title}** (+${f.weight}) \u2014 ${f.detail}`);
      }
    }
    if (good.length && verdict !== "phishing") {
      lines.push(`Mitigating signals: ${good.map((g) => g.title).join("; ")}.`);
    }
    const positive = findings.filter((f) => f.weight > 0).length;
    lines.push(`Claimed sender: ${sender}. Subject: ${subject}. ${positive} signal${positive === 1 ? "" : "s"} counted across authentication, sender identity, transport, links, attachments, wording and reputation; ${links.length} link${links.length !== 1 ? "s" : ""} and ${attachments.length} attachment${attachments.length !== 1 ? "s" : ""} extracted. Every statement above is backed by a cited header or artifact in the evidence chain \u2014 there is no model guessing here.`);
    return lines.join("\n");
  }

  // core/ioc.js
  var RISK_ORDER = { high: 3, medium: 2, low: 1, info: 0 };
  function riskForLink(link) {
    if (link.flags.includes("homoglyph")) return "high";
    if (link.flags.includes("lookalike")) return "high";
    if (link.flags.includes("text-mismatch")) return "high";
    if (link.flags.includes("ip-literal")) return "high";
    if (link.flags.includes("punycode")) return "high";
    if (link.flags.includes("shortener")) return "medium";
    return "info";
  }
  function noteForLink(link) {
    const bits = [];
    if (link.flags.includes("homoglyph")) bits.push(`homoglyph of ${link.lookalike?.brand || "a brand"}`);
    else if (link.flags.includes("lookalike")) bits.push(`lookalike of ${link.lookalike?.brand || "a brand"}`);
    if (link.flags.includes("punycode")) bits.push("punycode host");
    if (link.flags.includes("ip-literal")) bits.push("raw IP host");
    if (link.flags.includes("shortener")) bits.push("URL shortener");
    if (link.flags.includes("text-mismatch") && link.mismatch) {
      bits.push(`anchor text shows ${link.mismatch.shownHost}`);
    }
    if (link.redirect?.finalHost) bits.push(`resolves to ${link.redirect.finalHost}`);
    if (link.rdap?.ageDays != null) bits.push(`domain ${link.rdap.ageDays} days old`);
    return bits.join("; ");
  }
  function buildIOCs(report) {
    const res = report.result || {};
    const p = res.parsed || {};
    const seen = /* @__PURE__ */ new Map();
    const add = (type, value, risk = "info", note = "", extra = {}) => {
      const v = String(value || "").trim();
      if (!v) return;
      const key = `${type}\0${v.toLowerCase()}`;
      const existing = seen.get(key);
      if (existing) {
        if (RISK_ORDER[risk] > RISK_ORDER[existing.risk]) existing.risk = risk;
        if (note && !existing.note.includes(note)) existing.note = [existing.note, note].filter(Boolean).join("; ");
        return;
      }
      seen.set(key, {
        type,
        value: v,
        defanged: type === "url" ? defang(v) : type === "domain" || type === "ip" ? defangHost(v) : "",
        risk,
        note,
        ...extra
      });
    };
    for (const l of res.links || []) {
      const risk = riskForLink(l);
      add("url", l.url, risk, noteForLink(l), { host: l.host || "", source: "message body" });
      if (l.host) add("domain", l.host, risk, noteForLink(l), { source: "message body" });
      if (l.redirect?.finalHost) {
        add("domain", l.redirect.finalHost, risk, `redirect target of ${defangHost(l.host)}`, { source: "redirect chain" });
      }
    }
    const from = p.from;
    if (from?.address) add("email", from.address, "info", "From (visible sender)", { source: "From header" });
    if (from?.domain) add("domain", from.domain, "info", "From domain", { source: "From header" });
    if (p.replyTo?.address) add("email", p.replyTo.address, "medium", "Reply-To (replies are diverted here)", { source: "Reply-To header" });
    if (p.replyTo?.domain) add("domain", p.replyTo.domain, "medium", "Reply-To domain", { source: "Reply-To header" });
    if (p.returnPath?.address) add("email", p.returnPath.address, "info", "Return-Path (envelope sender)", { source: "Return-Path header" });
    if (p.returnPath?.domain) add("domain", p.returnPath.domain, "info", "Return-Path domain", { source: "Return-Path header" });
    for (const a of p.to || []) add("email", a.address, "info", "Recipient", { source: "To header" });
    for (const hop of p.received || []) {
      if (hop.ip) add("ip", hop.ip, "info", `Received hop from ${hop.from || "unknown host"}`, { source: `Received line ${hop.header?.line ?? ""}`.trim() });
    }
    for (const a of res.attachments || []) {
      const risk = a.flags?.some((f) => ["executable", "double-extension", "rtl-override"].includes(f)) ? "high" : a.flags?.length ? "medium" : "info";
      add("attachment", a.name, risk, (a.flags || []).join(", ") || a.contentType || "", { source: `MIME line ${a.line ?? ""}`.trim() });
    }
    if (p.messageId) add("message-id", p.messageId, "info", "Message-ID", { source: "Message-ID header" });
    if (p.subject) add("subject", p.subject, "info", "Subject line", { source: "Subject header" });
    const iocs = [...seen.values()].sort((a, b) => {
      const r = RISK_ORDER[b.risk] - RISK_ORDER[a.risk];
      if (r) return r;
      return a.type.localeCompare(b.type) || a.value.localeCompare(b.value);
    });
    const counts = iocs.reduce((acc, i) => (acc[i.type] = (acc[i.type] || 0) + 1, acc), {});
    return {
      tool: "PhishDesk",
      reportId: report.id || "",
      createdAt: report.createdAt || (/* @__PURE__ */ new Date()).toISOString(),
      exportedAt: (/* @__PURE__ */ new Date()).toISOString(),
      verdict: res.verdict || "",
      confidence: res.confidence ?? null,
      score: res.score ?? null,
      counts,
      iocs
    };
  }
  var CSV_COLUMNS = ["type", "value", "defanged", "risk", "note", "source"];
  function csvCell(v) {
    const s = String(v ?? "").replace(/^(?=[=+\-@\t\r])/, "'");
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  }
  function iocsToCsv(bundle) {
    const rows = [CSV_COLUMNS.join(",")];
    for (const ioc of bundle.iocs || []) {
      rows.push(CSV_COLUMNS.map((c) => csvCell(ioc[c])).join(","));
    }
    return rows.join("\n") + "\n";
  }

  // core/complaint.js
  var line = (label, value) => String(value || "").trim() ? `${label}: ${String(value).trim()}` : `${label}: [fill in]`;
  function checkUtr(value) {
    const d = String(value || "").replace(/\s/g, "");
    if (!d) return "";
    return /^\d{12}$/.test(d) ? "" : "UPI and IMPS reference numbers usually have 12 digits. Check it in your bank app, but do not wait for it: report now and add it later.";
  }
  function factsFromReport(result) {
    if (!result) return {};
    const facts = result.contentFacts || {};
    const qr = (result.qr || []).find((q) => q.kind === "upi");
    return {
      scam: result.scam?.primary?.name || "",
      paidTo: qr?.vpa || (facts.upiIds || [])[0] || (facts.wallets || [])[0] || "",
      contact: [result.parsed?.from?.address, ...facts.phones || []].filter(Boolean).join(", "),
      links: (result.links || []).slice(0, 5).map((l) => l.url)
    };
  }
  function buildComplaint(f = {}) {
    const links = (f.links || []).map((u) => `- ${defang(u)}`);
    return [
      "Complaint of online financial fraud",
      "",
      line("Name", f.name),
      line("Mobile number", f.mobile),
      line("Amount lost (Rs)", f.amount),
      line("Date and time of payment", f.when),
      line("My bank or payment app", f.bank),
      line("Transaction ID / UTR", f.utr),
      line("Money went to (UPI ID, account or number)", f.paidTo),
      line("Fraudster's contact", f.contact),
      ...f.scam ? [`Type of fraud: ${f.scam}`] : [],
      "",
      "What happened:",
      String(f.story || "").trim() || "[describe in a few lines how they contacted you, what they said and what you paid]",
      ...links.length ? ["", "Links in the message (written so they cannot be tapped):", ...links] : [],
      "",
      "I request you to trace the transaction, freeze the amount in the receiving account and register my complaint."
    ].join("\n");
  }

  // core/summary.js
  function narrate(result) {
    const verdict = result.verdict || "suspicious";
    const confidence = result.confidence ?? 0;
    const findings = result.findings || [];
    const bad = findings.filter((f) => f.weight > 0).sort((a, b) => b.weight - a.weight);
    const good = findings.filter((f) => f.weight < 0);
    const auth = result.authSummary || {};
    const authLine = (() => {
      const parts = ["spf", "dkim", "dmarc"].map((k) => {
        const row = auth[k];
        if (!row) return "";
        if (row.result === "pass") return `${k.toUpperCase()} passed`;
        if (row.state === "fail") return `${k.toUpperCase()} failed${row.domain ? ` for ${row.domain}` : ""}`;
        if (row.state === "warn") return `${k.toUpperCase()} was inconclusive (${row.result})`;
        return "";
      }).filter(Boolean);
      if (!parts.length) return "";
      return parts.length === 1 ? parts[0] : `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
    })();
    const authUnavailable = Boolean(result.quick) && !auth.any;
    const TITLE_PHRASES = {
      "auth-none": "the message carries no SPF, DKIM or DMARC result",
      "content-pressure": "the wording is built to rush you",
      "id-replyto-mismatch": "replies are routed to a different domain",
      "content-unauth-diverted": "an unauthenticated sender that also diverts replies"
    };
    const phrase = (title, id) => {
      if (id && TITLE_PHRASES[id]) return TITLE_PHRASES[id];
      const t = String(title || "").trim().replace(/[.]+$/, "");
      if (!t) return "";
      if (/^(SPF|DKIM|DMARC|URL|IP|MIME|Return-Path|Reply-To|Message-ID|Received)/.test(t)) return t;
      return t.charAt(0).toLowerCase() + t.slice(1);
    };
    const joinList = (items) => {
      const list = items.filter(Boolean);
      if (!list.length) return "";
      if (list.length === 1) return list[0];
      if (list.length === 2) return `${list[0]} and ${list[1]}`;
      return `${list.slice(0, -1).join(", ")}, and ${list[list.length - 1]}`;
    };
    let line1, line2, line3;
    const scam = result.scam?.primary || null;
    if (verdict === "phishing") {
      const top = bad[0];
      if (scam) {
        line1 = `Scam, ${confidence}% confidence. This matches a ${scam.name}: ${scam.hits.slice(0, 2).map((h) => h.label).join(", ")}.`;
      } else {
        line1 = top ? `Phishing, ${confidence}% confidence. The decisive signal is ${phrase(top.title, top.id)}.` : `Phishing, ${confidence}% confidence.`;
      }
      const others = bad.filter((f) => !String(f.id).startsWith("scam-"));
      const rest = (scam ? others.slice(0, 3) : others.slice(1, 4)).map((f) => phrase(f.title, f.id));
      line2 = rest.length ? `That is backed by ${joinList(rest)}.` : scam ? "Nothing else in the message supports the story it tells, and every detail it asks for serves the payment." : "No other signal is needed: this one does not appear in legitimate mail.";
      line3 = scam ? scam.nextStep : "Do not click, reply or open attachments. Report it, then check the account it claims to be from using that provider's own app, not the links here.";
    } else if (verdict === "suspicious") {
      const top = bad[0];
      line1 = scam ? `Suspicious, ${confidence}% confidence. The wording matches a ${scam.name}, but not enough of it to call it one outright.` : top ? `Suspicious, ${confidence}% confidence. The main concern is ${phrase(top.title, top.id)}.` : `Suspicious, ${confidence}% confidence, on weak signals only.`;
      const rest = bad.slice(1, 4).map((f) => phrase(f.title, f.id));
      line2 = rest.length ? `Nothing here proves forgery, but ${joinList(rest)} does not fit how this sender normally behaves.` : "Nothing here proves forgery, but the message does not fit how this sender normally behaves.";
      line3 = scam ? scam.nextStep : "Verify out of band before acting: use a channel you already trust, and do not use the links or attachments in this message.";
    } else {
      const support = [];
      if (authLine) support.push(authLine);
      if (good.some((f) => f.id === "id-returnpath-aligned")) support.push("Return-Path aligns with the From domain");
      if ((result.links || []).length && !bad.length) support.push("the links stay on the sender's own domain");
      line1 = `Clean, ${confidence}% confidence. ${support.length ? `${support[0].charAt(0).toUpperCase()}${support[0].slice(1)}` : "Nothing in the message contradicts the sender"}${support.length > 1 ? `, and ${joinList(support.slice(1))}` : ""}.`;
      line2 = bad.length ? `The only things worth noting are ${joinList(bad.slice(0, 3).map((f) => phrase(f.title, f.id)))}, none of which points at forgery.` : "No forgery, lookalike or malware indicator was found in the sender, the links, the attachments or the wording.";
      line3 = "Normal care is enough. If you were not expecting the message, open the site by hand rather than through its link.";
    }
    if (authUnavailable && verdict !== "clean") {
      line2 += " Authentication headers are not visible in this view, so SPF, DKIM and DMARC were not checked.";
    }
    return { lines: [line1, line2, line3], source: "evidence-narrator" };
  }
  function digest(result) {
    return {
      verdict: result.verdict,
      confidence: result.confidence,
      score: result.score,
      authentication: {
        spf: result.authSummary?.spf?.result ?? "none",
        dkim: result.authSummary?.dkim?.result ?? "none",
        dmarc: result.authSummary?.dmarc?.result ?? "none"
      },
      sender: result.parsed?.from?.address || "",
      subject: result.parsed?.subject || "",
      linkCount: (result.links || []).length,
      attachmentCount: (result.attachments || []).length,
      findings: (result.findings || []).slice(0, 12).map((f) => ({
        title: f.title,
        weight: f.weight,
        detail: f.detail
      }))
    };
  }
  async function modelSummary(result) {
    const key = process.env.PHISHDESK_LLM_KEY || process.env.OPENAI_API_KEY;
    if (!key) return null;
    const base = (process.env.PHISHDESK_LLM_BASE || "https://api.openai.com/v1").replace(/\/$/, "");
    const model = process.env.PHISHDESK_LLM_MODEL || "gpt-4o-mini";
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 8e3);
    try {
      const r = await fetch(`${base}/chat/completions`, {
        method: "POST",
        signal: controller.signal,
        headers: { "content-type": "application/json", authorization: `Bearer ${key}` },
        body: JSON.stringify({
          model,
          temperature: 0,
          max_tokens: 220,
          messages: [
            {
              role: "system",
              content: "You write the verdict line of a phishing report. You are given findings an analysis engine already produced. Write exactly three short lines. Restate only what the findings say: do not add facts, do not invent indicators, do not speculate about the attacker, do not use markdown. Line 1 is the verdict with its confidence. Line 2 gives the two or three strongest reasons. Line 3 says what the reader should do."
            },
            { role: "user", content: JSON.stringify(digest(result)) }
          ]
        })
      });
      if (!r.ok) return null;
      const data = await r.json();
      const text = data?.choices?.[0]?.message?.content || "";
      const lines = text.split(/\n+/).map((l) => l.replace(/^[\s*•\-–\d.]+/, "").trim()).filter(Boolean).slice(0, 3);
      if (lines.length < 3) return null;
      return { lines, source: "model", model };
    } catch {
      return null;
    } finally {
      clearTimeout(timer);
    }
  }
  async function buildSummary(result) {
    const fallback = narrate(result);
    const modelled = await modelSummary(result);
    return modelled || fallback;
  }

  // core/samples.js
  var SAMPLES = [
    {
      key: "kyc",
      name: "Bank KYC text",
      blurb: "An SMS that says your account closes today.",
      expected: "phishing",
      raw: "Dear customer, your SBI YONO account will be blocked today. Update your PAN now at http://sbi-kyc-verify.example/pan and share the OTP with our officer."
    },
    {
      key: "bijli",
      name: "\u092C\u093F\u091C\u0932\u0940 \u092C\u093F\u0932 \u092E\u0948\u0938\u0947\u091C",
      blurb: "A Hindi message that threatens to cut your electricity tonight.",
      expected: "suspicious",
      raw: "\u092A\u094D\u0930\u093F\u092F \u0917\u094D\u0930\u093E\u0939\u0915, \u0906\u092A\u0915\u093E \u092C\u093F\u091C\u0932\u0940 \u0915\u0928\u0947\u0915\u094D\u0936\u0928 \u0906\u091C \u0930\u093E\u0924 9:30 \u092C\u091C\u0947 \u0915\u093E\u091F \u0926\u093F\u092F\u093E \u091C\u093E\u090F\u0917\u093E\u0964 \u092A\u093F\u091B\u0932\u0947 \u092E\u0939\u0940\u0928\u0947 \u0915\u093E \u092C\u093F\u0932 \u0905\u092A\u0921\u0947\u091F \u0928\u0939\u0940\u0902 \u0939\u0941\u0906 \u0939\u0948\u0964 \u0924\u0941\u0930\u0902\u0924 \u092C\u093F\u091C\u0932\u0940 \u0905\u0927\u093F\u0915\u093E\u0930\u0940 \u0915\u094B \u0915\u0949\u0932 \u0915\u0930\u0947\u0902\u0964"
    },
    {
      key: "phish",
      name: "Fake PayPal email",
      blurb: "A copied brand, a hidden link and a dangerous attachment.",
      expected: "phishing",
      raw: `Return-Path: <bounce@mail-delivery92.example>
Received: from mail-delivery92.example (unknown [203.0.113.42])
	by mx.corp.example (Postfix) with ESMTPS id 4F2A1
	for <victim@corp.example>; Tue, 16 Dec 2026 02:14:55 -0800 (PST)
Received: from webmailer.paypa1-secure.example (localhost [127.0.0.1])
	by mail-delivery92.example with local id 9981
	for <victim@corp.example>; Tue, 16 Dec 2026 02:14:54 -0800
Authentication-Results: mx.corp.example;
	spf=fail smtp.mailfrom=mail-delivery92.example;
	dkim=fail header.d=paypa1-secure.example;
	dmarc=fail header.from=paypa1-secure.example
Received-SPF: fail (corp.example: domain of mail-delivery92.example does not
	designate 203.0.113.42 as permitted sender) client-ip=203.0.113.42
From: "PayPal Service" <no-reply@paypa1-secure.example>
Reply-To: "PayPal Support" <recover-team@gmx-mailbox.example>
To: victim@corp.example
Subject: =?UTF-8?B?VXJnZW50OiBZb3VyIGFjY291bnQgaGFzIGJlZW4gbGltaXRlZA==?=
Date: Tue, 16 Dec 2026 02:14:53 -0800
Message-ID: <a7f3.9981@paypa1-secure.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b=_bound_771"

--b=_bound_771
Content-Type: text/html; charset=UTF-8

<html><body>
<p>Dear Customer,</p>
<p><b>Unusual activity</b> was detected on your account. Your account has been
limited. You must <b>verify your account</b> within 24 hours or it will be
permanently suspended.</p>
<p>Please confirm your identity immediately:</p>
<p><a href="http://198.51.100.9/paypal/login/verify.php">https://www.paypal.com/account/verify</a></p>
<p>Alternate secure link:
<a href="http://xn--pypal-4ve.example/restore">Restore access</a></p>
<p>Failure to act now will result in account closure.</p>
<p>\u2014 PayPal Security Team</p>
</body></html>

--b=_bound_771
Content-Type: application/octet-stream; name="Account_Statement.pdf.exe"
Content-Disposition: attachment; filename="Account_Statement.pdf.exe"
Content-Transfer-Encoding: base64

TVqQAAMAAAAEAAAA//8AALg...

--b=_bound_771--
`
    },
    {
      key: "suspicious",
      name: "IT password reset",
      blurb: "Rushes you to sign in, and replies go to someone else.",
      expected: "phishing",
      raw: `Return-Path: <helpdesk@it-notices.example>
Received: from relay.it-notices.example (relay.it-notices.example [198.18.4.7])
	by mx.corp.example (Postfix) with ESMTPS id 1180C
	for <staff@corp.example>; Mon, 15 Dec 2026 09:02:11 -0800 (PST)
Authentication-Results: mx.corp.example;
	spf=softfail smtp.mailfrom=it-notices.example;
	dkim=none;
	dmarc=none header.from=it-notices.example
From: "Corp IT Help Desk" <helpdesk@it-notices.example>
Reply-To: <it-support@mailproxy-team.example>
To: staff@corp.example
Subject: Action required: your password expires today
Date: Mon, 15 Dec 2026 09:02:10 -0800
Message-ID: <reset-7781@it-notices.example>
MIME-Version: 1.0
Content-Type: text/plain; charset=UTF-8

Hello,

Our records show your network password expires today. To avoid being locked
out, please reset it as soon as possible using the self-service portal:

    http://portal.it-notices.example/reset?u=staff

If you do not act, your account may be suspended until IT can verify your
identity.

Thank you,
Corp IT Help Desk
`
    },
    {
      key: "clean",
      name: "Real newsletter",
      blurb: "Sent by who it says, with nothing to worry about.",
      expected: "clean",
      raw: `Return-Path: <news@updates.acme.example>
Received: from out.updates.acme.example (out.updates.acme.example [198.51.100.20])
	by mx.corp.example (Postfix) with ESMTPS id 55A90
	for <team@corp.example>; Sun, 14 Dec 2026 07:30:00 -0800 (PST)
Authentication-Results: mx.corp.example;
	spf=pass smtp.mailfrom=updates.acme.example;
	dkim=pass header.d=acme.example;
	dmarc=pass header.from=acme.example
DKIM-Signature: v=1; a=rsa-sha256; d=acme.example; s=news2026;
	h=from:to:subject:date; bh=abcd; b=efgh
From: "Acme Team" <news@updates.acme.example>
To: team@corp.example
Subject: Your December product update is here
Date: Sun, 14 Dec 2026 07:29:58 -0800
Message-ID: <dec-update-44@updates.acme.example>
MIME-Version: 1.0
Content-Type: text/html; charset=UTF-8

<html><body>
<h1>December highlights</h1>
<p>Thanks for being part of Acme. Here is what shipped this month.</p>
<ul>
<li>Faster dashboards</li>
<li>New export options</li>
</ul>
<p>Read the full notes:
<a href="https://blog.acme.example/december-2026">blog.acme.example/december-2026</a></p>
<p>You are receiving this because you subscribed. Manage preferences on our site.</p>
</body></html>
`
    }
  ];
  function getSample(key) {
    return SAMPLES.find((s) => s.key === key) || null;
  }
  return __toCommonJS(core_exports);
})();
