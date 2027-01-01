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
    SAMPLES: () => SAMPLES,
    analyze: () => analyze,
    buildAuthSummary: () => buildAuthSummary,
    buildIOCs: () => buildIOCs,
    buildSummary: () => buildSummary,
    classifyHost: () => classifyHost,
    defang: () => defang,
    defangHost: () => defangHost,
    detectHomoglyph: () => detectHomoglyph,
    detectScams: () => detectScams,
    extractAttachments: () => extractAttachments,
    extractLinks: () => extractLinks,
    getSample: () => getSample,
    iocsToCsv: () => iocsToCsv,
    narrate: () => narrate,
    parseEmail: () => parseEmail,
    punycodeToUnicode: () => punycodeToUnicode,
    refang: () => refang,
    registrableDomain: () => registrableDomain
  });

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
    if (!str) return str;
    return str.replace(/=\?([^?]+)\?([bBqQ])\?([^?]*)\?=/g, (_, charset, enc, text) => {
      try {
        if (enc.toLowerCase() === "b") {
          return Buffer.from(text, "base64").toString("utf8");
        } else {
          const q = text.replace(/_/g, " ").replace(
            /=([0-9A-Fa-f]{2})/g,
            (_2, h) => String.fromCharCode(parseInt(h, 16))
          );
          return q;
        }
      } catch {
        return text;
      }
    });
  }
  function looksLikeHeaders(lines) {
    let seen = 0;
    for (const line of lines) {
      if (!line.trim()) break;
      if (/^[A-Za-z][A-Za-z0-9-]{1,40}:\s?/.test(line)) seen += 1;
      else return false;
      if (seen >= 2) return true;
    }
    return false;
  }
  function parseEmail(raw) {
    raw = String(raw || "");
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
    const body = lines.slice(headerEnd + 1).join("\n");
    const byName = {};
    for (const h of headers) {
      (byName[h.name] ||= []).push(h);
    }
    const first = (name) => byName[name] ? byName[name][0] : null;
    const all = (name) => byName[name] || [];
    const fromH = first("from");
    const replyToH = first("reply-to");
    const returnPathH = first("return-path");
    const toH = first("to");
    const subjectH = first("subject");
    const dateH = first("date");
    const msgIdH = first("message-id");
    const from = fromH ? { ...parseAddress(fromH.value), display: decodeEncodedWords(parseAddress(fromH.value).display), header: fromH } : null;
    const replyTo = replyToH ? { ...parseAddress(replyToH.value), header: replyToH } : null;
    const returnPath = returnPathH ? { ...parseAddress(returnPathH.value), header: returnPathH } : null;
    const received = all("received").map((h) => ({ ...parseReceived(h.value), header: h }));
    const authResultsHeaders = all("authentication-results").map((h) => ({
      results: parseAuthResults(h.value),
      header: h
    }));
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
      from,
      replyTo,
      returnPath,
      to: toH ? parseAddressList(toH.value) : [],
      toHeader: toH,
      subject: subjectH ? decodeEncodedWords(subjectH.value) : "",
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
          if (h === b.domain || h.endsWith("." + b.domain)) continue;
          return { brand: b.brand, domain: b.domain, shown, skeleton: skeleton(token) };
        }
      }
    }
    return null;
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
    "v.gd"
  ]);
  var BRANDS = [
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
    { brand: "whatsapp", domain: "whatsapp.com" }
  ];
  function normaliseLabel(label) {
    return String(label || "").toLowerCase().replace(/rn/g, "m").replace(/0/g, "o").replace(/1/g, "l").replace(/3/g, "e").replace(/4/g, "a").replace(/5/g, "s").replace(/[^a-z]/g, "");
  }
  function registrableDomain(host) {
    if (!host) return "";
    const labels = host.toLowerCase().split(".");
    if (labels.length <= 2) return host.toLowerCase();
    const twoLevel = /* @__PURE__ */ new Set(["co.uk", "com.au", "co.jp", "co.nz", "com.br", "co.in", "org.uk", "gov.uk"]);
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
  function classifyHost(host) {
    host = (host || "").toLowerCase().replace(/^\[|\]$/g, "");
    const flags = [];
    const ipLit = isIpLiteral(host);
    const reg = ipLit ? host : registrableDomain(host);
    if (ipLit) flags.push("ip-literal");
    if (isPunycode(host)) flags.push("punycode");
    if (SHORTENERS.has(reg) || SHORTENERS.has(host)) flags.push("shortener");
    let lookalike = null;
    let homoglyph = null;
    if (!flags.includes("ip-literal") && reg) {
      homoglyph = detectHomoglyph(host, BRANDS);
      if (homoglyph) {
        flags.push("homoglyph");
        lookalike = { brand: homoglyph.brand, domain: homoglyph.domain, matchedLabel: homoglyph.shown };
      }
    }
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
      const tokens = host.split(".").flatMap((l) => l.split("-")).filter(Boolean);
      const normTokens = tokens.map(normaliseLabel).filter(Boolean);
      for (const b of BRANDS) {
        if (reg === b.domain || host === b.domain || host.endsWith("." + b.domain)) continue;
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
  function extractPlainUrls(text) {
    const urls = [];
    const re = /\b(?:https?:\/\/|www\.)[^\s<>"')\]]+/gi;
    let m;
    while (m = re.exec(text)) {
      let u = m[0].replace(/[.,;:!?]+$/, "");
      if (u.toLowerCase().startsWith("www.")) u = "http://" + u;
      urls.push({ url: u, text: u, source: "text" });
    }
    return urls;
  }
  function extractHtmlLinks(html) {
    const links = [];
    const re = /<a\b[^>]*?href\s*=\s*("([^"]*)"|'([^']*)'|([^\s>]+))[^>]*>([\s\S]*?)<\/a>/gi;
    let m;
    while (m = re.exec(html)) {
      const href = (m[2] ?? m[3] ?? m[4] ?? "").trim();
      if (!href || /^(mailto:|tel:|#|javascript:)/i.test(href)) continue;
      const anchorText = m[5].replace(/<[^>]+>/g, " ").replace(/&nbsp;/g, " ").replace(/\s+/g, " ").trim();
      links.push({ url: href, text: anchorText || href, source: "html" });
    }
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
  function textDestMismatch(link) {
    if (link.source !== "html") return null;
    const t = link.text.trim();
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
  function extractLinks(body) {
    body = String(body || "");
    const isHtml = /<a\b|<html|<body|<div|<table|<p\b/i.test(body);
    const raw = isHtml ? extractHtmlLinks(body) : extractPlainUrls(body);
    const seen = /* @__PURE__ */ new Set();
    const links = [];
    for (const l of raw) {
      const key = l.url + "\0" + l.text;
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
        mismatch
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
        { re: /\b(?:registration|joining|training|security|verification)\s*(?:fee|charge|deposit)\b/i, label: "fee to join", w: 12 },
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
        { re: /\b(?:upi|gpay|google pay|phonepe|paytm|bhim|vpa|collect request)\b/i, label: "UPI app named", w: 8 },
        { re: /\b(?:account|card)\b[^.]{0,40}\b(?:will be (?:frozen|blocked|suspended)|blocked)\b/i, label: "account will be frozen", w: 11 },
        { re: /\b(?:refund|reversal|cashback)\b[^.]{0,50}\b(?:share|enter|confirm|approve|accept)\b/i, label: "refund that needs approval", w: 12 },
        { re: /\b(?:rbi|reserve bank|npci|income tax refund)\b/i, label: "regulator named", w: 7 },
        { re: /\b(?:scan (?:this )?qr|approve the request|enter (?:your )?upi pin|share (?:the )?otp)\b/i, label: "asks to approve or scan", w: 14 },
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
        { re: /\b(?:unusual (?:activity|sign[- ]?in)|new (?:login|sign[- ]?in) (?:attempt|detected))\b/i, label: "unusual activity", w: 6 }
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
    const subject = String(parts.subject || "");
    const body = String(parts.bodyText || "");
    const text = `${subject}
${body}`;
    const scored = [];
    for (const cat of CATEGORIES) {
      const hits = [];
      let raw = 0;
      for (const p of cat.patterns) {
        if (!p.re.test(text)) continue;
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
  var BEC_PATTERNS = [
    { re: /\bgift cards?\b/i, label: "gift card request" },
    { re: /\bwire transfer\b/i, label: "wire transfer" },
    { re: /\bbank (?:details|account) (?:have |has )?(?:changed|updated)\b/i, label: "bank details changed" },
    { re: /\b(?:cannot|can't|unable to) (?:call|talk)\b/i, label: "cannot take a call" },
    { re: /\bare you at your desk\b/i, label: "are you at your desk" },
    { re: /\b(?:reimburse|refund) you\b/i, label: "promise of reimbursement" },
    { re: /\bkeep this (?:between us|confidential)\b/i, label: "secrecy request" }
  ];
  var WEIGHTS = {
    // authentication
    dmarcFail: 24,
    spfFail: 16,
    dkimFail: 12,
    spfSoft: 6,
    noAuth: 6,
    // identity
    returnPathMismatch: 12,
    replyToMismatch: 11,
    displayNameBrandSpoof: 18,
    fromDisplayLooksLikeAddress: 14,
    senderBrandImpersonation: 30,
    dkimDomainMismatch: 10,
    messageIdDomainMismatch: 4,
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
    // attachments
    executableAttachment: 28,
    doubleExtensionAttachment: 32,
    macroAttachment: 16,
    rtlAttachment: 20,
    typeMismatchAttachment: 12,
    // content
    pressurePerHit: 5,
    pressureCap: 18,
    credentialRequest: 20,
    credentialRequestHigh: 28,
    credentialRequestWithLink: 12,
    becRequest: 22,
    obfuscatedBody: 9,
    hiddenText: 8,
    // transport
    privateHop: 7,
    receivedFromMismatch: 5,
    // reassuring (negative) — only applied when the identity is not impersonated
    spfPass: -6,
    dkimPass: -6,
    dmarcPass: -8,
    allAuthPass: -5,
    returnPathAligned: -4,
    bulkSender: -6
  };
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
  var PRIVATE_IP = /^(?:10\.|127\.|192\.168\.|169\.254\.|172\.(?:1[6-9]|2\d|3[01])\.|0\.|::1|fe80:)/i;
  function isPrivateIp(ip) {
    return Boolean(ip) && PRIVATE_IP.test(String(ip).trim());
  }
  function textOf(html) {
    return String(html || "").replace(/<style[\s\S]*?<\/style>/gi, " ").replace(/<script[\s\S]*?<\/script>/gi, " ").replace(/<[^>]+>/g, " ").replace(/&nbsp;/gi, " ").replace(/&amp;/gi, "&").replace(/\s+/g, " ").trim();
  }
  function analyze(raw, enrich = {}, opts = {}) {
    const quick = Boolean(opts.quick);
    const p = parseEmail(raw);
    const findings = [];
    const redirects = enrich.redirects || {};
    const rdap = enrich.rdap || {};
    const bodyText = textOf(p.body);
    const haystack = (p.subject + "\n" + bodyText).toLowerCase();
    const fromDomain = p.from?.domain || "";
    const rpDomain = p.returnPath?.domain || "";
    const replyDomain = p.replyTo?.domain || "";
    const fromCls = fromDomain ? classifyHost(fromDomain) : { flags: [], lookalike: null };
    const senderImpersonates = Boolean(fromCls.lookalike) || (fromCls.flags || []).includes("brand-domain");
    const listUnsub = p.helpers.all("list-unsubscribe").length > 0;
    const precedence = (p.helpers.first("precedence")?.value || "").toLowerCase();
    const bulk = listUnsub || precedence.includes("bulk") || precedence.includes("list");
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
      const ev = headerEvidence(a.header, `${method}=${a.outcome}${a.domain ? " (" + a.domain + ")" : ""}`);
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
        evidence: headerEvidence(p.authResultsHeaders[0]?.header, "combined result")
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
        findings.push(mkFinding({
          id: "id-returnpath-mismatch",
          category: "identity",
          title: "Return-Path domain differs from From domain",
          detail: `The visible sender is ${p.from.address} (${fromDomain}) but the envelope Return-Path is ${p.returnPath.address} (${rpDomain}). Bounces and the true origin point elsewhere than the claimed sender.`,
          weight: WEIGHTS.returnPathMismatch,
          evidence: headerEvidence(p.returnPath.header, `Return-Path domain ${rpDomain} \u2260 From domain ${fromDomain}`)
        }));
      } else {
        const f = mkFinding({
          id: "id-returnpath-aligned",
          category: "identity",
          title: "Return-Path aligns with From",
          detail: `Return-Path (${rpDomain}) and From (${fromDomain}) share the same registrable domain.`,
          weight: WEIGHTS.returnPathAligned,
          evidence: headerEvidence(p.returnPath.header, "aligned")
        });
        findings.push(f);
        creditFindings.push(f);
      }
    }
    if (fromDomain && replyDomain && registrableDomain(fromDomain) !== registrableDomain(replyDomain)) {
      findings.push(mkFinding({
        id: "id-replyto-mismatch",
        category: "identity",
        title: "Reply-To points to a different domain",
        detail: `Replies would go to ${p.replyTo.address} (${replyDomain}), not the From domain ${fromDomain}. A common trick to harvest responses away from the spoofed brand, and the signature move in invoice and CEO fraud.`,
        weight: WEIGHTS.replyToMismatch,
        evidence: headerEvidence(p.replyTo.header, `Reply-To ${replyDomain} \u2260 From ${fromDomain}`)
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
        evidence: headerEvidence(p.from.header, `${fromDomain} imitates ${brand || "a brand"}`)
      }));
    }
    let displaySpoof = false;
    if (p.from?.display) {
      const disp = p.from.display.toLowerCase();
      const brandHit = [
        "paypal",
        "microsoft",
        "apple",
        "amazon",
        "google",
        "netflix",
        "facebook",
        "instagram",
        "linkedin",
        "chase",
        "wells fargo",
        "bank of america",
        "dhl",
        "fedex",
        "ups",
        "usps",
        "dropbox",
        "docusign",
        "coinbase",
        "binance",
        "office 365",
        "microsoft 365",
        "outlook",
        "icloud",
        "it support",
        "it helpdesk",
        "help desk",
        "security team",
        "support team",
        "hdfc",
        "icici",
        "sbi",
        "axis bank"
      ].find((b) => disp.includes(b));
      if (brandHit && fromDomain) {
        const brandToken = brandHit.replace(/\s+/g, "");
        const aligned = registrableDomain(fromDomain).startsWith(brandToken) || fromDomain.includes(`${brandToken}.`);
        if (!aligned) {
          findings.push(mkFinding({
            id: "id-displayname-spoof",
            category: "identity",
            title: `Display name claims "${p.from.display}" but domain is ${fromDomain}`,
            detail: `The From display name invokes "${brandHit}" while the actual address domain is ${fromDomain}, which is not that organisation's domain. Display names are free text and are a primary impersonation vector.`,
            weight: WEIGHTS.displayNameBrandSpoof,
            evidence: headerEvidence(p.from.header, `display "${p.from.display}" vs domain ${fromDomain}`)
          }));
          displaySpoof = true;
        }
      }
      const dispAddr = disp.match(/[^\s]+@[^\s]+/);
      if (dispAddr && p.from.address && !dispAddr[0].includes(fromDomain)) {
        findings.push(mkFinding({
          id: "id-displayname-fakeaddr",
          category: "identity",
          title: "Display name shows a different email address",
          detail: `The display name reads like "${dispAddr[0]}" but the real address is ${p.from.address}. Clients often show only the display name.`,
          weight: WEIGHTS.fromDisplayLooksLikeAddress,
          evidence: headerEvidence(p.from.header, "display-name shows a false address")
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
          evidence: headerEvidence(p.dkimSignatures.find((d) => d.domain === mismatch)?.header, `d=${mismatch}`)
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
          evidence: headerEvidence(p.messageIdHeader, `Message-ID domain ${mid[1]}`)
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
        evidence: headerEvidence(privateHops[0].header, `hop ip ${privateHops[0].ip}`)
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
          evidence: headerEvidence(hops[hops.length - 1].header, `from ${firstFrom}`)
        }));
      }
    }
    const links = extractLinks(p.body).map((l) => {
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
          weight: WEIGHTS.textDestMismatch,
          evidence: { kind: "url", ref: l.url, text: `shown: ${l.mismatch.shownHost}
real:  ${l.mismatch.realHost}` }
        }));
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
    const SECRET = "(?:password|passcode|passphrase|one[- ]time (?:code|password|pin)|otp|pin(?: number)?|cvv|cvc|card number|card details|ssn|social security|aadhaar|seed phrase|recovery phrase|security code|bank account (?:details|number)|ifsc)";
    const ASK = "(?:enter|re-?enter|confirm|verify|update|provide|submit|validate|supply|reply with|sign in with|log in with|share)";
    const askForward = new RegExp(ASK + "[^.]{0,60}" + SECRET, "i");
    const askBackward = new RegExp(SECRET + "[^.]{0,40}(?:is required|needed|to continue|to proceed)", "i");
    const asksForSecret = (askForward.test(bodyText) || askBackward.test(bodyText)) && !CODE_DELIVERY.test(bodyText);
    if (asksForSecret) {
      const term = (bodyText.match(new RegExp(SECRET, "i")) || [])[0] || "credentials";
      const withLink = links.length > 0;
      const highSensitivity = CREDENTIAL_HIGH.test(bodyText);
      findings.push(mkFinding({
        id: "content-credential-request",
        category: "content",
        title: `Message asks the reader to supply a secret (${term.toLowerCase()})`,
        detail: `The message asks the reader to enter or confirm "${term.toLowerCase()}"${withLink ? " through a link in the message" : ""}. No legitimate service asks for ${highSensitivity ? "a card number, one-time code or account credential" : "a password or one-time code"} by email; this is the payload of most credential phishing.`,
        weight: (highSensitivity ? WEIGHTS.credentialRequestHigh : WEIGHTS.credentialRequest) + (withLink ? WEIGHTS.credentialRequestWithLink : 0),
        evidence: { kind: "text", ref: "body", text: (bodyText.match(new RegExp(`[^.]{0,80}${SECRET}[^.]{0,40}`, "i")) || [])[0] || term }
      }));
    }
    const becHits = BEC_PATTERNS.filter((pat) => pat.re.test(haystack)).map((pat) => pat.label);
    if (becHits.length) {
      findings.push(mkFinding({
        id: "content-bec",
        category: "content",
        title: `Business email compromise pattern (${becHits.join(", ")})`,
        detail: `The message asks for money or payment details moved by conversation (${becHits.join(", ")}). ${replyDomain && registrableDomain(replyDomain) !== registrableDomain(fromDomain) ? "Replies are routed to a different domain, which is how the fraudster keeps the thread." : "This is the shape of invoice and CEO fraud, not of a normal transaction."}`,
        weight: WEIGHTS.becRequest,
        evidence: { kind: "text", ref: "body", text: becHits.join(", ") }
      }));
    }
    const hiddenText = /font-size\s*:\s*0(?:px)?|color\s*:\s*(?:#fff(?:fff)?|white)\s*;[^>]*>|display\s*:\s*none/i.test(p.body) && bodyText.length > 40;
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
    if (bulk && !senderImpersonates) {
      findings.push(mkFinding({
        id: "context-bulk",
        category: "context",
        title: "Bulk / marketing mail",
        detail: `The message declares itself as bulk mail (${listUnsub ? "List-Unsubscribe" : "Precedence"}). Urgency wording and shorteners are damped because marketing uses both legitimately.`,
        weight: WEIGHTS.bulkSender,
        evidence: headerEvidence(p.helpers.first("list-unsubscribe") || p.helpers.first("precedence"), "bulk marker")
      }));
    }
    if (!authByMethod.spf && !authByMethod.dkim && !authByMethod.dmarc && fromDomain && replyDomain && registrableDomain(fromDomain) !== registrableDomain(replyDomain)) {
      findings.push(mkFinding({
        id: "content-unauth-diverted",
        category: "identity",
        title: "No authentication at all, and replies are diverted",
        detail: `The message carries no SPF, DKIM or DMARC result, and Reply-To points away from the From domain (${replyDomain}). An unauthenticated sender who also redirects replies has both the means and the motive of a forger.`,
        weight: 16,
        evidence: headerEvidence(p.replyTo.header, `Reply-To ${replyDomain}`)
      }));
    }
    const scam = detectScams({ subject: p.subject, bodyText });
    if (scam.primary) {
      const p0 = scam.primary;
      const decisive = p0.hits.some((h) => h.weight >= 12);
      const weight = decisive ? Math.max(34, Math.min(40, Math.round(p0.score * 0.7))) : Math.max(22, Math.min(34, Math.round(p0.score * 0.7)));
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
    const identityContradicted = senderImpersonates || displaySpoof || asksForSecret || privateHops.length > 0 && hops.length > 1;
    if (identityContradicted) {
      for (const f of creditFindings) {
        if (f.weight < 0) {
          f.weight = 0;
          f.detail += " Not counted here: the message contradicts the identity it claims, so authenticating its own domain proves nothing.";
        }
      }
    }
    const positive = findings.filter((f) => f.weight > 0).reduce((s, f) => s + f.weight, 0);
    const negative = findings.filter((f) => f.weight < 0).reduce((s, f) => s + f.weight, 0);
    const net = Math.round(positive + negative);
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
        authHeaders: p.authResultsHeaders.map((a) => headerEvidence(a.header)),
        receivedSpf: p.receivedSpf.map((r) => ({ outcome: r.outcome, ip: r.ip, domain: r.domain, line: r.header.line })),
        dkimSignatures: p.dkimSignatures.map((d) => ({ domain: d.domain, selector: d.selector, line: d.header.line })),
        headerCount: p.headers.length,
        bodyIsHtml: /<a\b|<html|<body/i.test(p.body)
      },
      links,
      attachments,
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
    lines.push(`Claimed sender: ${sender}. Subject: ${subject}. ${links.length} link${links.length !== 1 ? "s" : ""} and ${attachments.length} attachment${attachments.length !== 1 ? "s" : ""} were extracted. Every statement above is backed by a cited header or artifact in the evidence chain \u2014 there is no model guessing here.`);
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
      tool: "Phishing Forensics Desk",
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
    const s = String(v ?? "");
    return /[",\n\r]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
  }
  function iocsToCsv(bundle) {
    const rows = [CSV_COLUMNS.join(",")];
    for (const ioc of bundle.iocs || []) {
      rows.push(CSV_COLUMNS.map((c) => csvCell(ioc[c])).join(","));
    }
    return rows.join("\n") + "\n";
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
      key: "phish",
      name: "PayPal account-lock (phishing)",
      blurb: "Lookalike domain, auth failures, display-name spoof, hidden link, malicious attachment.",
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
      name: "IT password reset (suspicious)",
      blurb: "SPF softfail, Reply-To mismatch and urgency cues, but no outright forgery.",
      expected: "suspicious",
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
      name: "Team newsletter (clean)",
      blurb: "SPF, DKIM and DMARC all pass, aligned Return-Path, no pressure or risky links.",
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
