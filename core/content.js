// core/content.js
// Signals that live in the message body rather than in its headers: what the
// message is asking the reader to do, and how it is dressed up.
//
// Split from analyzer.js because these are the checks that need real pattern
// work (a password field, a wallet address, a UPI collect request, a QR code, a
// callback number, mixed scripts) and because each one has to be individually
// testable. Every detector returns a hit with a `key`; the analyzer owns the
// weight, so tuning the score never means editing a pattern.
//
// Rule of thumb used throughout: a detector reports what it found and says how
// sure it is of the *shape*. It never decides the verdict, and nothing here
// fires on a phrase alone if the phrase is normal in legitimate mail.

import { normaliseLabel } from "./links.js";
import { BRANDS } from "./brands.js";

const QUOTE = 170;

/** The sentence around a match, trimmed, for the evidence block. */
export function quoteAround(text, index, length) {
  const start = Math.max(0, index - 60);
  const end = Math.min(text.length, index + length + 60);
  const snippet = String(text).slice(start, end).replace(/\s+/g, " ").trim();
  return snippet.length > QUOTE ? snippet.slice(0, QUOTE) + "…" : snippet;
}

function hit(key, title, detail, evidence, meta = {}) {
  return { key, category: "content", title, detail, evidence, meta };
}

// ---------------------------------------------------------------------------
// Credential harvest
// ---------------------------------------------------------------------------

/**
 * A real password field inside the message. Almost no legitimate mail contains
 * one: a login form belongs on the provider's site, not in an inbox. When one is
 * here, the message is a fake login page in an email.
 */
export function detectPasswordField(html) {
  const m = String(html || "").match(/<input\b[^<>]*\btype\s*=\s*["']?password["']?[^<>]*>/i);
  if (!m) return null;
  return hit(
    "passwordField",
    "Message contains a password field",
    "The HTML body carries an <input type=\"password\"> field. A password box in an email is a login page pasted into a message: whatever is typed into it goes wherever the form points, not to the organisation it imitates.",
    { kind: "text", ref: "body (HTML)", text: quoteAround(html, m.index, m[0].length) }
  );
}

/** A form whose action posts somewhere other than the sender's own domain. */
export function detectExternalForm(html, fromDomain) {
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
    const sameDomain =
      fromDomain && (host === fromDomain || host.endsWith("." + fromDomain));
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

/**
 * A login verb aimed at a link: "sign in to view the document", "log in to
 * release the payment". Kept separate from the credential-request check because
 * this shape often asks for no secret by name at all.
 */
export function detectLoginLure(bodyText) {
  const t = String(bodyText || "");
  const patterns = [
    /\b(?:sign|log)[- ]?in\b[^.]{0,70}\b(?:to (?:view|verify|confirm|continue|unlock|restore|release|read|access|see)|below|here)\b/i,
    /\b(?:verify|confirm|unlock|restore|reactivate|re-?activate)\b[^.]{0,40}\b(?:your )?(?:account|identity|access|profile|mailbox)\b[^.]{0,50}\b(?:click|here|below|link)\b/i,
    /\b(?:click|tap)\b[^.]{0,30}\b(?:to|and)\b[^.]{0,20}\b(?:sign|log)[- ]?in\b/i,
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

// ---------------------------------------------------------------------------
// Money
// ---------------------------------------------------------------------------

const WALLET_PATTERNS = [
  { re: /\bbc1[a-z0-9]{25,62}\b/i, kind: "Bitcoin (bech32)" },
  { re: /\b[13][a-km-zA-HJ-NP-Z1-9]{25,34}\b/, kind: "Bitcoin (legacy)" },
  { re: /\b0x[a-fA-F0-9]{40}\b/, kind: "Ethereum-style" },
  { re: /\bT[1-9A-HJ-NP-Za-km-z]{33}\b/, kind: "Tron (USDT)" },
  { re: /\b(?:bc1|ltc1)?[LM3][a-km-zA-HJ-NP-Z1-9]{26,33}\b/, kind: "Litecoin-style" },
];

/** A crypto wallet address in the body, with the sentence around it. */
export function detectWalletAddress(bodyText) {
  const t = String(bodyText || "");
  for (const p of WALLET_PATTERNS) {
    const m = t.match(p.re);
    if (!m) continue;
    // A bare 34-character base58 string is not enough on its own: require the
    // message to be talking about paying.
    const near = /(pay|send|transfer|deposit|wallet|address|payment|fee|btc|usdt|bitcoin|eth)/i.test(
      quoteAround(t, m.index, m[0].length)
    );
    return {
      hit: hit(
        "walletAddress",
        `Message carries a crypto wallet address (${p.kind})`,
        `A ${p.kind} address appears in the message (${m[0].slice(0, 44)}${m[0].length > 44 ? "…" : ""}). Payments to a wallet address cannot be recalled and the owner cannot be identified, which is why extortion and fake-investment mail ask for one.`,
        { kind: "text", ref: "body", text: quoteAround(t, m.index, m[0].length) }
      ),
      wallet: m[0],
      payingContext: near,
    };
  }
  return null;
}

/** Bank-account payment instructions: account number + IFSC, or an IBAN. */
export function detectBankAccountRequest(bodyText) {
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

/** UPI addresses: the VPA form used by every Indian payment app. */
const UPI_HANDLES = [
  "okhdfcbank", "okicici", "oksbi", "okaxis", "ybl", "ibl", "axl", "paytm",
  "upi", "apl", "airtel", "fbl", "jupiteraxis", "naviaxis", "slc", "yesg",
  "okbizaxis", "axisb", "hsbc", "icici", "sbi", "kotak", "idfcbank", "barodampay",
  "cnrb", "pthdfc", "ptaxis", "ptsbi", "waaxis", "wahdfcbank", "waicici", "wasbi",
];

export function detectUpi(bodyText) {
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
    vpa: m[0],
  };
}

/** "Approve the collect request", "scan this QR", "enter your UPI PIN". */
export function detectUpiCollect(bodyText) {
  const t = String(bodyText || "");
  // Scanning a QR code is how you add a phone to an authenticator app as well as
  // how you pay. The scan only counts here when the message is about money.
  const moneyContext = /\b(?:refund|payment|amount|receive|credit|upi|pay|transfer|collect|cashback|money|rupees|rs\.?|inr)\b/i.test(t);
  const patterns = [
    { re: /\b(?:approve|accept|authori[sz]e)\b[^.]{0,30}\b(?:collect|mandate)\b/i, label: "approve a collect request" },
    { re: /\b(?:approve|accept|authori[sz]e)\b[^.]{0,30}\b(?:payment|request)\b/i, label: "approve a collect request", needsReward: true },
    { re: /\b(?:enter|share|type)\b[^.]{0,20}\b(?:upi|m-?pin|pin)\b/i, label: "enter a UPI PIN" },
    { re: /\bscan\b[^.]{0,20}\b(?:qr|code)\b/i, label: "scan a QR code", needsMoney: true },
    { re: /\b(?:money will be|amount will be)\b[^.]{0,40}\b(?:debited|deducted)\b/i, label: "money will be debited" },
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

/** "Enable macros", "enable editing", "if the document asks". */
export function detectMacroPrompt(bodyText) {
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

// ---------------------------------------------------------------------------
// Callback pressure
// ---------------------------------------------------------------------------

// A phone number as people write them. Digits are counted afterwards, because
// the shape alone matches dates and amounts.
const PHONE_CANDIDATE = /\+?\d[\d\s().-]{6,18}\d/g;
const CALL_VERB = /\b(?:call|dial|phone|ring|contact|reach)\b/i;
const PRESSURE = /(immediately|right away|urgent|within \d+ ?(?:minutes|hours)|asap|to (?:avoid|prevent|stop|cancel|unlock|verify|confirm|release|claim)|before your|before it is)/i;

function digits(s) {
  return String(s || "").replace(/\D/g, "");
}

/** Every plausible phone number in the text, with the sentence around it. */
export function findPhoneNumbers(text) {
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

/**
 * A phone number presented as the way to "fix" something urgently. The number
 * alone is not the signal: a bank alert legitimately prints one. The signal is a
 * number offered as the remedy for a problem that is being rushed.
 */
export function detectCallbackPressure(bodyText) {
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
      pressured,
    };
  }
  return null;
}

/** Contact pushed onto WhatsApp or Telegram, where nothing can be audited. */
export function detectChatAppCallback(bodyText) {
  const t = String(bodyText || "");
  const m = t.match(/\b(?:whatsapp|telegram|wa\.me|t\.me|signal)\b[^.]{0,60}(?:\+?\d[\d\s().-]{7,}\d|@[a-z0-9_]{4,})/i)
    || t.match(/\b(?:message|contact|reach|chat)\b[^.]{0,25}\b(?:us|me|them)?\b[^.]{0,15}\b(?:on|via|through)\b[^.]{0,15}\b(?:whatsapp|telegram)\b/i);
  if (!m) return null;
  return hit(
    "chatAppCallback",
    "Message moves the conversation to WhatsApp or Telegram",
    `The message asks for contact over WhatsApp or Telegram ("${m[0].slice(0, 70)}"). Chat apps are where fake recruitment, fake support and investment fraud run: no audit trail, no company record, and an account that disappears.`,
    { kind: "text", ref: "body", text: quoteAround(t, m.index, m[0].length) }
  );
}

// ---------------------------------------------------------------------------
// QR codes
// ---------------------------------------------------------------------------

export function detectQrCode(html, bodyText, attachments = []) {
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
      textHit
        ? { kind: "text", ref: "body", text: quoteAround(t, textHit.index, textHit[0].length) }
        : { kind: "attachment", ref: fileHit?.name || "embedded image", text: (imgHit || "")[0] || "" }
    ),
    hasText: Boolean(textHit),
    file: fileHit?.name || "",
  };
}

// ---------------------------------------------------------------------------
// Encoding and characters
// ---------------------------------------------------------------------------

const ODD_CHARSETS = new Set([
  "iso-2022-jp", "shift_jis", "euc-kr", "gb2312", "gbk", "gb18030", "big5",
  "koi8-r", "koi8-u", "windows-1251", "iso-8859-5", "tis-620", "iso-8859-7",
  "iso-8859-6", "iso-8859-8", "utf-7",
]);

/** Unusual charset, base64-only body, or an entity flood. */
export function detectEncodingAnomalies(parsed, bodyText, html) {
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

  // Only when it is still base64 after decoding: an encoded part is how every
  // mail system ships non-ASCII text and is not a signal.
  const body = String(parsed.body || "");
  const compact = body.replace(/\s+/g, "");
  if (compact.length > 240 && /^[A-Za-z0-9+/=]+$/.test(compact) && !/[a-z]{4,}/i.test(String(bodyText || ""))) {
    out.push(hit(
      "base64Body",
      "Body is base64 with no readable text",
      "The body is a single base64 blob with no plain text. Content that only decodes in a specific client is a way to show one message to a reader and a different one to a filter.",
      { kind: "text", ref: "body", text: compact.slice(0, 80) + "…" }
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

/**
 * Mixed-script words: a Latin word with a Cyrillic or Greek letter dropped into
 * it, or the reverse. No ordinary English or Hindi sentence does this; a
 * homoglyph attack does.
 */
export function detectMixedScript(bodyText, subject = "") {
  const text = `${subject}\n${String(bodyText || "")}`;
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

// ---------------------------------------------------------------------------
// Formatting tells
// ---------------------------------------------------------------------------

/** "Dear Customer" instead of the reader's name. */
export function detectGenericGreeting(bodyText) {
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

/** Shouting: an all-caps subject, or caps used for emphasis through the body. */
export function detectShouting(subject, bodyText) {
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

/** Exclamation runs. */
export function detectExclamation(bodyText, subject) {
  const text = `${subject || ""}\n${bodyText || ""}`;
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

/**
 * A brand written with a digit or lookalike letter: "PayPa1", "Micros0ft",
 * "Arnazon". The word reads as the brand and is not it.
 */
export function detectBrandCasing(text) {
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
      if (w.toLowerCase() === b.brand) continue; // spelled correctly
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

/** Letters spaced out to break word matching: "V e r i f y". */
export function detectSpacedLetters(bodyText) {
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

// ---------------------------------------------------------------------------
// One entry point
// ---------------------------------------------------------------------------

/**
 * Run every body-level detector.
 *
 * @param {object} ctx { parsed, bodyText, html, subject, fromDomain, attachments }
 * @returns {{hits:Array, facts:object}} facts carry extracted values (wallets,
 *          UPI IDs, phone numbers) so the analyzer and the IOC export can use
 *          them without re-parsing.
 */
export function analyzeContent(ctx) {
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
    // A wallet address in a message that is not talking about paying is noise.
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
    // The number is the point of the message only when the message is rushing
    // the reader into calling it.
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

  const casing = detectBrandCasing(`${subject}\n${bodyText}`);
  if (casing) hits.push(casing);

  const spaced = detectSpacedLetters(bodyText);
  if (spaced) hits.push(spaced);

  return { hits, facts };
}
