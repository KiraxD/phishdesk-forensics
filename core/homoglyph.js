// lib/homoglyph.js
// Two jobs that need real Unicode handling rather than string comparison:
//
//   1. Decode a punycode (xn--) host back to the characters a user would see,
//      with a small RFC 3492 decoder so there is no dependency and no reliance
//      on a deprecated Node module.
//   2. Fold a host to a "skeleton" that ignores the substitutions used to fake a
//      brand: Cyrillic/Greek lookalikes, digit-for-letter swaps, rn→m.
//
// A host whose skeleton equals a brand but whose literal text does not is a
// homoglyph impersonation, which is stronger evidence than a plain lookalike.

const BASIC = 36;
const TMIN = 1;
const TMAX = 26;
const SKEW = 38;
const DAMP = 700;
const INITIAL_BIAS = 72;
const INITIAL_N = 128;
const DELIMITER = "-";

function adapt(delta, numPoints, firstTime) {
  let d = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
  d += Math.floor(d / numPoints);
  let k = 0;
  while (d > ((BASIC - TMIN) * TMAX) >> 1) {
    d = Math.floor(d / (BASIC - TMIN));
    k += BASIC;
  }
  return Math.floor(k + ((BASIC - TMIN + 1) * d) / (d + SKEW));
}

function digitToBasic(digit) {
  // 0..25 -> a..z, 26..35 -> 0..9
  return String.fromCharCode(digit + 22 + 75 * (digit < 26));
}

function basicToDigit(code) {
  if (code >= 48 && code <= 57) return code - 22; // '0'..'9'
  if (code >= 65 && code <= 90) return code - 65; // 'A'..'Z'
  if (code >= 97 && code <= 122) return code - 97; // 'a'..'z'
  return BASIC;
}

/** Decode one punycode label (without the xn-- prefix). Returns input on failure. */
function decodeLabel(input) {
  const output = [];
  let basic = input.lastIndexOf(DELIMITER);
  if (basic < 0) basic = 0;
  for (let j = 0; j < basic; j++) {
    if (input.charCodeAt(j) >= 0x80) return input;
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

/**
 * Convert an ASCII host to the Unicode it actually renders as.
 * Non-punycode labels are returned unchanged.
 */
export function punycodeToUnicode(host) {
  return String(host || "")
    .split(".")
    .map((label) => {
      const lower = label.toLowerCase();
      if (!lower.startsWith("xn--")) return label;
      return decodeLabel(lower.slice(4));
    })
    .join(".");
}

/** True when the host contains characters outside Latin-1 once decoded. */
export function hasNonAscii(host) {
  return /[^\u0000-\u00ff]/.test(punycodeToUnicode(host));
}

// Characters that render close enough to a Latin letter to fool a glance.
// Cyrillic and Greek are the common sources; a few Latin lookalikes are added
// because they survive normalisation differently.
export const HOMOGLYPHS = {
  // Armenian, and the rarer Cyrillic letters
  "\u0578": "n", "\u057d": "u", "\u0585": "o", "\u0570": "h", "\u0581": "g", "\u0566": "q",
  "\u04cf": "l", "\u051b": "q", "\u051d": "w", "\u0461": "w", "\u04af": "y", "\u0442": "t",
  // Cyrillic
  "\u0430": "a", "\u0435": "e", "\u043e": "o", "\u0440": "p", "\u0441": "c",
  "\u0443": "y", "\u0445": "x", "\u0455": "s", "\u0456": "i", "\u0458": "j",
  "\u04bb": "h", "\u0501": "d", "\u0261": "g", "\u043a": "k", "\u043c": "m",
  "\u043d": "h", "\u0442": "t", "\u0432": "b", "\u0433": "r", "\u0457": "i",
  // Greek
  "\u03b1": "a", "\u03bf": "o", "\u03b9": "i", "\u03ba": "k", "\u03bd": "v",
  "\u03c1": "p", "\u03c4": "t", "\u03c5": "u", "\u03b5": "e", "\u03c7": "x",
  "\u03b7": "n", "\u03b3": "y", "\u03c3": "o", "\u03b2": "b", "\u03bc": "u",
  // Latin extensions and common confusables
  "\u0131": "i", "\u00ed": "i", "\u00e9": "e", "\u00e8": "e", "\u00ea": "e",
  "\u00e0": "a", "\u00e1": "a", "\u00f6": "o", "\u00f8": "o", "\u0161": "s",
  "\u017e": "z", "\u0107": "c", "\u00fc": "u",
};

/**
 * Fold a string to an ASCII skeleton: homoglyphs mapped to Latin, digits that
 * look like letters swapped, rn→m, everything else non a-z dropped.
 */
export function skeleton(input) {
  const mapped = Array.from(String(input || "").toLowerCase())
    .map((ch) => HOMOGLYPHS[ch] || ch)
    .join("");
  return mapped
    .replace(/rn/g, "m")
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/4/g, "a")
    .replace(/5/g, "s")
    .replace(/7/g, "t")
    .replace(/[^a-z]/g, "");
}

/**
 * Detect a homoglyph impersonation: the host renders as non-ASCII text whose
 * skeleton matches a brand, but the host is not the brand's real domain.
 * @param {string} host
 * @param {{brand:string, domain:string}[]} brands
 * @returns {{brand:string, domain:string, shown:string, skeleton:string}|null}
 */
export function detectHomoglyph(host, brands) {
  const h = String(host || "").toLowerCase();
  if (!h) return null;
  const shown = punycodeToUnicode(h);
  const nonAscii = /[^\u0000-\u00ff]/.test(shown);
  // Only flag when the rendered text actually uses lookalike characters;
  // plain ASCII lookalikes are the cheaper check in links.js.
  if (!nonAscii) return null;

  const tokens = shown
    .split(".")
    .flatMap((label) => label.split("-"))
    .filter(Boolean);

  for (const b of brands) {
    const brandSkeleton = skeleton(b.brand);
    if (!brandSkeleton) continue;
    for (const token of tokens) {
      if (skeleton(token) === brandSkeleton) {
        // On the brand's own domain this is legitimate IDN, not an attack.
        const owned = [b.domain, ...(b.domains || [])].filter(Boolean);
        if (owned.some((d) => h === d || h.endsWith("." + d))) continue;
        const genuine = b.domain || (Array.isArray(b.domains) ? b.domains[0] : "");
        return { brand: b.brand, domain: genuine, shown, skeleton: skeleton(token) };
      }
    }
  }
  return null;
}
