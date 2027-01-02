// core/disguise.js
// Undo the tricks that make a word look right to a person and wrong to a filter:
// invisible characters inside it, letters borrowed from other alphabets, and the
// "styled" letters that are really mathematical symbols.

import { HOMOGLYPHS } from "./homoglyph.js";

// Characters that draw nothing. The joiners (200C, 200D) are left out because
// Hindi and emoji need them; they are handled only between Latin letters.
const INVISIBLE = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b\u200e\u200f\u202a-\u202e\u2060-\u206f\ufe00-\ufe0f\ufeff\u{e0000}-\u{e0fff}]/gu;
const LATIN_JOINERS = /(?<=[A-Za-z])[\u200c\u200d]+(?=[A-Za-z])/g;
const INSIDE_WORD = /\p{L}(?:[\u034f\u200b\u2060-\u2064\ufeff\u{e0000}-\u{e0fff}]|(?<=[A-Za-z])[\u200c\u200d](?=[A-Za-z]))+\p{L}/gu;
const STYLED = /[\u{1d400}-\u{1d7ff}\uff21-\uff3a\uff41-\uff5a]/gu;

/** How many words have something invisible in the middle. */
export function hiddenInWords(text) {
  return (String(text || "").match(INSIDE_WORD) || []).length;
}

/** The text without invisible characters and with styled letters made plain. */
export function strip(text) {
  return String(text || "")
    .replace(LATIN_JOINERS, "")
    .replace(INVISIBLE, "")
    .replace(STYLED, (c) => c.normalize("NFKC"));
}

/**
 * Lookalike letters mapped to Latin, when the text is mostly Latin. A message
 * really written in Russian or Greek is left alone.
 */
export function fold(text) {
  const t = String(text || "");
  const foreign = (t.match(/[\u0370-\u058f]/g) || []).length;
  if (!foreign || (t.match(/[a-z]/gi) || []).length < foreign) return t;
  return t.replace(/[\u0370-\u058f]/g, (c) => {
    const low = c.toLowerCase();
    const to = HOMOGLYPHS[low];
    return to ? (c === low ? to : to.toUpperCase()) : c;
  });
}
