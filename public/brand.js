// brand.js — the PhishDesk mark, drawn once and used by the page, the share card
// and (through brand/make-icons.mjs) every icon file.
//
// It is a P that is also a fish hook: the bowl is the eye of the hook and the
// stem curls into the barb.

export const VIOLET = "#4527b0";
export const LINE = "M28 47V10.5H37.5A11.9 11.9 0 0 1 37.5 34.3H28M28 46.5V47A8 8 0 0 1 12 47";
export const BARB = "M8 47.4V34.5L21.5 44.4L16 44.8V47.4Z";

export const mark = (attrs = "") =>
  `<svg viewBox="4 4 50 56" ${attrs}><path d="${LINE}" fill="none" stroke="currentColor" stroke-width="8" stroke-linejoin="round"/><path d="${BARB}" fill="currentColor"/></svg>`;

/** The app tile: white mark on violet. scale < 1 leaves room for round masks. */
export const tile = (scale = 1, rx = 15) =>
  `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="${rx}" fill="${VIOLET}"/><g transform="translate(32 32) scale(${scale * 0.92}) translate(-29.2 -32)" color="#fff"><path d="${LINE}" fill="none" stroke="#fff" stroke-width="8" stroke-linejoin="round"/><path d="${BARB}" fill="#fff"/></g></svg>`;
