#!/usr/bin/env node
// Rewrite the numbers in docs/SIGNALS.md from the WEIGHTS table. With --check it
// only reports, and fails when the document and the code disagree.
import fs from "node:fs";
import { WEIGHTS } from "../core/analyzer.js";

const file = new URL("../docs/SIGNALS.md", import.meta.url);
const before = fs.readFileSync(file, "utf8");
const signed = (w) => (w > 0 ? `+${w}` : String(w));
const listed = new Set();
const after = before.replace(/^\| `(\w+)` \| ([+-]?[\d.]+) \|/gm, (row, key) => {
  if (!(key in WEIGHTS)) return row;
  listed.add(key);
  return `| \`${key}\` | ${signed(WEIGHTS[key])} |`;
});
const missing = Object.keys(WEIGHTS).filter((k) => !listed.has(k));
if (missing.length) { console.error(`not documented: ${missing.join(", ")}`); process.exitCode = 1; }
if (after !== before) {
  if (process.argv.includes("--check")) { console.error("docs/SIGNALS.md is out of date: run npm run docs"); process.exitCode = 1; }
  else fs.writeFileSync(file, after);
}
