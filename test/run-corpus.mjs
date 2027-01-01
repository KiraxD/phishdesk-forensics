#!/usr/bin/env node
// test/run-corpus.mjs
// Runs the analyzer over the labelled corpus and prints the numbers that matter:
// accuracy, false positives and false negatives.
//
//   node test/run-corpus.mjs            table + summary
//   node test/run-corpus.mjs --quiet    summary only
//   node test/run-corpus.mjs --fail-under 0.9   exit 1 if accuracy is lower
//
// The analyzer runs with no enrichment (no redirect following, no RDAP), so the
// verdict has to come from what the message itself carries: headers, auth
// results, links, attachments and language. That is deliberate — it keeps the
// corpus run offline and deterministic, and it is the same evidence a mailbox
// server has before any lookup happens.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { analyze } from "../core/analyzer.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CORPUS = path.join(__dirname, "..", "corpus");

const args = process.argv.slice(2);
const quiet = args.includes("--quiet");
const failIdx = args.indexOf("--fail-under");
const failUnder = failIdx >= 0 ? Number(args[failIdx + 1]) : null;

const labels = JSON.parse(fs.readFileSync(path.join(CORPUS, "labels.json"), "utf8")).labels;

const rows = [];
for (const entry of labels) {
  const file = path.join(CORPUS, entry.file);
  const raw = fs.readFileSync(file, "utf8");
  const result = analyze(raw, {});
  rows.push({
    file: entry.file,
    expected: entry.expected,
    got: result.verdict,
    confidence: result.confidence,
    score: result.score,
    top: (result.findings.find((f) => f.weight > 0) || {}).title || "—",
    category: result.scam?.primary?.key || "",
    expectedCategory: entry.category || "",
    categoryOk: entry.category ? (result.scam?.primary?.key === entry.category) : null,
    ok: result.verdict === entry.expected,
  });
}

if (!quiet) {
  const w = Math.max(...rows.map((r) => r.file.length));
  console.log("");
  console.log("file".padEnd(w) + "  expected    got         conf  score  category            verdict");
  console.log("-".repeat(w + 70));
  for (const r of rows) {
    const mark = r.ok ? "ok  " : "MISS";
    console.log(
      r.file.padEnd(w) +
        "  " +
        r.expected.padEnd(10) +
        "  " +
        r.got.padEnd(10) +
        "  " +
        String(r.confidence).padStart(3) +
        "%  " +
        String(r.score).padStart(4) +
        "  " +
        (r.expectedCategory ? (r.categoryOk ? r.category : `${r.category || "-"} (want ${r.expectedCategory})`).padEnd(20) : "".padEnd(20)) +
        "  " +
        mark
    );
  }
  console.log("");
}

// Confusion matrix over the two classes that matter: is the message dangerous?
const dangerous = (v) => v === "phishing" || v === "suspicious";
let tp = 0, fn = 0, fp = 0, tn = 0;
let strictOk = 0;
for (const r of rows) {
  if (r.ok) strictOk++;
  const expectedBad = dangerous(r.expected);
  const gotBad = dangerous(r.got);
  if (expectedBad && gotBad) tp++;
  else if (expectedBad && !gotBad) fn++;
  else if (!expectedBad && gotBad) fp++;
  else tn++;
}

const total = rows.length;
const accuracy = strictOk / total;
const recall = tp + fn ? tp / (tp + fn) : 0;
const specificity = tn + fp ? tn / (tn + fp) : 0;
const precision = tp + fp ? tp / (tp + fp) : 0;

const pct = (x) => (x * 100).toFixed(1) + "%";
const scamRows = rows.filter((r) => r.expectedCategory);
const catOk = scamRows.filter((r) => r.categoryOk).length;
console.log(`corpus            ${total} messages (${rows.filter((r) => r.expected === "phishing").length} malicious, ${rows.filter((r) => r.expected === "clean").length} legitimate, ${scamRows.length} of the malicious ones labelled with a scam category)`);
console.log(`exact verdict     ${strictOk}/${total}  ${pct(accuracy)}`);
console.log(`phishing recall   ${tp}/${tp + fn}  ${pct(recall)}   (missed: ${fn})`);
console.log(`false positives   ${fp}/${tn + fp}  ${pct(fp / (tn + fp || 1))}   (legitimate mail flagged suspicious or phishing)`);
console.log(`specificity       ${pct(specificity)}`);
console.log(`precision         ${pct(precision)}`);
if (scamRows.length) console.log(`scam category     ${catOk}/${scamRows.length}  ${pct(catOk / scamRows.length)}`);
console.log("");

const misses = rows.filter((r) => !r.ok);
if (misses.length) {
  console.log("misses:");
  for (const m of misses) {
    console.log(`  ${m.file}  expected ${m.expected}, got ${m.got} (${m.confidence}%, score ${m.score}) — top signal: ${m.top}`);
  }
  console.log("");
}

if (failUnder != null && accuracy < failUnder) {
  console.error(`accuracy ${pct(accuracy)} is below the required ${pct(failUnder)}`);
  process.exit(1);
}
