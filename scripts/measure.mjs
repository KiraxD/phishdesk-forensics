#!/usr/bin/env node
// Score the engine on folders of real messages that are not in this repository.
//
//   node scripts/measure.mjs --phish <folder> --ham <folder> [--ham <folder>] [--half dev|test] [--every 4]
//
// Files are split in two by a hash of their name. Rules may be tuned on "dev";
// "test" is only for measuring, and looking at its misses to write rules spends it.
import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { analyze } from "../core/analyzer.js";

const args = process.argv.slice(2);
const all = (name) => args.flatMap((a, i) => (a === name ? [args[i + 1]] : []));
const half = all("--half")[0] || "test";
const every = Number(all("--every")[0] || 1);
const sets = { phish: all("--phish"), ham: all("--ham") };
if (!sets.phish.length && !sets.ham.length) {
  console.error("give at least one --phish or --ham folder");
  process.exit(2);
}

for (const [kind, folders] of Object.entries(sets)) {
  const count = { clean: 0, suspicious: 0, phishing: 0 };
  let n = 0;
  for (const folder of folders) {
    for (const file of fs.readdirSync(folder)) {
      const h = crypto.createHash("md5").update(file).digest();
      if ((h[0] & 1 ? "test" : "dev") !== half || (kind === "phish" && h[1] % every)) continue;
      const raw = fs.readFileSync(path.join(folder, file), "utf8");
      if (!/^[\w-]+:/m.test(raw.slice(0, 300)) || raw.length > 1.5e6) continue;
      n += 1;
      count[analyze(raw, {}).verdict] += 1;
    }
  }
  if (n) console.log(`${kind} (${half}): ${n} messages, ${(((n - count.clean) / n) * 100).toFixed(1)}% flagged`, count);
}
