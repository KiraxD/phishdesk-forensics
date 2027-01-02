#!/usr/bin/env node
// scripts/build-static.mjs
// Assemble the files the hosted app actually serves into dist/:
//
//   dist/index.html, app.js, style.css, sw.js, manifest.webmanifest, icons/
//   dist/core/*.js        the engine, imported by the page as ES modules
//
// The page imports /core/*.js directly, so the engine has to sit at the same
// origin as the app. On Vercel the API is a serverless function and everything
// else is served from here.
//
// No bundler and no minifier on purpose: the engine is read by people who want
// to check what it does, and the browser loads the same modules the tests load.

import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.join(path.dirname(fileURLToPath(import.meta.url)), "..");
const DIST = path.join(ROOT, "dist");
const PUBLIC = path.join(ROOT, "public");
const CORE = path.join(ROOT, "core");

fs.rmSync(DIST, { recursive: true, force: true });
fs.mkdirSync(DIST, { recursive: true });

// public/ at the root of dist
for (const entry of fs.readdirSync(PUBLIC, { withFileTypes: true })) {
  const from = path.join(PUBLIC, entry.name);
  const to = path.join(DIST, entry.name);
  fs.cpSync(from, to, { recursive: true });
}

// the engine, at /core
fs.mkdirSync(path.join(DIST, "core"), { recursive: true });
for (const entry of fs.readdirSync(CORE, { withFileTypes: true })) {
  if (!entry.isFile() || !entry.name.endsWith(".js")) continue;
  fs.copyFileSync(path.join(CORE, entry.name), path.join(DIST, "core", entry.name));
}

// The screenshot and QR readers. They come from npm at a pinned version and are
// served from this origin, so reading a picture never contacts anyone else. The
// page loads them only when somebody picks an image.
const NM = path.join(ROOT, "node_modules");
const VENDOR = path.join(DIST, "vendor");
fs.mkdirSync(VENDOR, { recursive: true });
const CORES = ["tesseract-core-lstm.wasm.js", "tesseract-core-simd-lstm.wasm.js", "tesseract-core-relaxedsimd-lstm.wasm.js"];
for (const [from, to] of [
  ["tesseract.js/dist/tesseract.esm.min.js", "tesseract.js"],
  ["tesseract.js/dist/worker.min.js", "worker.js"],
  ...CORES.map((f) => [`tesseract.js-core/${f}`, f]),
  ["@tesseract.js-data/eng/4.0.0_best_int/eng.traineddata.gz", "eng.traineddata.gz"],
  ["@tesseract.js-data/hin/4.0.0_best_int/hin.traineddata.gz", "hin.traineddata.gz"],
  ["jsqr/dist/jsQR.js", "jsqr.js"],
]) {
  fs.copyFileSync(path.join(NM, from), path.join(VENDOR, to));
}

// A build is only useful if the engine it shipped is complete: the service
// worker caches a fixed list of modules, and a missing one breaks offline use.
const sw = fs.readFileSync(path.join(DIST, "sw.js"), "utf8");
const listed = [...sw.matchAll(/"\/core\/([a-z]+\.js)"/g)].map((m) => m[1]);
const present = fs.readdirSync(path.join(DIST, "core"));
const missing = listed.filter((f) => !present.includes(f));
if (missing.length) {
  console.error(`build failed: the service worker lists core modules that are not in dist: ${missing.join(", ")}`);
  process.exit(1);
}

const bytes = (dir) =>
  fs.readdirSync(dir, { withFileTypes: true }).reduce((sum, e) => {
    const p = path.join(dir, e.name);
    return sum + (e.isDirectory() ? bytes(p) : fs.statSync(p).size);
  }, 0);

console.log(`dist/ built: ${present.length} core modules, ${(bytes(DIST) / 1024).toFixed(0)} KB total`);
