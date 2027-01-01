// lib/store.js
// Tiny durable JSON store for analysis history. Persists under
// process.env.DATA_DIR (falling back to ./data). Atomic writes, no deps.

import fs from "node:fs";
import path from "node:path";
import crypto from "node:crypto";
import { config } from "./config.js";

const DATA_DIR = config.dataDir || path.join(process.cwd(), "data");
const DB_FILE = path.join(DATA_DIR, "reports.json");

function ensure() {
  fs.mkdirSync(DATA_DIR, { recursive: true });
  if (!fs.existsSync(DB_FILE)) fs.writeFileSync(DB_FILE, JSON.stringify({ reports: [] }, null, 2));
}

function load() {
  ensure();
  try {
    return JSON.parse(fs.readFileSync(DB_FILE, "utf8"));
  } catch {
    return { reports: [] };
  }
}

function save(db) {
  ensure();
  const tmp = DB_FILE + "." + crypto.randomBytes(4).toString("hex") + ".tmp";
  fs.writeFileSync(tmp, JSON.stringify(db, null, 2));
  fs.renameSync(tmp, DB_FILE);
}

export function newId() {
  // short, URL-safe, unguessable-ish id
  return crypto.randomBytes(6).toString("base64url");
}

export function saveReport(report) {
  const db = load();
  db.reports.unshift(report);
  if (db.reports.length > 500) db.reports.length = 500; // cap
  save(db);
  return report;
}

export function getReport(id) {
  const db = load();
  return db.reports.find((r) => r.id === id) || null;
}

export function listReports(limit = 100) {
  const db = load();
  return db.reports.slice(0, limit).map((r) => ({
    id: r.id,
    createdAt: r.createdAt,
    verdict: r.result.verdict,
    confidence: r.result.confidence,
    score: r.result.score,
    subject: r.result.parsed.subject || "(no subject)",
    from: r.result.parsed.from?.address || "(unknown sender)",
    label: r.label || "",
    findingCount: r.result.findings.length,
  }));
}

export function deleteReport(id) {
  const db = load();
  const before = db.reports.length;
  db.reports = db.reports.filter((r) => r.id !== id);
  save(db);
  return db.reports.length < before;
}

export { DATA_DIR, DB_FILE };
