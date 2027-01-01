// test/unit.test.mjs
// Unit tests for the pieces the corpus test does not pin down: the parser, the
// validators, the IOC export, defanging, and the summary contract.
//
//   node --test test/

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { parseEmail, parseAuthResults, parseAddress } from "../core/parser.js";
import { analyze } from "../core/analyzer.js";
import { narrate } from "../core/summary.js";
import { buildIOCs, iocsToCsv } from "../core/ioc.js";
import { defang, refang } from "../core/defang.js";
import { detectScams } from "../core/scams.js";
import { asString, asReportId, asObject } from "../lib/validate.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const corpus = (rel) => fs.readFileSync(path.join(__dirname, "..", "corpus", rel), "utf8");

test("parser: unfolds headers and keeps the raw line numbers", () => {
  const raw = "From: a@b.example\nSubject: hello\n\tworld\nAuthentication-Results: mx;\n spf=pass smtp.mailfrom=b.example\n\nbody";
  const p = parseEmail(raw);
  const subject = p.helpers.first("subject");
  assert.equal(subject.value, "hello world");
  assert.equal(subject.line, 2);
  assert.equal(p.authResultsHeaders.length, 1);
  assert.equal(p.authResultsHeaders[0].results[0].outcome, "pass");
  assert.equal(p.body, "body");
});

test("parser: parses several Authentication-Results methods", () => {
  const out = parseAuthResults("mx.example; spf=fail smtp.mailfrom=x.example; dkim=none; dmarc=fail header.from=y.example");
  assert.deepEqual(out.map((r) => r.method), ["spf", "dkim", "dmarc"]);
  assert.equal(out[2].domain, "y.example");
});

test("parser: address with display name and angle brackets", () => {
  assert.deepEqual(parseAddress('"PayPal Service" <no-reply@paypa1.example>'), {
    display: "PayPal Service",
    address: "no-reply@paypa1.example",
    domain: "paypa1.example",
  });
});

test("analyzer: a phishing sample is caught with a cited finding", () => {
  const r = analyze(corpus("phishing/01-paypal-account-lock.eml"), {});
  assert.equal(r.verdict, "phishing");
  assert.ok(r.confidence >= 75, `confidence ${r.confidence} should be decisive`);
  const cited = r.findings.filter((f) => f.weight > 0 && f.evidence);
  assert.ok(cited.length >= 3, "most findings should cite an artifact");
  assert.ok(r.findings.some((f) => f.id.startsWith("scam-") === false));
});

test("analyzer: a legitimate newsletter is not flagged", () => {
  const r = analyze(corpus("legit/01-newsletter-bulk.eml"), {});
  assert.equal(r.verdict, "clean");
  assert.ok(r.confidence >= 84);
});

test("analyzer: a named scam category is reported with quoted evidence", () => {
  const r = analyze(corpus("phishing/02-upi-refund-collect.eml"), {});
  assert.equal(r.verdict, "phishing");
  assert.equal(r.scam.primary.key, "bank");
  assert.ok(r.scam.primary.hits.length >= 2);
  assert.ok(r.scam.primary.hits[0].quote.length > 0);
  assert.ok(r.scam.primary.nextStep.length > 20);
});

test("analyzer: quick mode does not punish a message for missing headers", () => {
  const raw = 'From: "Swiggy" <no-reply@swiggy.example>\nSubject: Your order\n\nDelivered in 24 minutes.';
  const r = analyze(raw, {}, { quick: true });
  assert.equal(r.verdict, "clean");
  assert.equal(r.authSummary.spf.source, "not available in this view");
  assert.ok(!r.findings.some((f) => f.id === "auth-none"));
});

test("scams: a plain receipt mentions 'refund' but is not a scam", () => {
  const out = detectScams({ subject: "Refund processed", bodyText: "Your refund of INR 232 has been processed. Nothing further is needed." });
  assert.equal(out.primary, null);
});

test("scams: fee-to-join is decisive for the job category", () => {
  const out = detectScams({ subject: "Internship", bodyText: "Work from home. Earn Rs 25,000 per month. Pay the registration fee of 1,499 to confirm." });
  assert.equal(out.primary.key, "job");
});

test("summary: three lines, narrator source, no empty line", () => {
  const r = analyze(corpus("phishing/04-courier-customs-fee.eml"), {});
  const s = narrate(r);
  assert.equal(s.lines.length, 3);
  assert.equal(s.source, "evidence-narrator");
  for (const line of s.lines) assert.ok(line.trim().length > 10);
});

test("ioc: exports deduplicated indicators and escapes CSV", () => {
  const r = analyze(corpus("phishing/01-paypal-account-lock.eml"), {});
  const bundle = buildIOCs({ id: "abc123", createdAt: new Date().toISOString(), result: r });
  const values = bundle.iocs.map((i) => i.value.toLowerCase());
  assert.equal(new Set(values).size, values.length, "no duplicate indicators");
  assert.ok(bundle.iocs.some((i) => i.type === "url" && i.defanged.includes("[.]")));
  const csv = iocsToCsv(bundle);
  assert.match(csv.split("\n")[0], /^type,value,defanged,risk,note,source$/);

  // Quoting is checked directly, because whether a real note contains a comma
  // depends on the sample.
  const quoted = iocsToCsv({ iocs: [{ type: "domain", value: "a.example", defanged: "a[.]example", risk: "high", note: 'says "hi", then leaves', source: "body" }] });
  assert.ok(quoted.includes('"says ""hi"", then leaves"'), "commas and quotes are escaped");
});

test("defang: round trips", () => {
  const url = "https://paypa1-secure.example/login?x=1";
  assert.equal(defang(url), "hxxps://paypa1-secure[.]example/login?x=1");
  assert.equal(refang(defang(url)), url);
});

test("validate: rejects the wrong shape with a 400", () => {
  assert.throws(() => asObject([1, 2]), /must be a JSON object/);
  assert.throws(() => asString(42, { name: "raw" }), /must be a string/);
  assert.throws(() => asString("x".repeat(20), { name: "raw", max: 10 }), /too long/);
  assert.throws(() => asReportId("../../etc/passwd"), /Invalid report id/);
  assert.equal(asString("  ok  ", { name: "x" }), "ok");
});

test("a message with no headers is still checked as a body", () => {
  // This is the shape the Android app feeds in from a notification or an SMS.
  const body = "Your KYC is expiring today. Scan this QR or your account will be blocked. " +
    "Approve the UPI collect request to receive your refund: https://sbi-kyc-verify.example/up";
  assert.equal(parseEmail(body).bodyOnly, true);
  const r = analyze(body, {});
  assert.equal(r.verdict, "phishing");
  assert.ok(r.scam && r.scam.primary, "a scam category is named");
});

test("an ordinary chat message stays clean", () => {
  const r = analyze("Hi, this is Meera from class. Are we meeting at 6 for the group project?", {});
  assert.equal(r.verdict, "clean");
});
