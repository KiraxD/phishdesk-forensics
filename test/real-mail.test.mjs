// test/real-mail.test.mjs
// Shapes that real messages have and hand-written samples usually do not, plus
// the scams and the genuine messages that were once judged wrongly.

import test from "node:test";
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import { analyze } from "../core/analyzer.js";
import { parseEmail } from "../core/parser.js";
import { extractLinks, registrableDomain } from "../core/links.js";
import { withoutAdvice } from "../core/advice.js";
import { readQr } from "../core/qr.js";
import { buildComplaint, checkUtr } from "../core/complaint.js";
import { findPrior, updateRecord } from "../core/history.js";
import { SAMPLES } from "../core/samples.js";
import { buildIOCs, iocsToCsv } from "../core/ioc.js";

const b64 = (s) => Buffer.from(s).toString("base64").replace(/.{76}/g, "$&\n");
const PASS = (d) => `Received: from mail.${d} (mail.${d} [203.0.113.9])\n by mx.google.com; Sat, 2 Jan 2027 02:00:00 -0800\nAuthentication-Results: mx.google.com;\n dkim=pass header.i=@${d};\n spf=pass smtp.mailfrom=b@${d};\n dmarc=pass header.from=${d}\nReturn-Path: <b@${d}>\n`;

test("a message whose first header is folded keeps its headers", () => {
  const p = parseEmail("Received: from a.example\n by b.example; Sat, 2 Jan 2027 02:00:00 -0800\nFrom: A <a@a.example>\nSubject: hi\n\nbody");
  assert.equal(p.bodyOnly, undefined);
  assert.equal(p.from.address, "a@a.example");
  assert.equal(p.subject, "hi");
});

test("base64 and quoted-printable parts are decoded before the rules read them", () => {
  const html = '<p>Your KYC is pending</p><a href="https://evil.example/a?x=1&amp;y=2">Update now</a>';
  const qp = html.replace(/=/g, "=3D").replace("pending", "pen=\nding");
  for (const [cte, body] of [["base64", b64(html)], ["quoted-printable", qp]]) {
    const raw = `From: a@b.example\nSubject: x\nContent-Type: multipart/alternative; boundary="B"\n\n--B\nContent-Type: text/html; charset=utf-8\nContent-Transfer-Encoding: ${cte}\n\n${body}\n--B--`;
    const p = parseEmail(raw);
    assert.match(p.body, /KYC is pending/, cte);
    assert.equal(extractLinks(p.body)[0].url, "https://evil.example/a?x=1&y=2", cte);
  }
});

test("encoded words use their own charset", () => {
  assert.equal(parseEmail("From: a@b.example\nSubject: =?UTF-8?Q?=C3=A9t=C3=A9?= =?ISO-8859-1?Q?_=E9?=\n\nx").subject, "été é");
});

test("only the receiving server's authentication result counts", () => {
  const p = parseEmail("Authentication-Results: mx.real; spf=fail smtp.mailfrom=x.example\nAuthentication-Results: typed.by.sender; dmarc=pass header.from=x.example\nFrom: a@x.example\nSubject: hi\n\nx");
  assert.deepEqual(p.authResultsHeaders.flatMap((h) => h.results.map((r) => r.method)), ["spf"]);
});

test("a body full of broken tags is read in reasonable time", () => {
  for (const junk of ["<a ", "<form ", "<input ", "<style", "<a href=x>"]) {
    const t = performance.now();
    analyze(`From: a@b.example\nSubject: x\n\n${junk.repeat(60000 / junk.length)}`, {});
    assert.ok(performance.now() - t < 1500, junk);
  }
});

test("genuine messages that used to be flagged stay clean", () => {
  const good = {
    "hdfc on .bank.in": `${PASS("hdfc.bank.in")}From: HDFC Bank <alerts@hdfc.bank.in>\nSubject: UPI txn\n\nDear Customer, Rs.250 has been debited to VPA shop@ybl. Not you? Call 18002586161. https://www.hdfc.bank.in/`,
    "otp mail": `${PASS("zerodha.com")}From: Zerodha <no-reply@zerodha.com>\nSubject: Your OTP\n\nYour OTP is 482913. Do not share OTP with anyone. We never ask you to share your password or PIN.`,
    "bank advice": `${PASS("axisbank.com")}From: Axis Bank <alerts@axisbank.com>\nSubject: Stay safe\n\nAxis Bank never asks you to share the OTP, CVV or PIN. https://www.axisbank.com`,
    "delivery otp": "Your Delhivery shipment 1234567 is out for delivery today. Share OTP 4821 with the agent on delivery.",
    "friend": "hey can you accept the payment request for the trip, Rs 1200",
    "exam fee": `${PASS("kiit.ac.in")}From: Exam Cell <exam@kiit.ac.in>\nSubject: Last date\n\nPay the examination registration fee within 5 days on the portal.`,
    "google return link": `${PASS("accounts.google.com")}From: Google <no-reply@accounts.google.com>\nSubject: Security alert\n\nA new sign-in on Windows. https://accounts.google.com/AccountChooser?continue=https://myaccount.google.com/alert`,
  };
  for (const [name, raw] of Object.entries(good)) {
    const r = analyze(raw, {});
    assert.equal(r.verdict, "clean", `${name}: ${r.score} ${r.findings.filter((f) => f.weight > 0).map((f) => f.id)}`);
  }
});

test("scams that used to pass are caught, in three languages", () => {
  const bad = {
    arrest: "This is CBI officer. A parcel in your name with drugs was seized in Mumbai. You are under digital arrest. Join the Skype video call now and do not tell anyone.",
    utility: "प्रिय ग्राहक, आपका बिजली कनेक्शन आज रात 9:30 बजे काट दिया जाएगा। तुरंत अधिकारी को कॉल करें 9876543210",
    apk: "PM Kisan: 2000 Rs pending. Install app to receive http://pmkisan-yojana.in/PMKisan.apk",
    bank: "HDFC: your netbanking is locked. Update PAN now at hdfc-pan-verify.in/login",
    family: "Hi mom this is my new number, my phone broke. I had an accident and need money, send 20000 urgent",
  };
  for (const [key, raw] of Object.entries(bad)) {
    const r = analyze(raw, {});
    assert.notEqual(r.verdict, "clean", `${key}: ${r.score}`);
    assert.equal(r.scam.primary?.key, key);
  }
  assert.notEqual(analyze("Aapka SBI YONO khata aaj band ho jayega. Turant apna PAN card update karein: http://sbi-yono-pan.in.net/up", {}).verdict, "clean");
  const hosted = analyze(`${PASS("corp-mailer.example")}From: IT <it@corp-mailer.example>\nSubject: Mailbox full\n\nIncrease your mailbox quota now: https://mailbox-upgrade.web.app/login`, {});
  assert.notEqual(hosted.verdict, "clean");
});

test("safety advice is removed, a real ask is not", () => {
  assert.doesNotMatch(withoutAdvice("Never share your OTP with anyone."), /OTP/);
  assert.doesNotMatch(withoutAdvice("OTP kisi ke saath share na karein."), /OTP/);
  for (const ask of ["Share the OTP now.", "If you do not share the OTP your account will be blocked.", "Do not worry, share the OTP with our officer."]) {
    assert.match(withoutAdvice(ask), /OTP/, ask);
  }
});

test("each free-hosting site is its own domain, and .bank.in is a suffix", () => {
  assert.equal(registrableDomain("a.b.github.io"), "b.github.io");
  assert.equal(registrableDomain("www.sbi.bank.in"), "sbi.bank.in");
});

test("qr: says who is paid and that money leaves", () => {
  const q = readQr("upi://pay?pa=refund.help@ybl&pn=Amazon%20Refund&am=4999&tn=refund");
  assert.equal(q.kind, "upi");
  assert.equal(q.amount, 4999);
  assert.match(q.title, /₹4,999 to Amazon Refund \(refund\.help@ybl\)/);
  assert.equal(readQr("upi://mandate?pa=x@ybl").mandate, true);

  const scam = analyze("Scan to receive your refund", {}, { qr: [q.raw] });
  assert.equal(scam.verdict, "phishing");
  assert.equal(analyze("", {}, { qr: ["upi://pay?pa=shop@ybl&pn=Shop"] }).verdict, "clean");
  assert.equal(analyze("", {}, { qr: ["https://sbi.verify-kyc.example/x"] }).links[0].source, "qr");
});

test("complaint: keeps gaps visible and links untappable", () => {
  const t = buildComplaint({ amount: "5000", links: ["https://evil.example/x"] });
  assert.match(t, /Amount lost \(Rs\): 5000/);
  assert.match(t, /UTR: \[fill in\]/);
  assert.doesNotMatch(t, /https:\/\/evil/);
  assert.equal(checkUtr("123456789012"), "");
  assert.notEqual(checkUtr("123"), "");
});

test("history: a copied name from a new address is found", () => {
  const store = { "boss@corp.example": updateRecord(null, { fromAddress: "boss@corp.example", fromDomain: "corp.example", fromName: "Asha Verma" }) };
  const raw = "From: Asha Verma <asha@mail-corp.example>\nSubject: hi\n\nhello";
  const r = analyze(raw, {}, { history: findPrior(store, "asha@mail-corp.example", "Asha Verma") });
  assert.deepEqual(r.history.keys, ["senderDomainChanged"]);
  assert.equal(analyze(raw, {}, { history: findPrior({}, "asha@mail-corp.example", "Asha Verma") }).history.isFirst, true);
});

test("csv export cannot start a formula", () => {
  const result = analyze('From: a@b.example\nSubject: =HYPERLINK("http://x")\n\nhi', {});
  for (const row of iocsToCsv(buildIOCs({ id: "x", result })).split("\n")) assert.doesNotMatch(row, /(^|,)"?[=+@]/);
});

test("server: strangers cannot store, list, read or delete reports", async () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "phishdesk-"));
  const port = 3900 + Math.floor(Math.random() * 90);
  const child = spawn(process.execPath, ["server.js"], {
    cwd: path.join(import.meta.dirname ?? new URL(".", import.meta.url).pathname, ".."),
    env: { ...process.env, PORT: String(port), DATA_DIR: dir, PHISHDESK_API_TOKEN: "secret-token", LOG_LEVEL: "error", VERCEL: "" },
  });
  try {
    const base = `http://127.0.0.1:${port}/api`;
    for (let i = 0; i < 50; i++) { try { await fetch(`${base}/health`); break; } catch { await new Promise((r) => setTimeout(r, 100)); } }
    const post = (headers) => fetch(`${base}/analyze`, { method: "POST", headers: { "content-type": "application/json", ...headers }, body: JSON.stringify({ raw: "From: a@b.example\nSubject: s\n\nx" }) }).then((r) => r.json());
    const owner = { authorization: "Bearer secret-token" };
    assert.equal((await post({})).id, null);
    const { id } = await post({ ...owner });
    assert.ok(id);
    for (const [method, p] of [["GET", "/history"], ["GET", `/report/${id}`], ["GET", `/report/${id}/export.csv`], ["DELETE", `/report/${id}`]]) {
      assert.equal((await fetch(base + p, { method })).status, 401, `${method} ${p}`);
    }
    assert.equal((await fetch(`${base}/report/${id}`, { headers: owner })).status, 200);
    const codes = [];
    for (let i = 0; i < 40; i++) codes.push((await fetch(`${base}/health`, { headers: { "x-forwarded-for": `9.9.9.${i}` } })).status);
    assert.ok(codes.includes(429), "a made-up X-Forwarded-For must not reset the limit");
  } finally {
    child.kill();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("disguised brand names are read the way they look", () => {
  const vs = "\u{e0119}";
  const split = `Received: from a.example\n by b.example; Sat, 2 Jan 2027 02:00:00 -0800\nFrom: Mi${vs}cro${vs}soft <x@cafe-site.example>\nSubject: Your account\n\nUpdate your account https://cafe-site.example/a`;
  const r = analyze(split, {});
  assert.equal(r.verdict, "phishing");
  assert.ok(r.findings.some((f) => f.id === "content-split-words"));
  assert.ok(r.findings.some((f) => f.id === "id-displayname-spoof"));
  // Cyrillic letters inside English words
  assert.notEqual(analyze("Ve\u0433i\u0443 your Led\u0261er: v\u0435rify y\u043eur w\u0430ll\u0435t now https://x.example/a", {}).verdict, "clean");
});

test("hindi joiners and real russian are not a disguise", () => {
  const ids = (raw) => analyze(raw, {}).findings.map((f) => f.id);
  assert.ok(!ids("क्\u200dया आप कल आएंगे? मैं स्टेशन पर मिलूँगा।").includes("content-split-words"));
  assert.ok(!ids("Привет! Завтра встречаемся в семь у метро.").includes("content-mixedScriptBody"));
});

test("web pages and phone profiles as attachments are flagged", () => {
  const att = (name) => analyze(`From: a@b.example\nSubject: invoice\nContent-Type: multipart/mixed; boundary="B"\n\n--B\nContent-Type: text/plain\n\nSee attached.\n--B\nContent-Type: application/octet-stream; name="${name}"\nContent-Disposition: attachment; filename="${name}"\n\nx\n--B--`, {}).verdict;
  assert.notEqual(att("invoice.html"), "clean");
  assert.notEqual(att("card.mobileconfig"), "clean");
  assert.equal(att("invoice.pdf"), "clean");
});

test("small oddities alone never make a message suspicious", () => {
  const r = analyze("From: News <news@paper.example>\nSubject: Weekly round-up!!\nReturn-Path: <b@mailer.example>\nMessage-ID: <1@other.example>\n\nDear customer, the new issue is out. Click here: https://paper.example/a", {});
  assert.equal(r.verdict, "clean");
});

test("every built-in sample gets the verdict its label promises", () => {
  for (const s of SAMPLES) assert.equal(analyze(s.raw, {}).verdict, s.expected, s.key);
});
