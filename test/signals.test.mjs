// test/signals.test.mjs
// Tests for the signal modules added in v1.2: transport, content, brands,
// reputation list and sender history — plus a check that each new corpus sample
// actually produces the finding it was written for.
//
// The corpus runner answers "does the verdict come out right". This file answers
// "did the specific detector fire, and does it stay quiet when it should" — the
// two questions that keep a signal honest.
//
//   node --test test/

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { analyze } from "../core/analyzer.js";
import { parseEmail } from "../core/parser.js";
import { analyzeTransport, receivedTime } from "../core/transport.js";
import {
  analyzeContent, detectPasswordField, detectExternalForm, detectWalletAddress,
  detectUpi, detectUpiCollect, detectQrCode, detectCallbackPressure, detectMacroPrompt,
} from "../core/content.js";
import { classifyIp, isRiskyTld, hostShape, isReservedTld } from "../core/netrep.js";
import { BRANDS, isFreeMail, brandForHost, brandsInText, isBrandDomain } from "../core/brands.js";
import { matchKnownBad, KNOWN_BAD, mergeLists } from "../core/knownbad.js";
import { evaluateHistory, updateRecord, newRecord, senderKey } from "../core/history.js";
import { classifyHost, extractLinks } from "../core/links.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const corpus = (rel) => fs.readFileSync(path.join(__dirname, "..", "corpus", rel), "utf8");

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

test("transport: reads the timestamp off a Received header", () => {
  const t = receivedTime("from a.example (a.example [192.0.2.1]) by b.example; Tue, 16 Dec 2026 02:14:55 -0800 (PST)");
  assert.equal(new Date(t).toISOString(), "2026-12-16T10:14:55.000Z");
});

test("transport: flags hops stamped out of order and a long hold", () => {
  const raw = [
    "Received: from mx.example (mx.example [192.0.2.9]) by inbox.example; Fri, 1 Jan 2027 11:00:00 +0530",
    "Received: from relay.example (relay.example [192.0.2.77]) by mx.example; Fri, 1 Jan 2027 11:40:00 +0530",
    "Received: from dsl-1-2-3-4.pool.example (dsl-1-2-3-4.pool.example [192.0.2.77]) by relay.example; Mon, 28 Dec 2026 04:11:00 +0530",
    "From: ap@vendor.example",
    "Subject: remittance",
    "Date: Sat, 26 Dec 2026 03:00:00 +0530",
    "",
    "body",
  ].join("\n");
  const { hits, summary } = analyzeTransport(parseEmail(raw));
  const keys = hits.map((h) => h.key);
  assert.ok(keys.includes("receivedDateInversion"), `expected an inversion, got ${keys}`);
  assert.ok(keys.includes("receivedTimeGap"), `expected a time gap, got ${keys}`);
  assert.ok(keys.includes("dateHeaderSkew"), `expected date skew, got ${keys}`);
  assert.equal(summary.hopCount, 3);
  assert.equal(summary.entryClass, "residential");
});

test("transport: a clean two-hop chain produces no transport findings", () => {
  const raw = corpus("legit/17-brand-own-subdomain.eml");
  const { hits } = analyzeTransport(parseEmail(raw));
  assert.deepEqual(hits.map((h) => h.key), []);
});

test("netrep: classifies hosting and residential addresses, not ordinary ones", () => {
  assert.equal(classifyIp("52.14.22.9").class, "hosting");
  assert.equal(classifyIp("104.131.5.5").class, "hosting");
  assert.equal(classifyIp("192.0.2.10", "dsl-192-0-2-10.pool.example").class, "residential");
  assert.equal(classifyIp("192.0.2.10", "mail.corp.example").class, "unknown");
});

test("netrep: risky TLDs, domain shape and the reserved-TLD exemption", () => {
  assert.equal(isRiskyTld("airtel-reward.top"), true);
  assert.equal(isRiskyTld("hdfcbank.com"), false);
  assert.ok(hostShape("secure-verify-account-9921-update.example").length >= 2);
  assert.equal(isReservedTld("paypa1-secure.example"), true);
  assert.equal(isReservedTld("paypal.com"), false);
});

// ---------------------------------------------------------------------------
// Brands
// ---------------------------------------------------------------------------

test("brands: a brand's own alternative domains are recognised as its own", () => {
  const sbi = BRANDS.find((b) => b.brand === "sbi");
  assert.equal(isBrandDomain("onlinesbi.sbi", sbi), true);
  assert.equal(isBrandDomain("sbi.co.in", sbi), true);
  assert.equal(isBrandDomain("sbi-kyc-verify.com", sbi), false);
  assert.equal(brandForHost("netbanking.hdfcbank.com")?.brand, "hdfc");
});

test("brands: free-mail detection and brand words in a display name", () => {
  assert.equal(isFreeMail("gmail.com"), true);
  assert.equal(isFreeMail("hdfcbank.com"), false);
  assert.deepEqual(brandsInText("HDFC Bank Security").map((b) => b.brand), ["hdfc"]);
  assert.deepEqual(brandsInText("Subsidy application form").map((b) => b.brand), []);
});

test("links: brand as a subdomain of someone else's domain is flagged", () => {
  const cls = classifyHost("hdfcbank.com.netbanking-verify.example");
  assert.ok(cls.flags.includes("brand-subdomain"), cls.flags.join(","));
  assert.equal(cls.brandSubdomain.registrable, "netbanking-verify.example");
});

test("links: a brand's own subdomain is not flagged", () => {
  const cls = classifyHost("netbanking.hdfcbank.com");
  assert.deepEqual(cls.flags.filter((f) => f.startsWith("brand")), []);
});

test("links: anchor text naming a brand on a foreign link, and a redirect parameter", () => {
  const links = extractLinks('<a href="https://click.tracker.example/r?url=https://paypal.com.account-review.example/login">PayPal</a>');
  assert.equal(links.length, 1);
  assert.ok(links[0].flags.includes("anchor-brand-mismatch"));
  assert.ok(links[0].flags.includes("open-redirect-param"));
  assert.equal(links[0].embedded.host, "paypal.com.account-review.example");
});

// ---------------------------------------------------------------------------
// Content
// ---------------------------------------------------------------------------

test("content: a password field and a form posting off-domain", () => {
  const html = '<form action="https://collect.example/post"><input type="password" name="pwd"></form>';
  assert.ok(detectPasswordField(html));
  const form = detectExternalForm(html, "bank.example");
  assert.ok(form);
  assert.match(form.title, /collect\.example/);
  // A form posting to the sender's own domain is not the same thing.
  assert.equal(detectExternalForm(html, "collect.example"), null);
});

test("content: wallet addresses need a payment context to be reported", () => {
  const withContext = detectWalletAddress("Send 0.01 BTC to bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh today");
  assert.ok(withContext);
  assert.equal(withContext.payingContext, true);
  const bare = detectWalletAddress("Reference hash bc1qxy2kgdygjrsqtzq2n0yrf2493p83kkfjhx0wlh");
  assert.equal(bare.payingContext, false);
});

test("content: UPI address and a collect request", () => {
  const upi = detectUpi("Refund desk UPI ID: refund.helpdesk@ybl");
  assert.equal(upi.vpa, "refund.helpdesk@ybl");
  assert.ok(detectUpiCollect("Approve the collect request to receive the amount"));
  assert.equal(detectUpiCollect("Your order was delivered"), null);
});

test("content: scanning a QR code is only a payment signal with money in the message", () => {
  const authApp = detectUpiCollect("Scan this QR code in your authenticator app");
  assert.equal(authApp, null, "2FA set-up must not read as a UPI collect");
  const refund = detectUpiCollect("Scan this QR and approve the request to receive your refund");
  assert.ok(refund);
});

test("content: QR detection, macro instruction, callback pressure", () => {
  assert.ok(detectQrCode('<p>Scan the QR below</p><img src="/qr.png" alt="QR code">', "Scan the QR below", []));
  assert.ok(detectMacroPrompt("Open the file and enable macros when prompted"));
  const pressured = detectCallbackPressure("Call 1800 123 4567 immediately to stop the suspension");
  assert.ok(pressured && pressured.pressured);
  const plain = detectCallbackPressure("For queries call 1800 258 6161 or use the number on your card");
  assert.equal(plain, null);
});

test("content: a clean message yields no body findings", () => {
  const parsed = parseEmail("From: a@b.example\nSubject: hello\n\nSee you at six.");
  const out = analyzeContent({ parsed, bodyText: "See you at six.", html: "", subject: "hello", fromDomain: "b.example", attachments: [] });
  assert.deepEqual(out.hits.map((h) => h.key), []);
});

// ---------------------------------------------------------------------------
// Reputation list
// ---------------------------------------------------------------------------

test("knownbad: matches domains, senders, subjects and paths", () => {
  const out = matchKnownBad({
    fromAddress: "no-reply@mail-delivery92.example",
    fromDomain: "mail-delivery92.example",
    hosts: ["paypa1-secure.example"],
    ips: [],
    subject: "Your account has been limited",
    bodyText: "",
    wallets: [],
    upiIds: [],
    urls: ["https://paypa1-secure.example/account-verify/login"],
  });
  const keys = out.hits.map((h) => h.key).sort();
  assert.deepEqual(keys, ["knownBadDomain", "knownBadPath", "knownBadSender", "knownBadSubject"]);
  assert.equal(out.listVersion, KNOWN_BAD.version);
});

test("knownbad: an ordinary message matches nothing, and a custom list merges", () => {
  const out = matchKnownBad({
    fromAddress: "hello@needl.example", fromDomain: "needl.example",
    hosts: ["needl.example"], ips: [], subject: "Two-factor setup",
    bodyText: "Scan the QR code", wallets: [], upiIds: [], urls: [],
  });
  assert.deepEqual(out.hits, []);
  const merged = mergeLists(KNOWN_BAD, { domains: ["fresh-threat.example"], version: "custom-1" });
  assert.ok(merged.domains.includes("fresh-threat.example"));
  assert.equal(merged.version, "custom-1");
});

// ---------------------------------------------------------------------------
// Sender history
// ---------------------------------------------------------------------------

test("history: first contact is recorded as context, not an accusation", () => {
  const out = evaluateHistory(null, { fromAddress: "new@example.com", fromDomain: "example.com", linkDomains: [], pressureCount: 0 });
  assert.equal(out.isFirst, true);
  assert.deepEqual(out.hits.map((h) => h.key), ["firstContact"]);
});

test("history: a known sender's name on another domain is flagged", () => {
  const rec = updateRecord(newRecord(senderKey("accounts@walnutfolks.example"), 1), {
    fromAddress: "accounts@walnutfolks.example", fromName: "Walnut Folks", fromDomain: "walnutfolks.example",
    linkDomains: ["walnutfolks.example"], pressureCount: 1, moneyRequest: false, verdict: "clean",
  }, 2);
  const out = evaluateHistory(rec, {
    fromAddress: "accounts@walnutfolks-payments.example", fromName: "Walnut Folks", fromDomain: "walnutfolks-payments.example",
    linkDomains: ["walnutfolks.example"], pressureCount: 1, moneyRequest: false,
  });
  assert.ok(out.hits.some((h) => h.key === "senderDomainChanged"));
});

test("history: a first money request and a tone shift on a known sender", () => {
  let rec = null;
  for (let i = 0; i < 3; i++) {
    rec = updateRecord(rec, {
      fromAddress: "ap@vendor.example", fromDomain: "vendor.example",
      linkDomains: ["vendor.example", "vendor.example"], pressureCount: 0,
      moneyRequest: false, verdict: "clean",
    }, i + 1);
  }
  const out = evaluateHistory(rec, {
    fromAddress: "ap@vendor.example", fromDomain: "vendor.example",
    linkDomains: ["vendor.example"], pressureCount: 6, moneyRequest: true,
  });
  const keys = out.hits.map((h) => h.key);
  assert.ok(keys.includes("firstMoneyRequest"), keys.join(","));
  assert.ok(keys.includes("toneShift"), keys.join(","));
  assert.equal(rec.count, 3);
  assert.ok(rec.pressureAvg >= 0);
});

test("history: the record never stores message text", () => {
  const rec = updateRecord(null, {
    fromAddress: "a@b.example", fromDomain: "b.example",
    linkDomains: ["b.example"], pressureCount: 2, moneyRequest: false, verdict: "suspicious",
  }, 5);
  const json = JSON.stringify(rec);
  assert.ok(!json.includes("body"));
  assert.deepEqual(Object.keys(rec).sort(), ["count", "domains", "firstSeen", "key", "lastSeen", "linkDomains", "name", "pressureRaw", "pressureAvg", "sawMoneyRequest", "v", "verdicts"].sort().filter((k) => k !== "pressureRaw"));
});

// ---------------------------------------------------------------------------
// Analyzer integration: signals that need enrichment, and the context rules
// ---------------------------------------------------------------------------

const ALL_PASS = (domain) => [
  "Authentication-Results: mx.example;",
  ` spf=pass smtp.mailfrom=${domain};`,
  ` dkim=pass header.d=${domain};`,
  ` dmarc=pass header.from=${domain}`,
].join("\n");

test("analyzer: a freshly registered sender domain counts when RDAP supplied it", () => {
  const raw = [
    "Received: from mail.example (mail.example [192.0.2.5]) by mx.example; Fri, 1 Jan 2027 10:00:01 +0530",
    "Received: from out.example (out.example [192.0.2.5]) by mail.example; Fri, 1 Jan 2027 10:00:00 +0530",
    ALL_PASS("newco.com"),
    "From: NewCo Accounts <billing@newco.com>",
    "Subject: Invoice 44",
    "Date: Fri, 1 Jan 2027 10:00:00 +0530",
    "",
    "Please find the invoice attached.",
  ].join("\n");
  const plain = analyze(raw, {});
  assert.ok(!plain.findings.some((f) => f.id === "id-sender-domain-fresh"));
  const enriched = analyze(raw, { rdap: { "newco.com": { ageDays: 4, created: "2026-12-28" } } });
  const fresh = enriched.findings.find((f) => f.id === "id-sender-domain-fresh");
  assert.ok(fresh, "expected a fresh-domain finding once RDAP is available");
  assert.ok(fresh.detail.includes("2026-12-28"));
});

test("analyzer: a hosting IP is only counted when the sender did not authenticate", () => {
  const base = [
    "Received: from mx.example (mx.example [192.0.2.5]) by inbox.example; Fri, 1 Jan 2027 10:00:01 +0530",
    "Received: from ec2-52-14-22-9.compute-1.amazonaws.com (ec2-52-14-22-9.compute-1.amazonaws.com [52.14.22.9]) by mx.example; Fri, 1 Jan 2027 10:00:00 +0530",
    "From: Ops <ops@corp.example>",
    "Subject: daily report",
    "Date: Fri, 1 Jan 2027 10:00:00 +0530",
    "",
    "All good today.",
  ].join("\n");
  const unauth = analyze(base, {});
  assert.ok(unauth.findings.some((f) => f.id === "transport-hostingSendingIp"));
  const auth = analyze(base.replace("From: Ops", `${ALL_PASS("corp.example")}\nFrom: Ops`), {});
  assert.ok(!auth.findings.some((f) => f.id === "transport-hostingSendingIp"));
});

test("analyzer: a long redirect chain is reported when enrichment followed it", () => {
  const raw = [
    "Received: from a.example (a.example [192.0.2.5]) by mx.example; Fri, 1 Jan 2027 10:00:01 +0530",
    "Received: from b.example (b.example [192.0.2.5]) by a.example; Fri, 1 Jan 2027 10:00:00 +0530",
    "From: Team <team@a.example>",
    "Subject: document",
    "Date: Fri, 1 Jan 2027 10:00:00 +0530",
    "",
    '<a href="https://hop1.example/go">Open</a>',
  ].join("\n");
  const enrich = {
    redirects: {
      "https://hop1.example/go": {
        chain: [
          { url: "https://hop1.example/go", status: 302, location: "https://hop2.example/x" },
          { url: "https://hop2.example/x", status: 302, location: "https://hop3.example/y" },
          { url: "https://hop3.example/y", status: 200, location: "" },
        ],
        finalUrl: "https://hop3.example/y",
        finalHost: "hop3.example",
      },
    },
  };
  const r = analyze(raw, enrich);
  const f = r.findings.find((x) => x.id.startsWith("link-redirectchain"));
  assert.ok(f, "expected a redirect-chain finding");
  assert.equal(f.weight, 6);
});

test("analyzer: history findings arrive only when a record is supplied", () => {
  const raw = corpus("legit/21-vendor-invoice-with-bank-details.eml");
  const without = analyze(raw, {});
  assert.ok(!without.findings.some((f) => f.category === "history"));
  const withHistory = analyze(raw, {}, {
    history: {
      v: 1, key: "accounts@walnutfolks.example", firstSeen: 1, lastSeen: 2, count: 4,
      domains: ["walnutfolks.example"], linkDomains: ["walnutfolks.example", "a.example", "b.example"],
      pressureAvg: 0, sawMoneyRequest: false, verdicts: ["clean"],
    },
  });
  const keys = withHistory.findings.filter((f) => f.category === "history").map((f) => f.id);
  assert.ok(keys.includes("history-firstMoneyRequest"), keys.join(","));
});

// ---------------------------------------------------------------------------
// Corpus coverage: every new sample must produce the signal it was written for
// ---------------------------------------------------------------------------

const SIGNAL_MAP = {
  "phishing/15-password-form-in-mail.eml": ["content-passwordField", "content-formToExternalHost"],
  "phishing/16-brand-subdomain-link.eml": ["link-brandsub-hdfcbank.com.netbanking-verify.example"],
  "phishing/17-free-mail-ceo-payment.eml": ["id-freemail-claim", "content-paymentAccountRequest"],
  "phishing/18-upi-collect-qr.eml": ["content-upiVpa", "content-upiCollect", "content-qrInBody"],
  "phishing/19-wallet-crypto-invoice.eml": ["content-walletAddress"],
  "phishing/20-macro-document-attachment.eml": ["content-macroPrompt"],
  "phishing/21-risky-tld-callback.eml": ["link-tld-airtel-reward.top", "content-callbackPressure"],
  "phishing/22-received-chain-anomalies.eml": [
    "transport-receivedDateInversion", "transport-receivedTimeGap",
    "transport-dateHeaderSkew", "transport-residentialSendingIp",
  ],
  "phishing/23-mixed-script-brand.eml": ["content-mixedScriptBody"],
  "phishing/24-open-redirect-anchor.eml": ["link-openredirect-click.tracking-provider.example", "link-anchorbrand-click.tracking-provider.example"],
  "phishing/25-known-indicator-match.eml": ["rep-knownBadDomain", "rep-knownBadSender", "rep-knownBadSubject", "rep-knownBadPath"],
  "phishing/26-residential-sender-claiming-bank.eml": ["transport-private-hop"],
  "phishing/27-encoded-obfuscated-body.eml": ["content-entityFlood", "content-oddCharset", "content-spacedLetters", "content-brandCasingAnomaly"],
  "phishing/28-chat-app-callback.eml": ["content-chatAppCallback", "content-callbackPressure"],
};

for (const [file, expected] of Object.entries(SIGNAL_MAP)) {
  test(`corpus signal: ${file} produces ${expected.length} expected finding(s)`, () => {
    const r = analyze(corpus(file), {});
    const ids = r.findings.map((f) => f.id);
    for (const id of expected) {
      assert.ok(ids.includes(id), `${file} did not produce ${id}. Got: ${ids.join(", ")}`);
    }
    // An odd relay path alone is how forwarded mail looks too.
    assert.equal(r.verdict, file.includes("received-chain-anomalies") ? "suspicious" : "phishing");
    const withEvidence = r.findings.filter((f) => f.weight > 0 && f.evidence);
    assert.ok(withEvidence.length >= 2, "every sample should cite evidence");
  });
}

test("corpus signal: every new legitimate sample stays clean", () => {
  const legit = [
    "legit/17-brand-own-subdomain.eml", "legit/18-qr-two-factor-setup.eml",
    "legit/19-support-number-no-pressure.eml", "legit/20-upi-receipt.eml",
    "legit/21-vendor-invoice-with-bank-details.eml", "legit/22-internal-workspace-mail.eml",
    "legit/23-docusign-real-share.eml", "legit/24-marketing-shouting.eml",
  ];
  for (const f of legit) {
    const r = analyze(corpus(f), {});
    assert.equal(r.verdict, "clean", `${f} was flagged ${r.verdict} at score ${r.score}`);
  }
});
