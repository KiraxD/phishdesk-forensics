// options.js — the extension's settings page.
//
// There is nothing to configure any more: the check runs inside the extension,
// so there is no endpoint and no connection test. The page explains that and
// offers a self-test that runs a known scam through the same engine.

import { analyze, narrate } from "./vendor/core.mjs";

const SAMPLE = `From: alerts@sbi-kyc-secure.example
Subject: Your account will be blocked today
Reply-To: refunds.upi@mail-drop.example

Dear customer, your KYC verification is pending. Your account will be blocked
today. Approve the UPI collect request to receive your refund of Rs 4,999:
https://sbi-kyc-secure.example/collect`;

function say(text, kind) {
  const el = document.getElementById("status");
  el.textContent = text;
  el.className = `status ${kind || ""}`;
}

document.getElementById("test").addEventListener("click", () => {
  try {
    const result = analyze(SAMPLE, {});
    result.summary = narrate(result);
    const category = result.scam?.primary?.name;
    say(
      `Local check works: ${result.verdict} · ${result.confidence}%${category ? ` · ${category}` : ""}`,
      "ok",
    );
  } catch (e) {
    say(`The local check failed: ${e?.message || e}`, "err");
  }
});

say("The engine is bundled into this extension. Nothing leaves the browser.", "ok");
