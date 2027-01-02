// core/complaint.js
// The text someone needs in the worst half hour: a complaint they can read out to
// 1930 or paste into cybercrime.gov.in. Built on the device from what they typed
// and, when there is one, the report on screen.

import { defang } from "./defang.js";

const line = (label, value) => (String(value || "").trim() ? `${label}: ${String(value).trim()}` : `${label}: [fill in]`);

/** UPI and IMPS references are 12 digits. Returns a hint, or "". */
export function checkUtr(value) {
  const d = String(value || "").replace(/\s/g, "");
  if (!d) return "";
  return /^\d{12}$/.test(d) ? "" : "UPI and IMPS reference numbers usually have 12 digits. Check it in your bank app, but do not wait for it: report now and add it later.";
}

/** Facts a report can fill in by itself. */
export function factsFromReport(result) {
  if (!result) return {};
  const facts = result.contentFacts || {};
  const qr = (result.qr || []).find((q) => q.kind === "upi");
  return {
    scam: result.scam?.primary?.name || "",
    paidTo: qr?.vpa || (facts.upiIds || [])[0] || (facts.wallets || [])[0] || "",
    contact: [result.parsed?.from?.address, ...(facts.phones || [])].filter(Boolean).join(", "),
    links: (result.links || []).slice(0, 5).map((l) => l.url),
  };
}

export function buildComplaint(f = {}) {
  const links = (f.links || []).map((u) => `- ${defang(u)}`);
  return [
    "Complaint of online financial fraud",
    "",
    line("Name", f.name),
    line("Mobile number", f.mobile),
    line("Amount lost (Rs)", f.amount),
    line("Date and time of payment", f.when),
    line("My bank or payment app", f.bank),
    line("Transaction ID / UTR", f.utr),
    line("Money went to (UPI ID, account or number)", f.paidTo),
    line("Fraudster's contact", f.contact),
    ...(f.scam ? [`Type of fraud: ${f.scam}`] : []),
    "",
    "What happened:",
    String(f.story || "").trim() || "[describe in a few lines how they contacted you, what they said and what you paid]",
    ...(links.length ? ["", "Links in the message (written so they cannot be tapped):", ...links] : []),
    "",
    "I request you to trace the transaction, freeze the amount in the receiving account and register my complaint.",
  ].join("\n");
}
