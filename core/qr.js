// core/qr.js
// Say in plain words what a QR code would do before anyone scans it with a
// payment app. Input is the decoded text; reading the picture is the host's job.

import { defang } from "./defang.js";

const money = (v) => {
  const n = Number(String(v || "").replace(/,/g, ""));
  return Number.isFinite(n) && n > 0 ? n : null;
};

/**
 * @param {string} text decoded QR payload
 * @returns {{kind:"upi"|"url"|"text", raw:string, title:string, detail:string, ...}|null}
 */
export function readQr(text) {
  const raw = String(text || "").trim();
  if (!raw) return null;

  if (/^upi:\/\//i.test(raw)) {
    const query = new URLSearchParams(raw.split("?").slice(1).join("?"));
    const get = (k) => (query.get(k) || "").trim().slice(0, 120);
    const action = (raw.match(/^upi:\/\/([a-z]+)/i) || [])[1]?.toLowerCase() || "pay";
    const mandate = action === "mandate";
    const payee = get("pn");
    const vpa = get("pa");
    const amount = money(get("am"));
    const who = payee ? `${payee} (${vpa || "no UPI ID"})` : vpa || "an unnamed account";
    const sum = amount ? `₹${amount.toLocaleString("en-IN")}` : "an amount you type in";
    return {
      kind: "upi", raw, mandate, payee, vpa, amount, note: get("tn"),
      title: mandate ? `This QR sets up an automatic payment to ${who}` : `This QR pays ${sum} to ${who}`,
      detail: mandate
        ? "Approving it lets them take money again later without asking. Only do this for a subscription you chose yourself."
        : "Scanning and entering your PIN sends money out of your account. A QR code can never put money into it. The name shown here is typed by whoever made the code, so check the name your own app shows.",
    };
  }

  if (/^https?:\/\//i.test(raw) || /^www\./i.test(raw)) {
    const url = /^www\./i.test(raw) ? `http://${raw}` : raw;
    let host = "";
    try { host = new URL(url).hostname.toLowerCase(); } catch { /* keep the raw text */ }
    return {
      kind: "url", raw, url, host,
      title: `This QR opens ${host || "a web address"}`,
      detail: `Full address: ${defang(url).slice(0, 300)}`,
    };
  }

  return { kind: "text", raw, title: "This QR holds plain text", detail: raw.slice(0, 300) };
}
