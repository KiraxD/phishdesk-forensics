// features.js — screenshot and QR reading, the "I already paid" page and the
// share card. Everything here runs in this page; no picture or text is uploaded.

import { readQr } from "/core/qr.js";
import { buildComplaint, checkUtr, factsFromReport } from "/core/complaint.js";

/* ---------- pictures ---------- */

const MAX_SIDE = 2200;

async function toCanvas(blob) {
  const bmp = await createImageBitmap(blob);
  // Small crops read badly, huge photos read slowly: bring both into range.
  const side = Math.max(bmp.width, bmp.height);
  const scale = side > MAX_SIDE ? MAX_SIDE / side : bmp.width < 900 ? Math.min(2, MAX_SIDE / side) : 1;
  const c = document.createElement("canvas");
  c.width = Math.max(1, Math.round(bmp.width * scale));
  c.height = Math.max(1, Math.round(bmp.height * scale));
  const g = c.getContext("2d", { willReadFrequently: true });
  g.fillStyle = "#fff";
  g.fillRect(0, 0, c.width, c.height);
  g.drawImage(bmp, 0, 0, c.width, c.height);
  bmp.close?.();
  return c;
}

let qrLib = null;
function loadQr() {
  qrLib ||= new Promise((ok, fail) => {
    const s = document.createElement("script"); // the library is a classic script
    s.src = "/vendor/jsqr.js";
    s.onload = () => ok(window.jsQR);
    s.onerror = () => { qrLib = null; fail(new Error("The QR reader could not be loaded.")); };
    document.head.appendChild(s);
  });
  return qrLib;
}

async function qrOn(canvas) {
  const jsQR = await loadQr();
  // A phone photo of a code often needs a smaller copy to lock on to.
  for (const k of [1, 0.5, 0.25]) {
    const w = Math.round(canvas.width * k);
    const h = Math.round(canvas.height * k);
    if (Math.min(w, h) < 60) break;
    const c = document.createElement("canvas");
    c.width = w;
    c.height = h;
    const g = c.getContext("2d", { willReadFrequently: true });
    g.drawImage(canvas, 0, 0, w, h);
    const hit = jsQR(g.getImageData(0, 0, w, h).data, w, h, { inversionAttempts: "attemptBoth" });
    if (hit?.data) {
      // Blank the code out, or the text reader tries to read its squares.
      const at = Object.values(hit.location).filter((v) => v && "x" in v);
      const xs = at.map((v) => v.x / k);
      const ys = at.map((v) => v.y / k);
      const pad = (Math.max(...xs) - Math.min(...xs)) * 0.06;
      const big = canvas.getContext("2d");
      big.fillStyle = "#fff";
      big.fillRect(Math.min(...xs) - pad, Math.min(...ys) - pad, Math.max(...xs) - Math.min(...xs) + 2 * pad, Math.max(...ys) - Math.min(...ys) + 2 * pad);
      return hit.data;
    }
  }
  return "";
}

/** QR codes in images attached to an email. Failures are silent: it is a bonus. */
export async function qrInImages(images) {
  const out = [];
  for (const img of images) {
    try {
      const text = await qrOn(await toCanvas(new Blob([img.bytes], { type: img.type })));
      if (text) out.push(text);
    } catch { /* not a picture this browser can open */ }
  }
  return out;
}

let readerJob = null;
let onReaderProgress = null;
function reader() {
  readerJob ||= import("/vendor/tesseract.js")
    .then((m) => (m.createWorker || m.default.createWorker)(["eng", "hin"], 1, {
      workerPath: "/vendor/worker.js",
      corePath: "/vendor",
      langPath: "/vendor",
      workerBlobURL: false,
      cacheMethod: "none", // the service worker already keeps these files
      logger: (m) => onReaderProgress?.(m),
    }))
    .catch((e) => { readerJob = null; throw e; });
  return readerJob;
}

/** Tidy the usual misreadings that would hide a link or glue lines together. */
function tidy(text) {
  return String(text || "")
    .replace(/\bhttps?\s*[:;]\s*\/\s*\/\s*/gi, (m) => (/^https/i.test(m) ? "https://" : "http://"))
    .replace(/[|]{2,}/g, " ")
    .split("\n").map((l) => l.trim()).filter((l) => /[\p{L}\p{N}]{2}/u.test(l)).join("\n");
}

/** Read one picture: its QR code, if any, and its words. */
export async function readPicture(blob, onStep = () => {}) {
  if (!/^image\//.test(blob.type || "image/")) throw new Error("That file is not a picture.");
  if (blob.size > 20_000_000) throw new Error("That picture is over 20 MB. Crop it and try again.");
  onStep("Looking for a QR code…");
  let canvas;
  try { canvas = await toCanvas(blob); } catch { throw new Error("This browser could not open that picture. Try a PNG or JPG."); }
  let qr = "";
  try { qr = await qrOn(canvas); } catch { /* the words can still be read */ }
  onStep("Getting the text reader ready…");
  onReaderProgress = (m) => {
    if (m.status === "recognizing text") onStep(`Reading the text… ${Math.round(m.progress * 100)}%`);
  };
  let text = "";
  let failed = false;
  try {
    const worker = await reader();
    text = tidy((await worker.recognize(canvas)).data.text);
  } catch (e) {
    failed = true;
    if (!qr) throw new Error("The text reader could not start. Check your connection and try again, or paste the message as text.");
  } finally {
    onReaderProgress = null;
  }
  return { text, qr: qr ? [qr] : [], failed };
}

/* ---------- "I already paid" ---------- */

const CASES = {
  paid: {
    label: "I sent money",
    steps: [
      ["Call 1930 now", "The national cyber fraud helpline. The sooner they have it, the better the chance the money is still there to freeze."],
      ["Tell your bank or payment app", "Use the number on your card or inside the app. Ask them to raise a fraud dispute and give you a reference number."],
      ["File it on cybercrime.gov.in", "Use the draft below. Keep the acknowledgement number."],
      ["Keep everything", "Do not delete the chat, the call log or the SMS. Take screenshots."],
      ["Send nothing more", "Anyone who offers to get the money back for a fee is the same scam again."],
    ],
  },
  secret: {
    label: "I shared an OTP, PIN or password",
    steps: [
      ["Block the card and UPI from your bank's app", "If you cannot log in, call the number on the back of your card."],
      ["Change the password", "Do it from a device you trust, starting with your email, then your bank."],
      ["Check for payments you did not make", "If money has gone, call 1930 straight away."],
      ["Sign out everywhere else", "Most accounts have a list of logged-in devices under Security."],
    ],
  },
  app: {
    label: "I installed an app they sent",
    steps: [
      ["Turn on airplane mode", "This stops the app reading new OTPs or sending anything out."],
      ["Call your bank from another phone", "Ask them to block cards, UPI and net banking."],
      ["Remove the app", "Settings, Apps. If it will not uninstall, first switch it off under Device admin apps and Accessibility."],
      ["Change passwords from another device", "If anything still looks wrong, back up your photos and factory reset the phone."],
      ["If money has gone, call 1930", "Then file it on cybercrime.gov.in."],
    ],
  },
};

const FIELDS = [
  ["amount", "Amount lost (₹)", "numeric"],
  ["when", "Date and time of payment", "text"],
  ["bank", "Your bank or payment app", "text"],
  ["utr", "Transaction ID / UTR", "numeric"],
  ["paidTo", "Money went to (UPI ID, account, number)", "text"],
  ["contact", "Their phone, email or username", "text"],
  ["name", "Your name", "text"],
  ["mobile", "Your mobile number", "tel"],
];

export function paidHtml(esc, which, report) {
  const c = CASES[which] || CASES.paid;
  const f = factsFromReport(report?.result);
  return `
    <p class="eyebrow">Emergency steps · India</p>
    <h1 class="title">Act now, in this order.</h1>
    <div class="seg" role="group" aria-label="What happened">${Object.entries(CASES).map(([k, v]) =>
      `<button type="button" class="seg-btn" data-case="${k}" aria-pressed="${v === c}">${v.label}</button>`).join("")}</div>
    <div class="row urgent">
      <a class="btn primary grow" href="tel:1930">Call 1930</a>
      <a class="btn grow" href="https://cybercrime.gov.in" target="_blank" rel="noopener noreferrer">Open cybercrime.gov.in</a>
    </div>
    <div class="card"><ol class="steps">${c.steps.map(([t, d]) => `<li><b>${t}</b><span>${d}</span></li>`).join("")}</ol></div>
    <div class="card">
      <h2 class="sec">Complaint draft</h2>
      <p class="note form-note">Fill in what you know. Leave the rest: a quick report with gaps beats a complete one tomorrow. This stays on your phone and is not saved.</p>
      <form id="complaint" class="form" autocomplete="off">
        ${FIELDS.map(([k, label, mode]) => `<label>${label}<input class="field one" name="${k}" inputmode="${mode}" value="${esc(f[k] || "")}"></label>`).join("")}
        <p class="tiny hint" id="utrHint" role="status"></p>
        <label>What happened<textarea class="field short" name="story" placeholder="How they contacted you, what they said, what you did"></textarea></label>
      </form>
      <h3 class="sub">Ready to send</h3>
      <pre class="draft" id="draft"></pre>
      <div class="row">
        <button class="btn primary grow" id="copyDraft">Copy</button>
        <button class="btn" id="shareDraft">Share</button>
      </div>
      <p class="tiny">PhishDesk cannot file this for you, and reporting does not guarantee the money comes back.</p>
    </div>`;
}

export function wirePaid(root, report, { toast, onCase }) {
  root.querySelectorAll("[data-case]").forEach((b) => b.addEventListener("click", () => onCase(b.dataset.case)));
  const form = root.querySelector("#complaint");
  const draft = root.querySelector("#draft");
  const auto = factsFromReport(report?.result);
  const update = () => {
    const v = Object.fromEntries(new FormData(form));
    draft.textContent = buildComplaint({ ...v, scam: auto.scam, links: auto.links });
    root.querySelector("#utrHint").textContent = checkUtr(v.utr);
  };
  form.addEventListener("input", update);
  form.addEventListener("submit", (e) => e.preventDefault());
  update();
  const copy = async () => {
    try { await navigator.clipboard.writeText(draft.textContent); toast("Complaint copied"); }
    catch { toast("Could not copy. Press and hold the text to select it."); }
  };
  root.querySelector("#copyDraft").addEventListener("click", copy);
  const share = root.querySelector("#shareDraft");
  if (!navigator.share) share.hidden = true;
  share.addEventListener("click", () => navigator.share({ title: "Cyber fraud complaint", text: draft.textContent }).catch(() => {}));
}

/* ---------- share card ---------- */
// Made to be forwarded in a family group, so it says what to do and carries
// nothing from the message itself: no sender, no quotes, no links.

const HI = {
  title: { phishing: "यह धोखाधड़ी लगती है", suspicious: "सावधान रहें", clean: "कुछ गलत नहीं मिला" },
  general: {
    phishing: "लिंक न खोलें, जवाब न दें और कोई पैसा न भेजें। मैसेज डिलीट कर दें।",
    suspicious: "कुछ भी करने से पहले उस व्यक्ति या कंपनी को उनके असली नंबर पर कॉल करके पूछें।",
    clean: "फिर भी OTP, PIN या पासवर्ड किसी को न दें।",
  },
  job: "असली कंपनी नौकरी के लिए कभी पैसे नहीं मांगती। कोई फीस न दें।",
  prize: "जिस लॉटरी में आपने हिस्सा नहीं लिया, उसे आप जीत नहीं सकते। कोई फीस न दें।",
  invest: "पक्के मुनाफे का वादा हमेशा झूठ होता है। पैसे न लगाएं।",
  courier: "पार्सल की जानकारी सिर्फ कूरियर की असली वेबसाइट पर देखें। लिंक से पैसे न दें।",
  bank: "बैंक कभी लिंक या कॉल पर OTP, PIN या KYC नहीं मांगता। अपने बैंक ऐप में खुद देखें।",
  techsupport: "कोई कंपनी खुद फोन करके वायरस की बात नहीं करती। AnyDesk या TeamViewer इंस्टॉल न करें।",
  suspension: "लिंक से लॉगिन न करें। ऐप या वेबसाइट खुद खोलकर देखें।",
  extortion: "पैसे न भेजें और जवाब न दें। 1930 पर शिकायत करें।",
  govt: "सरकारी काम मैसेज के लिंक से नहीं होता। असली वेबसाइट खुद खोलें।",
  gambling: "ऐसी बेटिंग या कसीनो साइट पर पैसे न डालें। जीत का पैसा कभी नहीं मिलता।",
  dating: "जवाब न दें और पैसे या फोटो न भेजें। ये प्रोफाइल नकली होती हैं।",
  loan: "लोन के लिए पहले फीस न दें और लिंक से लोन ऐप इंस्टॉल न करें।",
  arrest: "डिजिटल अरेस्ट जैसी कोई चीज़ नहीं होती। फोन काटें और 1930 पर बताएं।",
  utility: "मैसेज के नंबर पर कॉल न करें। बिल अपने बिजली बोर्ड के ऐप में देखें।",
  apk: "यह ऐप इंस्टॉल न करें। यह आपके OTP पढ़कर खाता खाली कर सकता है।",
  family: "पैसे भेजने से पहले उस व्यक्ति को उनके पुराने नंबर पर कॉल करें।",
};
const EN_TITLE = { phishing: "This looks like a scam", suspicious: "Be careful with this one", clean: "Nothing suspicious found" };
const EN_STEP = {
  phishing: "Do not open the link, reply or send money. Delete the message.",
  suspicious: "Before you do anything, call the person or company on a number you already have.",
  clean: "Still never give anyone your OTP, PIN or password.",
};

function wrap(g, text, x, y, width, lh, maxLines = 9) {
  const words = String(text).split(/\s+/);
  let line = "";
  let n = 0;
  for (const w of words) {
    const next = line ? `${line} ${w}` : w;
    if (g.measureText(next).width > width && line) {
      g.fillText(line, x, y);
      y += lh;
      line = w;
      if (++n >= maxLines) return y;
    } else line = next;
  }
  if (line) { g.fillText(line, x, y); y += lh; }
  return y;
}

export function cardText(result, lang) {
  const v = result.verdict;
  const pay = v === "clean" && (result.qr || []).find((q) => q.kind === "upi");
  const scam = result.scam?.primary;
  if (lang === "hi") {
    return {
      title: pay ? "यह QR पैसे लेता है, देता नहीं" : scam && v === "suspicious" ? "यह धोखाधड़ी हो सकती है" : HI.title[v],
      kind: "",
      step: pay ? "स्कैन करके PIN डालने पर पैसा आपके खाते से जाएगा। पैसे पाने के लिए PIN नहीं लगता।" : (scam && HI[scam.key]) || HI.general[v],
      foot: "पैसे भेज दिए? तुरंत 1930 पर कॉल करें।",
    };
  }
  return {
    title: pay ? "This QR takes money, it does not give it" : scam && v === "suspicious" ? "This may be a scam" : EN_TITLE[v],
    kind: scam ? scam.name : "",
    step: pay ? "Scanning it and entering your PIN sends money out. You never need a PIN to receive money." : scam ? scam.nextStep : EN_STEP[v],
    foot: "Already paid? Call 1930 right away.",
  };
}

export async function drawCard(result, lang) {
  const t = cardText(result, lang);
  const c = document.createElement("canvas");
  c.width = 1080;
  c.height = 1350;
  const g = c.getContext("2d");
  const colour = { phishing: "#a62b22", suspicious: "#8a6410", clean: "#1d6b48" }[result.verdict];
  const font = (px, w = 400) => `${w} ${px}px Inter, "Noto Sans Devanagari", "Nirmala UI", "Kohinoor Devanagari", system-ui, sans-serif`;
  g.fillStyle = "#f4f3f0";
  g.fillRect(0, 0, 1080, 1350);
  g.fillStyle = colour;
  g.fillRect(0, 0, 1080, 560);
  g.fillStyle = "#fff";
  g.textBaseline = "top";
  g.font = font(34, 500);
  g.fillText("PhishDesk", 80, 76);
  g.font = font(84, 700);
  let y = wrap(g, t.title, 80, 190, 920, 104, 3);
  if (t.kind) { g.font = font(40); wrap(g, t.kind, 80, y + 8, 920, 50, 1); }
  g.fillStyle = "#1a1a1e";
  g.font = font(50, 500);
  wrap(g, t.step, 80, 630, 920, 74, 7);
  g.fillStyle = "#1a1a1e";
  g.fillRect(80, 1200, 920, 2);
  g.font = font(40, 600);
  g.fillText(t.foot, 80, 1236);
  return new Promise((ok, fail) => c.toBlob((b) => (b ? ok(b) : fail(new Error("The card could not be drawn."))), "image/png"));
}

export { readQr };
