// lib/scams.js
// Message-scam classification.
//
// Phishing asks for credentials; a scam asks for money, a payment, a click or a
// decision. The two overlap, so this runs alongside the phishing evidence and
// names the *kind* of scam, quoting the lines that triggered it and giving one
// safe next step.
//
// Weights are tuned for what actually reaches Indian students: UPI and KYC
// fraud, fake internships, and courier/OTP theft carry more than the generic
// patterns, because those are the ones that cost money here.
//
// Every pattern is a phrase a real message would contain. The category only
// fires when it has enough independent evidence, so a legitimate receipt that
// mentions "refund" once does not become a scam.

const CATEGORIES = [
  {
    key: "job",
    name: "Fake job or internship offer",
    weight: 1.25,
    nextStep:
      "No real employer asks for a registration, training or security fee, and none hires over WhatsApp or Telegram without an interview. Check the role on the company's own careers page and never pay to be hired.",
    patterns: [
      { re: /\b(?:work from home|work-from-home|data entry|part[- ]time job|typing job|copy paste job)\b/i, label: "work-from-home job pitch", w: 7 },
      { re: /\bearn\s*(?:up to\s*)?(?:₹|rs\.?|inr)\s*[\d,]{3,}\s*(?:per|\/)\s*(?:day|week|month)\b/i, label: "daily/monthly earning promise", w: 9 },
      { re: /\b(?:no experience|fresher[s]? welcome|any graduate|10th pass|12th pass)\b/i, label: "no-experience pitch", w: 5 },
      { re: /\b(?:registration|joining|training|security|verification)\s*(?:fee|charge|deposit)\b/i, label: "fee to join", w: 12 },
      { re: /\b(?:interview|hr|offer letter)\b[^.]{0,40}\b(?:whatsapp|telegram)\b/i, label: "interview over chat app", w: 8 },
      { re: /\b(?:internship|job)\b[^.]{0,60}\b(?:immediate joining|limited seats|only \d+ seats)\b/i, label: "urgency in hiring", w: 6 },
      { re: /\b(?:send|share)\s+(?:your\s+)?(?:aadhaar|pan|bank details|account number)\b/i, label: "asks for ID or bank details up front", w: 10 },
    ],
  },
  {
    key: "prize",
    name: "Lottery or prize scam",
    weight: 1.0,
    nextStep:
      "You cannot win a draw you never entered. Do not pay a 'processing' or 'customs' fee and do not share bank or card details to receive a prize.",
    patterns: [
      { re: /\b(?:you(?:'ve| have)? won|congratulations[^.]{0,30}\bwon|lucky (?:winner|draw)|jackpot)\b/i, label: "you have won", w: 12 },
      { re: /\b(?:lottery|lucky draw|kbc|prize money|mega prize)\b/i, label: "lottery or prize draw", w: 9 },
      { re: /\bclaim (?:your )?(?:prize|reward|gift)\b/i, label: "claim your prize", w: 8 },
      { re: /\b(?:processing fee|handling charges|customs duty|tax) [^.]{0,40}\b(?:to release|to claim|before delivery)\b/i, label: "fee to release the prize", w: 12 },
      { re: /\b(?:gift (?:card|voucher) worth|iphone|smartphone)\b[^.]{0,40}\b(?:won|winner|selected)\b/i, label: "high-value gift lure", w: 8 },
    ],
  },
  {
    key: "invest",
    name: "Investment or crypto fraud",
    weight: 1.0,
    nextStep:
      "Guaranteed returns do not exist. Check any adviser on SEBI's registry, never send money to a wallet address from a chat, and treat 'daily profit' plans as theft.",
    patterns: [
      { re: /\b(?:guaranteed|assured|risk[- ]free)\s+(?:returns?|profit|income)\b/i, label: "guaranteed returns", w: 12 },
      { re: /\b(?:double your (?:money|investment)|multiply your money)\b/i, label: "double your money", w: 12 },
      { re: /\b(?:\d+(?:\.\d+)?\s*%\s*(?:daily|per day|weekly|monthly))\b/i, label: "fixed daily/weekly return", w: 11 },
      { re: /\b(?:crypto|bitcoin|usdt|ethereum|binance|wallet address|seed phrase)\b/i, label: "crypto transfer", w: 7 },
      { re: /\b(?:trading signals?|telegram (?:group|channel)|premium (?:group|tips)|portfolio manager)\b/i, label: "signals group", w: 7 },
      { re: /\b(?:invest|deposit)\s+(?:₹|rs\.?|inr)?\s*[\d,]{3,}\b[^.]{0,40}\b(?:profit|return)\b/i, label: "deposit-to-profit pitch", w: 9 },
    ],
  },
  {
    key: "courier",
    name: "Fake courier or delivery message",
    weight: 1.2,
    nextStep:
      "Track a parcel only on the courier's own website with the number you were actually given. No courier, customs office or India Post collects a fee through a link or a UPI ID.",
    patterns: [
      { re: /\b(?:parcel|package|shipment|consignment)\b[^.]{0,60}\b(?:held|customs|clearance|undeliverable|failed delivery|returned)\b/i, label: "parcel held or undeliverable", w: 10 },
      { re: /\b(?:redelivery|re-delivery|clearance|handling|customs)\s*(?:fee|charge|amount)\b/i, label: "fee to release the parcel", w: 12 },
      { re: /\b(?:india post|speed post|dtdc|blue ?dart|delhivery|ekart|dhl|fedex|ups|aramex)\b/i, label: "courier brand named", w: 5 },
      { re: /\b(?:pay|settle)\b[^.]{0,30}\b(?:within|in)\s*\d+\s*(?:hours|hrs|days)\b/i, label: "deadline to pay", w: 7 },
      { re: /\btracking (?:id|number|code)\b[^.]{0,40}\b(?:click|link|here)\b/i, label: "tracking link", w: 5 },
    ],
  },
  {
    key: "bank",
    name: "Bank, KYC or UPI refund scam",
    weight: 1.35,
    nextStep:
      "A bank never asks for KYC, a PIN, an OTP or a UPI collect approval through a link or a call. Check any request inside your own bank app, and decline a collect request you did not start.",
    patterns: [
      { re: /\b(?:kyc|re-?kyc|know your customer)\b/i, label: "KYC", w: 9 },
      { re: /\b(?:upi|gpay|google pay|phonepe|paytm|bhim|vpa|collect request)\b/i, label: "UPI app named", w: 8 },
      { re: /\b(?:account|card)\b[^.]{0,40}\b(?:will be (?:frozen|blocked|suspended)|blocked)\b/i, label: "account will be frozen", w: 11 },
      { re: /\b(?:refund|reversal|cashback)\b[^.]{0,50}\b(?:share|enter|confirm|approve|accept)\b/i, label: "refund that needs approval", w: 12 },
      { re: /\b(?:rbi|reserve bank|npci|income tax refund)\b/i, label: "regulator named", w: 7 },
      { re: /\b(?:approve|accept) (?:the |this )?(?:collect |payment )?request\b/i, label: "asks to approve a request", w: 14 },
      { re: /\benter (?:your )?upi (?:pin|m-?pin)\b/i, label: "asks for the UPI PIN", w: 14 },
      { re: /\bscan (?:this |the |below )?qr\b[^.]{0,90}\b(?:refund|payment|amount|upi|receive|credit|collect)\b/i, label: "scan a QR to receive money", w: 12 },
      { re: /\bshare (?:the )?otp\b/i, label: "asks to share an OTP", w: 14 },
      { re: /\b(?:debit|credit) card\b[^.]{0,40}\b(?:expiry|cvv|pin)\b/i, label: "asks for card details", w: 12 },
    ],
  },
  {
    key: "techsupport",
    name: "Tech support scam",
    weight: 1.0,
    nextStep:
      "Microsoft, Apple and your bank never cold-call or cold-email about a virus. Close the page, do not install AnyDesk or TeamViewer for a stranger, and run your own security software.",
    patterns: [
      { re: /\b(?:microsoft|windows|apple|mac|google)\s*(?:support|security|defender|technician)\b/i, label: "vendor support claimed", w: 9 },
      { re: /\b(?:your (?:computer|device|pc)|this (?:computer|device))\b[^.]{0,50}\b(?:infected|virus|compromised|at risk)\b/i, label: "device is infected", w: 12 },
      { re: /\b(?:call|dial)\b[^.]{0,40}\b(?:\+?\d[\d\s-]{8,})\b/i, label: "call this number", w: 8 },
      { re: /\b(?:anydesk|teamviewer|remote (?:access|desktop)|screen sharing)\b/i, label: "remote access tool", w: 13 },
      { re: /\b(?:subscription|licence|license)\b[^.]{0,40}\b(?:expired|renew)\b[^.]{0,40}\b(?:₹|rs\.?|inr|\$)\s*[\d,]{2,}/i, label: "renewal charge lure", w: 8 },
    ],
  },
  {
    key: "suspension",
    name: "Account suspension threat",
    weight: 1.0,
    nextStep:
      "Log in by typing the address yourself, never through the link. If an account is genuinely at risk, the provider's own app or website will say so.",
    patterns: [
      { re: /\b(?:account|profile|page)\b[^.]{0,40}\b(?:will be|has been|is being)\s*(?:suspended|disabled|deactivated|locked|closed)\b/i, label: "account will be suspended", w: 11 },
      { re: /\b(?:verify|confirm|restore|reactivate)\b[^.]{0,30}\b(?:your )?(?:account|identity|access)\b/i, label: "verify your account", w: 8 },
      { re: /\b(?:within|in)\s*(?:24|48|12)\s*hours\b/i, label: "short deadline", w: 7 },
      { re: /\b(?:final (?:warning|notice)|last (?:warning|chance)|failure to (?:comply|act))\b/i, label: "final warning", w: 9 },
      { re: /\b(?:unusual (?:activity|sign[- ]?in)|new (?:login|sign[- ]?in) (?:attempt|detected))\b/i, label: "unusual activity", w: 6 },
    ],
  },
  {
    key: "extortion",
    name: "Extortion or sextortion",
    weight: 1.1,
    nextStep:
      "Do not pay and do not reply. These are sent in bulk and the claimed recording almost never exists. Change any password you reused, turn on two-factor authentication, and report it.",
    patterns: [
      { re: /\b(?:i (?:have|recorded|hacked)|we (?:have|recorded))\b[^.]{0,60}\b(?:webcam|web cam|camera|screen|contacts|password)\b/i, label: "claims access to your device", w: 13 },
      { re: /\b(?:intimate|private|explicit|sexual)\s*(?:video|photos?|footage|recording)\b/i, label: "intimate footage claimed", w: 14 },
      { re: /\b(?:pay|send)\b[^.]{0,40}\b(?:bitcoin|btc|usdt|crypto|wallet)\b/i, label: "payment in crypto", w: 12 },
      { re: /\b(?:you have|within)\s*\d+\s*(?:hours|hrs)\b[^.]{0,40}\b(?:pay|transfer|leak|send)\b/i, label: "countdown to pay", w: 11 },
      { re: /\b(?:your (?:contacts|friends|family) will (?:see|receive)|i will (?:send|share|leak) (?:it|the video))\b/i, label: "threat to publish", w: 13 },
      { re: /\b(?:i know your password|your password is)\b/i, label: "claims to know your password", w: 12 },
    ],
  },
  {
    key: "govt",
    name: "Fake government or tax notice",
    weight: 1.1,
    nextStep:
      "Government notices arrive by post or inside the department's own portal. Check the department's website yourself; no tax refund, challan or Aadhaar action is completed through a link in a message.",
    patterns: [
      { re: /\b(?:income tax|it department|it notice|tds|form 16|tax refund)\b/i, label: "income tax", w: 8 },
      { re: /\b(?:e-?challan|traffic challan|motor vehicle|parivahan)\b/i, label: "traffic challan", w: 11 },
      { re: /\b(?:aadhaar|pan)\b[^.]{0,40}\b(?:suspended|blocked|deactivated|link(?:ed)?|update)\b/i, label: "Aadhaar or PAN action", w: 11 },
      { re: /\b(?:court (?:notice|summons)|legal action|fir|non-bailable|arrest warrant)\b/i, label: "legal threat", w: 11 },
      { re: /\b(?:gst|gstin|epfo|esic)\b[^.]{0,40}\b(?:notice|due|penalty)\b/i, label: "statutory notice", w: 8 },
      { re: /\b(?:pay|settle)\b[^.]{0,30}\b(?:penalty|fine|challan|due)\b[^.]{0,40}\b(?:link|here|online)\b/i, label: "pay the fine by link", w: 12 },
    ],
  },
];

/** Threshold below which a category is not reported at all. */
const MIN_SCORE = 10;

function quoteFor(text, re) {
  const m = text.match(re);
  if (!m) return "";
  const idx = Math.max(0, m.index - 50);
  const snippet = text.slice(idx, m.index + m[0].length + 50).replace(/\s+/g, " ").trim();
  return snippet.length > 200 ? snippet.slice(0, 200) + "…" : snippet;
}

/**
 * Score every scam category against the message.
 * @param {{subject:string, bodyText:string}} parts
 * @returns {{primary: object|null, all: object[]}}
 */
export function detectScams(parts) {
  const subject = String(parts.subject || "");
  const body = String(parts.bodyText || "");
  const text = `${subject}\n${body}`;

  const scored = [];
  for (const cat of CATEGORIES) {
    const hits = [];
    let raw = 0;
    for (const p of cat.patterns) {
      if (!p.re.test(text)) continue;
      hits.push({ label: p.label, weight: p.w, quote: quoteFor(text, p.re) });
      raw += p.w;
    }
    if (!hits.length) continue;
    const score = Math.round(raw * cat.weight);
    if (score < MIN_SCORE) continue;
    scored.push({
      key: cat.key,
      name: cat.name,
      score,
      hits: hits.sort((a, b) => b.weight - a.weight),
      nextStep: cat.nextStep,
      // Two independent hits, or one that is decisive on its own.
      strong: hits.length >= 2 || hits.some((h) => h.weight >= 12),
    });
  }

  scored.sort((a, b) => b.score - a.score);
  const primary = scored.length && scored[0].strong ? scored[0] : null;
  return { primary, all: scored.slice(0, 4) };
}

export { CATEGORIES, MIN_SCORE };
