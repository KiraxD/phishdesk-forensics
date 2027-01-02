// core/brands.js
// One table of the organisations that actually get impersonated, with every
// domain each one legitimately sends from.
//
// Two reasons this is a single table rather than a list buried in links.js:
//   1. A brand's real mail does not always come from the .com: SBI uses
//      sbi.co.in and onlinesbi.sbi, IRCTC uses irctc.co.in, Aadhaar uses
//      uidai.gov.in. Treating the .com as "the" domain flagged genuine mail,
//      which is the expensive kind of false positive.
//   2. The same table now answers four questions: is this host a brand's own
//      domain, is it a lookalike of one, does a display name claim a brand the
//      domain does not belong to, and is a brand name being used as a subdomain
//      of somebody else's domain.
//
// Everything here is static data. No network, no lookups.

/**
 * @typedef {{brand:string, name:string, domains:string[], kind:string}} Brand
 * brand   lowercase token used for lookalike/skeleton comparison
 * name    how the brand is written, for reason lines
 * domains every domain the brand legitimately sends from
 * kind    bank | wallet | courier | govt | tech | retail | telco | crypto | saas
 */
export const BRANDS = [
  // global tech and consumer
  { brand: "paypal", name: "PayPal", domains: ["paypal.com", "paypal.me"], kind: "wallet" },
  { brand: "microsoft", name: "Microsoft", domains: ["microsoft.com", "microsoftonline.com", "office.com", "office365.com", "live.com", "outlook.com", "microsoft365.com", "sharepoint.com", "cloud.microsoft", "windows.com", "aka.ms"], kind: "tech" },
  { brand: "office365", name: "Microsoft 365", domains: ["office.com", "office365.com", "microsoft.com"], aliases: ["office"], kind: "tech" },
  { brand: "outlook", name: "Outlook", domains: ["outlook.com", "office.com", "microsoft.com"], kind: "tech" },
  { brand: "apple", name: "Apple", domains: ["apple.com", "icloud.com"], kind: "tech" },
  { brand: "icloud", name: "iCloud", domains: ["icloud.com", "apple.com"], kind: "tech" },
  { brand: "amazon", name: "Amazon", domains: ["amazon.com", "amazon.in", "amazon.co.uk", "amazonaws.com", "amazon.jobs", "amazonpay.in", "amzn.to", "amzn.in"], kind: "retail" },
  { brand: "google", name: "Google", domains: ["google.com", "google.co.in", "accounts.google.com", "googlemail.com", "gmail.com", "google.co.uk", "googleapis.com", "forms.gle", "goo.gl", "youtube.com", "withgoogle.com"], kind: "tech" },
  { brand: "netflix", name: "Netflix", domains: ["netflix.com"], kind: "tech" },
  { brand: "facebook", name: "Facebook", domains: ["facebook.com", "fb.com", "meta.com"], kind: "tech" },
  { brand: "instagram", name: "Instagram", domains: ["instagram.com", "facebook.com", "meta.com"], kind: "tech" },
  { brand: "whatsapp", name: "WhatsApp", domains: ["whatsapp.com", "wa.me", "meta.com"], kind: "tech" },
  { brand: "linkedin", name: "LinkedIn", domains: ["linkedin.com", "lnkd.in"], kind: "tech" },
  { brand: "dropbox", name: "Dropbox", domains: ["dropbox.com"], kind: "saas" },
  { brand: "docusign", name: "DocuSign", domains: ["docusign.com", "docusign.net"], kind: "saas" },
  { brand: "adobe", name: "Adobe", domains: ["adobe.com"], kind: "saas" },
  { brand: "spotify", name: "Spotify", domains: ["spotify.com"], kind: "tech" },
  { brand: "steam", name: "Steam", domains: ["steampowered.com", "steamcommunity.com"], kind: "tech" },
  { brand: "zoom", name: "Zoom", domains: ["zoom.us", "zoom.com"], kind: "saas" },
  { brand: "slack", name: "Slack", domains: ["slack.com"], kind: "saas" },
  { brand: "github", name: "GitHub", domains: ["github.com", "githubusercontent.com"], kind: "saas" },
  { brand: "gitlab", name: "GitLab", domains: ["gitlab.com"], kind: "saas" },
  { brand: "notion", name: "Notion", domains: ["notion.so", "notion.com"], kind: "saas" },
  { brand: "salesforce", name: "Salesforce", domains: ["salesforce.com"], kind: "saas" },
  { brand: "coinbase", name: "Coinbase", domains: ["coinbase.com"], kind: "crypto" },
  { brand: "binance", name: "Binance", domains: ["binance.com"], kind: "crypto" },
  { brand: "metamask", name: "MetaMask", domains: ["metamask.io"], kind: "crypto" },

  { brand: "ledger", name: "Ledger", domains: ["ledger.com"], kind: "crypto" },
  { brand: "trustwallet", name: "Trust Wallet", domains: ["trustwallet.com"], kind: "crypto" },
  { brand: "trezor", name: "Trezor", domains: ["trezor.io"], kind: "crypto" },
  { brand: "kraken", name: "Kraken", domains: ["kraken.com"], kind: "crypto" },
  { brand: "pancakeswap", name: "PancakeSwap", domains: ["pancakeswap.finance"], kind: "crypto" },
  { brand: "electrum", name: "Electrum", domains: ["electrum.org"], kind: "crypto" },
  { brand: "mcafee", name: "McAfee", domains: ["mcafee.com"], kind: "tech" },
  { brand: "norton", name: "Norton", domains: ["norton.com", "nortonlifelock.com"], kind: "tech" },
  { brand: "protonmail", name: "Proton Mail", domains: ["proton.me", "protonmail.com"], kind: "tech" },
  { brand: "turbotax", name: "TurboTax", domains: ["intuit.com", "turbotax.com"], aliases: ["intuit"], kind: "tech" },
  { brand: "ikea", name: "IKEA", domains: ["ikea.com", "ikea.in"], kind: "retail" },
  { brand: "shein", name: "SHEIN", domains: ["shein.com", "shein.in"], kind: "retail" },
  { brand: "lidl", name: "Lidl", domains: ["lidl.com", "lidl.de"], kind: "retail" },
  { brand: "costco", name: "Costco", domains: ["costco.com"], kind: "retail" },
  { brand: "walmart", name: "Walmart", domains: ["walmart.com"], kind: "retail" },
  { brand: "cocacola", name: "Coca-Cola", domains: ["coca-cola.com", "coca-colacompany.com"], aliases: ["coca-cola"], kind: "retail" },
  { brand: "louisvuitton", name: "Louis Vuitton", domains: ["louisvuitton.com"], kind: "retail" },
  { brand: "tatamotors", name: "Tata Motors", domains: ["tatamotors.com"], kind: "retail" },
  { brand: "jiomart", name: "JioMart", domains: ["jiomart.com"], kind: "retail" },

  // US banking and payments
  { brand: "schwab", name: "Charles Schwab", domains: ["schwab.com"], kind: "bank" },
  { brand: "chase", name: "Chase", domains: ["chase.com"], kind: "bank" },
  { brand: "wellsfargo", name: "Wells Fargo", domains: ["wellsfargo.com"], kind: "bank" },
  { brand: "bankofamerica", name: "Bank of America", domains: ["bankofamerica.com"], aliases: ["bofa"], kind: "bank" },
  { brand: "citibank", name: "Citibank", domains: ["citibank.com", "citi.com"], kind: "bank" },
  { brand: "hsbc", name: "HSBC", domains: ["hsbc.com", "hsbc.co.in"], kind: "bank" },

  // couriers
  { brand: "dhl", name: "DHL", domains: ["dhl.com", "dhl.de"], kind: "courier" },
  { brand: "fedex", name: "FedEx", domains: ["fedex.com"], kind: "courier" },
  { brand: "ups", name: "UPS", domains: ["ups.com"], kind: "courier" },
  { brand: "usps", name: "USPS", domains: ["usps.com"], kind: "courier" },
  { brand: "indiapost", name: "India Post", domains: ["indiapost.gov.in", "indiapost.in"], kind: "courier" },
  { brand: "bluedart", name: "Blue Dart", domains: ["bluedart.com"], kind: "courier" },
  { brand: "delhivery", name: "Delhivery", domains: ["delhivery.com", "delhivery.in"], kind: "courier" },
  { brand: "ekart", name: "Ekart", domains: ["ekartlogistics.com"], kind: "courier" },

  // India: banks, wallets, government
  { brand: "sbi", name: "State Bank of India", domains: ["sbi.co.in", "onlinesbi.sbi", "sbiyono.sbi", "sbicard.com"], aliases: ["statebank","onlinesbi","sbiyono"], kind: "bank" },
  { brand: "hdfc", name: "HDFC Bank", domains: ["hdfcbank.com", "hdfc.com"], aliases: ["hdfcbank"], kind: "bank" },
  { brand: "icici", name: "ICICI Bank", domains: ["icicibank.com", "icicibank.co.in"], aliases: ["icicibank"], kind: "bank" },
  { brand: "axis", name: "Axis Bank", domains: ["axisbank.com", "axisbank.co.in"], aliases: ["axisbank"], kind: "bank" },
  { brand: "kotak", name: "Kotak Mahindra Bank", domains: ["kotak.com"], aliases: ["kotakmahindra"], kind: "bank" },
  { brand: "idfc", name: "IDFC First Bank", domains: ["idfcfirstbank.com"], aliases: ["idfcfirst"], kind: "bank" },
  { brand: "yesbank", name: "Yes Bank", domains: ["yesbank.in"], kind: "bank" },
  { brand: "pnb", name: "Punjab National Bank", domains: ["pnbindia.in"], aliases: ["punjabnationalbank"], kind: "bank" },
  { brand: "bankofbaroda", name: "Bank of Baroda", domains: ["bankofbaroda.in"], kind: "bank" },
  { brand: "canarabank", name: "Canara Bank", domains: ["canarabank.com"], aliases: ["canara"], kind: "bank" },
  { brand: "paytm", name: "Paytm", domains: ["paytm.com", "paytmbank.com"], kind: "wallet" },
  { brand: "phonepe", name: "PhonePe", domains: ["phonepe.com"], kind: "wallet" },
  { brand: "rbi", name: "Reserve Bank of India", domains: ["rbi.org.in", "rbi.in"], kind: "govt" },
  { brand: "irctc", name: "IRCTC", domains: ["irctc.co.in", "irctc.com"], kind: "govt" },
  { brand: "uidai", name: "UIDAI / Aadhaar", domains: ["uidai.gov.in", "aadhaar.uidai.gov.in"], aliases: ["aadhaar"], kind: "govt" },
  { brand: "aadhaar", name: "Aadhaar", domains: ["uidai.gov.in"], aliases: ["uidai"], kind: "govt" },
  { brand: "incometax", name: "Income Tax Department", domains: ["incometax.gov.in", "incometaxindiaefiling.gov.in"], aliases: ["incometaxindiaefiling"], kind: "govt" },
  { brand: "gst", name: "GST", domains: ["gst.gov.in"], kind: "govt" },
  { brand: "epfo", name: "EPFO", domains: ["epfindia.gov.in"], kind: "govt" },
  { brand: "parivahan", name: "Parivahan", domains: ["parivahan.gov.in"], kind: "govt" },
  { brand: "lic", name: "LIC", domains: ["licindia.in"], kind: "govt" },

  // India: consumer and fintech
  { brand: "flipkart", name: "Flipkart", domains: ["flipkart.com"], kind: "retail" },
  { brand: "myntra", name: "Myntra", domains: ["myntra.com"], kind: "retail" },
  { brand: "swiggy", name: "Swiggy", domains: ["swiggy.com", "swiggy.in"], kind: "retail" },
  { brand: "zomato", name: "Zomato", domains: ["zomato.com"], kind: "retail" },
  { brand: "cred", name: "CRED", domains: ["cred.club"], kind: "wallet" },
  { brand: "groww", name: "Groww", domains: ["groww.in"], kind: "wallet" },
  { brand: "zerodha", name: "Zerodha", domains: ["zerodha.com"], kind: "wallet" },
  { brand: "upstox", name: "Upstox", domains: ["upstox.com"], kind: "wallet" },

  // telecom
  { brand: "airtel", name: "Airtel", domains: ["airtel.in"], kind: "telco" },
  { brand: "jio", name: "Jio", domains: ["jio.com"], kind: "telco" },
  { brand: "vi", name: "Vi", domains: ["myvi.in", "vodafoneidea.com"], kind: "telco" },
  { brand: "bsnl", name: "BSNL", domains: ["bsnl.co.in"], kind: "telco" },
];

/** Free consumer mailbox providers. A company does not write from one of these. */
export const FREE_MAIL = [
  { domain: "gmail.com", name: "Gmail" },
  { domain: "googlemail.com", name: "Gmail" },
  { domain: "yahoo.com", name: "Yahoo Mail" },
  { domain: "yahoo.co.in", name: "Yahoo Mail India" },
  { domain: "yahoo.co.uk", name: "Yahoo Mail" },
  { domain: "ymail.com", name: "Yahoo Mail" },
  { domain: "rocketmail.com", name: "Yahoo Mail" },
  { domain: "outlook.com", name: "Outlook.com" },
  { domain: "hotmail.com", name: "Hotmail" },
  { domain: "live.com", name: "Outlook.com" },
  { domain: "msn.com", name: "Outlook.com" },
  { domain: "icloud.com", name: "iCloud Mail" },
  { domain: "me.com", name: "iCloud Mail" },
  { domain: "aol.com", name: "AOL Mail" },
  { domain: "protonmail.com", name: "Proton Mail" },
  { domain: "proton.me", name: "Proton Mail" },
  { domain: "gmx.com", name: "GMX" },
  { domain: "gmx.net", name: "GMX" },
  { domain: "mail.com", name: "mail.com" },
  { domain: "yandex.com", name: "Yandex Mail" },
  { domain: "yandex.ru", name: "Yandex Mail" },
  { domain: "mail.ru", name: "Mail.ru" },
  { domain: "rediffmail.com", name: "Rediffmail" },
  { domain: "rediff.com", name: "Rediffmail" },
  { domain: "zoho.com", name: "Zoho Mail" },
  { domain: "tutanota.com", name: "Tutanota" },
  { domain: "fastmail.com", name: "Fastmail" },
  { domain: "163.com", name: "NetEase Mail" },
  { domain: "126.com", name: "NetEase Mail" },
  { domain: "qq.com", name: "QQ Mail" },
  { domain: "naver.com", name: "Naver Mail" },

  // Documentation aliases for the reserved `.example` TLD. The corpus and the
  // tests must be able to exercise the free-mail rule without putting a real
  // person's address in the repository, so these resolve to the same rule.
  { domain: "gmail.example", name: "Gmail" },
  { domain: "yahoo.example", name: "Yahoo Mail" },
  { domain: "outlook.example", name: "Outlook.com" },
  { domain: "hotmail.example", name: "Hotmail" },
  { domain: "rediffmail.example", name: "Rediffmail" },
];

const FREE_MAIL_SET = new Set(FREE_MAIL.map((f) => f.domain));

/** Is this host (or domain) one of the free consumer mailbox providers? */
export function isFreeMail(host) {
  if (!host) return false;
  const h = String(host).toLowerCase();
  return FREE_MAIL_SET.has(h);
}

/** The provider entry for a free-mail host, or null. */
export function freeMailProvider(host) {
  if (!host) return null;
  const h = String(host).toLowerCase();
  return FREE_MAIL.find((f) => f.domain === h) || null;
}

/** Every token that names a brand: its short form plus the longer spellings. */
export function brandTokens(b) {
  return [b.brand, ...(b.aliases || [])].filter(Boolean);
}

/**
 * Is this host under .bank.in? RBI told every bank to move there by 31 October
 * 2025, and only regulated banks can register a name in it, so the ending itself
 * is evidence of a real bank. https://www.rbi.org.in/Scripts/NotificationUser.aspx?Id=12837
 */
export function isBankIn(host) {
  return /^(?:[a-z0-9-]+\.)+bank\.in$/.test(String(host || "").toLowerCase().replace(/\.$/, ""));
}

/** True when host is exactly a brand's domain or a subdomain of one. */
export function isBrandDomain(host, b) {
  if (!host || !b) return false;
  const h = String(host).toLowerCase().replace(/\.$/, "");
  const domains = b.domains || (b.domain ? [b.domain] : []);
  if (domains.some((d) => h === d || h.endsWith("." + d))) return true;
  return b.kind === "bank" && isBankIn(h);
}

/** The brand entry whose domain owns this host, or null. */
export function brandForHost(host) {
  if (!host) return null;
  return BRANDS.find((b) => isBrandDomain(host, b)) || null;
}

/**
 * Brands whose name appears in a display name, e.g. "HDFC Bank Security".
 * Matches on word boundaries so "sbi" does not fire inside "subsidy".
 * The regexes are compiled once at module load: this runs on every message in
 * the browser and the extension, so it must not rebuild 70 regexes per call.
 */
const TEXT_MATCHERS = BRANDS.flatMap((b) => {
  const out = [];
  for (const needle of new Set([b.brand, b.name.toLowerCase(), ...(b.aliases || [])])) {
    if (!needle || needle.length < 3) continue;
    const escaped = needle.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    out.push({ brand: b, re: new RegExp(`(^|[^a-z0-9])${escaped}([^a-z0-9]|$)`, "i") });
  }
  return out;
});

export function brandsInText(text) {
  const t = ` ${String(text || "").toLowerCase()} `;
  const hits = [];
  for (const m of TEXT_MATCHERS) {
    if (m.re.test(t) && !hits.includes(m.brand)) hits.push(m.brand);
  }
  return hits;
}

/** Brand entries as the {brand, domain, domains} shape the homoglyph matcher wants. */
export function brandDomainList() {
  return BRANDS.map((b) => ({ brand: b.brand, domain: b.domains[0], domains: b.domains }));
}
