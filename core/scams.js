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

// Friends ask each other to accept a payment request all the time. It is a scam
// when approving is sold as a way to *get* money or to keep an account.
const MONEY_IN = /\b(?:refund|cashback|reversal|reward|prize|receive|credited?|collect|kyc|blocked|suspended|bonus)\b/i;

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
      { re: /\b(?:ghar baithe|ghar se kaam|roz(?:ana)?)\b[^.]{0,40}\b(?:kama\w*|paise|rs|\u20b9)/i, label: "ghar baithe kamao pitch", w: 10 },
      { re: /(?:घर बैठे)[^।]{0,40}(?:कमा|पैसे)/i, label: "ghar baithe kamao pitch", w: 10 },
      { re: /\b(?:like|rate|review|subscribe)\b[^.]{0,30}\b(?:youtube|videos?|hotels?|google maps|restaurants?)\b[^.]{0,60}\b(?:earn|paid|\u20b9|rs|per (?:like|task|review))/i, label: "paid to like or rate", w: 12 },
      { re: /\b(?:prepaid|telegram|daily|merchant) tasks?\b/i, label: "task job", w: 8 },
      { re: /\b(?:registration|joining|training|security|verification)\s*(?:fee|charge|deposit)\b/i, label: "fee to join", w: 12, needs: /\b(?:jobs?|intern(?:ship)?|hir(?:e|ing)|offer letter|salary|stipend|work from home|data entry|recruit\w*|placement|vacanc\w+|position|earn|candidate)\b/i },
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
      { re: /\b(?:you (?:have been|were|are|'ve been)|sie (?:wurden|geh[oö]ren)|vous avez [eé]t[eé]|u bent|voc[eê] foi|ha sido|sei stat[oa])\b[^.]{0,40}\b(?:selected|chosen|picked|ausgew[aä]hlt|auserw[aä]hlten|s[eé]lectionn[eé]e?|geselecteerd|uitgekozen|selecionad[oa]|seleccionad[oa]|selezionat[oa])\b/i, label: "you were chosen", w: 11, needs: /\b(?:free|win|won|prize|gift|reward|claim|product|gratis|kostenlos|gewinn\w*|produkt|cadeau|gr[aá]tis|premio|pr[eê]mio|regalo|\u20ac|\$|\u00a3)/i },
      { re: /\b(?:(?:sie|du) ha(?:ben|st)[^.]{0,30}gewonnen|gewinnspiel|gefeliciteerd|gewonnen|maak kans op|hai vinto|has ganado|ha ganado|voc[eê] ganhou|f[eé]licitations|vous avez gagn[eé])\b/i, label: "you have won", w: 12 },
      { re: /\b(?:win|free|claim|gratis|get)\b[^.]{0,40}(?:[$\u20ac\u00a3]\s?\d{2,}|\d{2,}\s?[$\u20ac\u00a3])[^.]{0,25}\b(?:gift ?card|voucher|gutschein|kit|cadeaubon|bundle)\b/i, label: "gift card for free", w: 12 },
      { re: /\b(?:mystery box|giveaway|promo code winner|loyalty (?:reward|offer|program reward)|consumer rewards?)\b/i, label: "giveaway", w: 10 },
      { re: /(?:लॉटरी|इनाम|बधाई)[^।]{0,40}(?:जीत|मिल)|\b(?:lottery|inaam|lucky draw)\b[^.]{0,30}\b(?:jeet|jeeta|mila)\w*/i, label: "you have won", w: 12 },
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
      { re: /\b(?:verify|validate|secure|synchroni[sz]e|restore|connect|update)\b[^.]{0,20}\b(?:your )?(?:\w+ )?wallet\b|\bwallet\b[^.]{0,40}\b(?:has not (?:yet )?been verified|suspended|verification)\b/i, label: "verify your wallet", w: 13 },
      { re: /\b(?:private|secret|recovery|seed|12|24)[- ](?:or 24-)?(?:word )?(?:wallet |recovery )?phrase\b/i, label: "asks about the recovery phrase", w: 12 },
      { re: /\b(?:airdrop|claim (?:your )?(?:tokens?|usdc|usdt|btc|eth|nft)|mint (?:your|now)|token (?:launch|presale))\b/i, label: "token giveaway", w: 11 },
      { re: /\b(?:you (?:have )?(?:earned|received)|funded with|withdraw(?:al|ing)?|auszahlung|balance|transfer)\b[^.]{0,40}\b\d+(?:[.,]\d+)?\s*(?:btc|bitcoins?|eth|usdt)\b/i, label: "crypto you never owned", w: 13 },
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
      { re: /(?:केवाईसी|के वाई सी)/i, label: "KYC", w: 9 },
      { re: /\b(?:khata|account|card|yono|sim)\b[^.]{0,40}\b(?:band|block) (?:ho|kar|kiya|ho gaya|hone)\b/i, label: "account will be frozen", w: 12 },
      { re: /(?:खाता|कार्ड|अकाउंट|सिम)[^।]{0,40}(?:बंद|ब्लॉक)/i, label: "account will be frozen", w: 12 },
      { re: /\b(?:pan|aadhaar|aadhar|kyc)\b[^.]{0,25}\b(?:update|link|verify)\b[^.]{0,20}\b(?:kar(?:e|en|ein|o)|karein|now|today|turant|immediately)\b/i, label: "update PAN or KYC now", w: 12 },
      { re: /\b(?:net ?banking|yono|mobile banking)\b[^.]{0,30}\b(?:is |has been |will be )?(?:locked|blocked|suspended|deactivated|expired?)\b/i, label: "netbanking is locked", w: 13 },
      { re: /\b(?:otp|pin)\b[^.]{0,20}\b(?:batao|bataiye|batayein|bata do|bhejo|share karo|share karein)\b|(?:ओटीपी|पिन)[^।]{0,20}(?:बताएं|बताइए|भेजें)/i, label: "asks to share an OTP", w: 14 },
      { re: /\breward points?\b[^.]{0,50}\b(?:expir\w+|redeem)\b/i, label: "reward points expiring", w: 9 },
      { re: /\b(?:upi|gpay|google pay|phonepe|paytm|bhim|vpa|collect request)\b/i, label: "UPI app named", w: 8 },
      { re: /\b(?:account|card)\b[^.]{0,40}\b(?:will be (?:frozen|blocked|suspended)|blocked)\b/i, label: "account will be frozen", w: 11 },
      { re: /\b(?:refund|reversal|cashback)\b[^.]{0,50}\b(?:share|enter|confirm|approve|accept)\b/i, label: "refund that needs approval", w: 12 },
      { re: /\b(?:rbi|reserve bank|npci|income tax refund)\b/i, label: "regulator named", w: 7 },
      { re: /\b(?:approve|accept) (?:the |this )?(?:upi )?(?:collect |payment )?request\b/i, label: "asks to approve a request", w: 14, needs: MONEY_IN },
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
      { re: /\b(?:photos?|files|videos?|cloud|storage|icloud)\b[^.]{0,50}\b(?:will be (?:deleted|removed|lost)|be deleted|locked|is full|almost full)\b/i, label: "your files will be deleted", w: 12 },
      { re: /\b(?:mail ?box|quota|inbox|e-?mail account)\b[^.]{0,50}\b(?:is full|almost full|reached|exceeded|limit|upgrade|shut ?down|deactivat\w+)\b/i, label: "mailbox is full", w: 12 },
      { re: /\bpayment (?:was |has been |is |attempt )?(?:declined|failed|failure)\b/i, label: "payment declined", w: 9 },
      { re: /\b(?:phone number change|change (?:your )?phone number|number change request|update the phone number)\b/i, label: "phone number change", w: 9 },
      { re: /\b(?:senha|conta|cart[aã]o|cadastro|acesso|cpf)\b[^.]{0,50}\b(?:expir\w+|bloquead[oa]|suspens[oa]|desconect\w+|irregular|pendente|cancelad[oa])\b/i, label: "conta bloqueada (Portuguese)", w: 12 },
      { re: /\b(?:fatura|d[eé]bito|boleto|pagamento|ped[aá]gio|cobran[cç]a)\b[^.]{0,40}\b(?:em aberto|pendente|vencid[oa]|n[aã]o pag[oa]|atraso)\b/i, label: "fatura em aberto (Portuguese)", w: 12 },
      { re: /\b(?:seus|saldo|valor|pontos)\b[^.]{0,40}\b(?:pontos|expiram|liberado|bloqueado|resgat\w+|dispon[ií]vel)\b/i, label: "pontos expiram (Portuguese)", w: 12 },
      { re: /\b(?:cuenta|contrase[nñ]a|tarjeta|paquete|env[ií]o)\b[^.]{0,50}\b(?:bloquead[oa]|suspendid[oa]|caducad[oa]|pendiente|retenid[oa]|verificar)\b/i, label: "cuenta bloqueada (Spanish)", w: 12 },
      { re: /\b(?:konto|passwort|zahlung|paket|sendung|karte)\b[^.]{0,50}\b(?:gesperrt|eingeschr[aä]nkt|abgelaufen|best[aä]tigen|fehlgeschlagen|zur[uü]ckgehalten)\b/i, label: "Konto gesperrt (German)", w: 12 },
      { re: /\b(?:compte|mot de passe|colis|carte|paiement)\b[^.]{0,50}\b(?:bloqu[eé]e?|suspendue?|expir[eé]e?|en attente|v[eé]rifier|refus[eé]e?)\b/i, label: "compte bloque (French)", w: 12 },
      { re: /\b(?:rekening|wachtwoord|pakket|betaling|bankpas)\b[^.]{0,50}\b(?:geblokkeerd|verlopen|opgeschort|bevestig\w*|mislukt|vervalt)\b/i, label: "rekening geblokkeerd (Dutch)", w: 12 },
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
  {
    key: "gambling",
    name: "Casino or betting lure",
    weight: 1.1,
    nextStep:
      "Do not sign up or deposit. Sites advertised this way take deposits and refuse withdrawals, and most are illegal in India.",
    patterns: [
      { re: /\b(?:casinos?|betting|satta|matka|slots?|roulette|spins?)\b[^.]{0,60}\b(?:bonus|free|gratis|deposit|win|jackpot|bonos?|code)\b|\b(?:bonus|free|gratis|deposit|\d+)\b[^.]{0,40}\b(?:casino|spins|slots|giros|freispiele)\b/i, label: "casino bonus", w: 13 },
      { re: /\b(?:no deposit|zonder storting|ohne einzahlung|keine einzahlung|sem dep[oó]sito|sin dep[oó]sito|sans d[eé]p[oô]t)\b/i, label: "no deposit needed", w: 9 },
      { re: /\b(?:welcome|sign[- ]?up|welkomst|willkommens?)\s?bonus\b/i, label: "welcome bonus", w: 8 },
      { re: /\b(?:online )?casino\b/i, label: "casino", w: 7 },
    ],
  },
  {
    key: "dating",
    name: "Dating or romance lure",
    weight: 1.1,
    nextStep:
      "Do not reply or pay to read messages. Profiles sent this way are written by the site or by someone who will later ask for money or pictures.",
    patterns: [
      { re: /\b(?:lonely|single|ukrainian|russian|hot|sexy|mature)\s+(?:wom[ae]n|girls?|ladies|singles|moms?)\b/i, label: "women waiting to meet you", w: 11 },
      { re: /\b(?:looking for|seeking|want|find)\s+(?:a |an |some )?(?:lover|hookup|casual (?:sex|dating)|affair|fling)\b|\bsex dating\b/i, label: "looking for a lover", w: 13 },
      { re: /\b(?:zoek(?:t|en)?|op zoek naar)\b[^.]{0,40}\b(?:contact|man|vrouw|date|relatie|minnaar)\b|\b(?:daten|date prikken|afspreken|durf jij)\b/i, label: "looking for contact", w: 12 },
      { re: /\b(?:suche|sucht)\b[^.]{0,30}\b(?:mann|frau|kontakt|beziehung|aff[aä]re)\b/i, label: "looking for contact", w: 12 },
      { re: /\b(?:private message|priv[eé]bericht|private nachricht)\b[^.]{0,40}\b(?:from|van|von)\b/i, label: "private message waiting", w: 7 },
    ],
  },
  {
    key: "loan",
    name: "Fake loan offer",
    weight: 1.1,
    nextStep:
      "Do not pay a fee or share documents. Check the lender on RBI's list, and never install a loan app from a link: fake ones copy your contacts and photos to threaten you.",
    patterns: [
      { re: /\b(?:loans?|credit (?:card|limit)|empr[eé]stimo|pr[eé]stamo|kredit)\b[^.]{0,50}\b(?:approved|pre-?approved|instant(?:ly)?|waiting|guaranteed|without (?:documents|cibil)|aprovado|hoje|aprobado|sofort)\b/i, label: "loan already approved", w: 12 },
      { re: /\b(?:pre-?approved|instant|get (?:a|your)|apply for)\b[^.]{0,30}\b(?:loan|\$?[\d,]+ credit limit)\b/i, label: "instant loan", w: 10 },
      { re: /\bloans?\b[^.]{0,20}(?:@|at)\s*\d+(?:\.\d+)?\s*%/i, label: "loan at a low rate", w: 12 },
      { re: /\b(?:no (?:credit check|cibil)|bad credit|low cibil)\b/i, label: "no credit check", w: 9 },
    ],
  },
  {
    key: "arrest",
    name: "Digital arrest scam",
    weight: 1.3,
    nextStep:
      "There is no such thing as a digital arrest. No police force, CBI, ED, customs or court questions anyone on a video call or takes money to clear a name. Hang up, tell someone you trust, and report it on 1930.",
    patterns: [
      { re: /\bdigital(?:ly)? arrest(?:ed)?\b|डिजिटल अरेस्ट/i, label: "digital arrest", w: 16, unless: /\b(?:awareness|beware of|no such thing as|stay safe from|what is)\b/i },
      { re: /\b(?:cbi|ncb|narcotics|enforcement directorate|cyber ?(?:crime|cell)|customs|trai|police|crime branch)\b[^.]{0,60}\b(?:officer|department|inspector|calling|case|notice|investigation)\b/i, label: "claims to be police or an agency", w: 7 },
      { re: /\b(?:parcel|package|courier|aadhaar|sim|account)\b[^.]{0,80}\b(?:drugs?|mdma|narcotics|illegal|money laundering|contraband)\b/i, label: "your name is tied to a crime", w: 12 },
      { re: /\b(?:join|stay on|come on|attend)\b[^.]{0,30}\b(?:skype|video call|zoom|whatsapp call)\b/i, label: "stay on a video call", w: 9, needs: /\b(?:police|cbi|arrest|warrant|officer|court|customs|case)\b/i },
      { re: /\b(?:do not|don'?t|dont) (?:tell|inform|contact|disclose (?:this )?to)\b[^.]{0,20}\b(?:anyone|anybody|family|bank)\b/i, label: "told to keep it secret", w: 10 },
      { re: /\b(?:arrest warrant|non[- ]bailable|warrant (?:has been )?issued)\b|गिरफ्तारी वारंट|गिरफ़्तारी/i, label: "arrest warrant", w: 11 },
    ],
  },
  {
    key: "utility",
    name: "Electricity or gas disconnection scam",
    weight: 1.3,
    nextStep:
      "Do not call the number in the message. Check the bill in your electricity board's own app or on the number printed on an old bill. No board cuts supply the same night over a text.",
    patterns: [
      { re: /\b(?:electricity|power|light|bijli|gas)\b[^.]{0,60}\b(?:disconnect(?:ed|ion)?|cut(?: off)?|kat (?:jay?ega|jay?egi|diya jay?ega)|band ho)\b/i, label: "supply will be cut", w: 13 },
      { re: /(?:बिजली|गैस)[^।]{0,60}(?:काट|कट जाए|बंद)/i, label: "supply will be cut", w: 13 },
      { re: /\b(?:previous|last) month(?:'s)? bill\b[^.]{0,30}\bnot (?:been )?(?:updated|paid)\b/i, label: "last bill not updated", w: 10 },
      { re: /\b(?:electricity|power|bijli|lineman)\b[^.]{0,20}\b(?:officer|adhikari|department)\b|बिजली (?:अधिकारी|विभाग)|अधिकारी (?:को|से)[^।]{0,20}(?:कॉल|संपर्क)/i, label: "call the officer", w: 8 },
      { re: /\b(?:tonight|aaj raat)\b|आज रात/i, label: "tonight", w: 5 },
    ],
  },
  {
    key: "apk",
    name: "Fake app install (APK) scam",
    weight: 1.3,
    nextStep:
      "Do not install it. An app file sent in a message can read your OTPs and drain your account. Banks and government schemes publish apps only on the Play Store or App Store.",
    patterns: [
      { re: /\b[\w-]+\.apk\b/i, label: "app file sent in a message", w: 14 },
      { re: /\b(?:install|download)\b[^.]{0,30}\b(?:app|application|apk)\b[^.]{0,40}\b(?:receive|claim|get|update|kyc|verify|payment|subsidy)\b/i, label: "install an app to get money", w: 9 },
      { re: /\b(?:pm[- ]?kisan|pm awas|ladli behna|ayushman|subsidy|yojana)\b|(?:योजना|सब्सिडी)/i, label: "government scheme named", w: 6 },
      { re: /\b(?:shaadi|wedding|marriage)\b[^.]{0,30}\b(?:invitation|card|invite)\b[^.]{0,30}\.apk/i, label: "wedding card as an app", w: 14 },
    ],
  },
  {
    key: "family",
    name: "Fake family or friend emergency",
    weight: 1.2,
    nextStep:
      "Call the person on the number you already have for them. If you cannot reach them, ask a question only they could answer before sending anything.",
    patterns: [
      { re: /\b(?:this is my (?:new|temporary) (?:number|phone)|my phone (?:is |got )?(?:broke|broken|lost|damaged)|lost my phone|naya number)\b/i, label: "new number, old phone gone", w: 10 },
      { re: /\b(?:hi|hello|hey) (?:mum|mom|dad|papa|mummy|uncle|aunty)\b/i, label: "family greeting", w: 5 },
      { re: /\b(?:accident|hospital|police station|emergency)\b[^.]{0,80}\b(?:send|transfer|need|bhej(?:o|do)?)\b[^.]{0,30}(?:money|paise|rs|\u20b9|urgent)/i, label: "emergency that needs money", w: 13 },
      { re: /\b(?:send|transfer|pay|lend|bhej)\w*\b[^.]{0,40}\b(?:urgent(?:ly)?|right now|abhi|immediately)\b/i, label: "send money now", w: 6 },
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
  // Placeholders the hosts add for messages without a subject are not evidence.
  const subject = String(parts.subject || "").replace(/^\((?:screenshot|message|no subject)\)$/, "");
  const body = String(parts.bodyText || "");
  const text = `${subject}\n${body}`;

  const scored = [];
  for (const cat of CATEGORIES) {
    const hits = [];
    let raw = 0;
    for (const p of cat.patterns) {
      if (!p.re.test(text)) continue;
      if (p.needs && !p.needs.test(text)) continue;
      if (p.unless && p.unless.test(text)) continue;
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
