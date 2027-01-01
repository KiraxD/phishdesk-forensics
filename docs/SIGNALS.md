# Signal reference

Every number the engine adds up, in one place. The weights live in a single
`WEIGHTS` table in `core/analyzer.js`; this file is generated from that table so
it cannot drift from the code. Thresholds: **40** phishing, **18** suspicious,
below that clean.

A finding is a named piece of evidence with a fixed weight and a citation to the
header line, URL, attachment name or body sentence that produced it. The score is
their sum. Negative weights are legitimacy credit and are withdrawn when the
message contradicts the identity it claims (an impersonated sender domain, a
false display name, a bad link, a password form, a listed indicator) — see
`identityContradicted` in `core/analyzer.js`.

## Weights

### Authentication

| Signal key | Weight | Finding id |
| --- | --- | --- |
| `dmarcFail` | +24 | `auth-dmarc-fail` |
| `spfFail` | +16 | `auth-spf-fail` |
| `dkimFail` | +12 | `auth-dkim-fail` |
| `spfSoft` | +6 | `auth-spf-soft` |
| `noAuth` | +6 | `auth-none` |
| `spfPass` | -6 | `auth-spf-pass` |
| `dkimPass` | -6 | `auth-dkim-pass` |
| `dmarcPass` | -8 | `auth-dmarc-pass` |
| `allAuthPass` | -5 | `auth-all-pass` |

### Sender identity

| Signal key | Weight | Finding id |
| --- | --- | --- |
| `returnPathMismatch` | +12 | `id-returnpath-mismatch` |
| `replyToMismatch` | +11 | `id-replyto-mismatch` |
| `displayNameBrandSpoof` | +18 | `id-displayname-spoof` |
| `fromDisplayLooksLikeAddress` | +14 | `id-displayname-fakeaddr` |
| `senderBrandImpersonation` | +30 | `id-sender-brand` |
| `dkimDomainMismatch` | +10 | `id-dkim-domain` |
| `messageIdDomainMismatch` | +4 | `id-messageid-domain` |
| `freeMailBrandClaim` | +14 | `id-freemail-claim` |
| `senderDomainFresh` | +22 | `id-sender-domain-fresh` |
| `senderDomainShape` | +6 | `id-sender-domain-shape` |
| `senderRiskyTld` | +8 | `id-sender-domain-tld` |
| `returnPathAligned` | -4 | `id-returnpath-aligned` |

### Links

| Signal key | Weight | Finding id |
| --- | --- | --- |
| `lookalikeLink` | +26 | `link-lookalike-${l.host}` |
| `brandDomainLink` | +22 | `link-branddomain-${l.host}` |
| `brandSubdomain` | +28 | `link-brandsub-<host>` |
| `homoglyphLink` | +26 | `link-homoglyph-${l.host}` |
| `punycodeLink` | +18 | `link-puny-${l.host}` |
| `ipLiteralLink` | +20 | `link-ip-${l.host}` |
| `shortenerLink` | +7 | `link-short-<host>` |
| `textDestMismatch` | +20 | `link-textmismatch-<host>` |
| `anchorBrandMismatch` | +18 | `link-anchorbrand-${l.host}` |
| `openRedirectParam` | +12 | `link-openredirect-${l.host}` |
| `riskyTld` | +6 | `link-tld-<host>` |
| `redirectChainLong` | +6 | `link-redirectchain-${l.host}` |
| `freshDomain7` | +24 | `link-freshdomain-<domain>` |
| `freshDomain30` | +14 | `link-freshdomain-<domain>` |
| `freshDomain90` | +7 | `link-freshdomain-<domain>` |

### Attachments

| Signal key | Weight | Finding id |
| --- | --- | --- |
| `executableAttachment` | +28 | `att-exe-<name>` |
| `doubleExtensionAttachment` | +32 | `att-double-${a.name}` |
| `macroAttachment` | +16 | `att-macro-<name>` |
| `rtlAttachment` | +20 | `att-rtl-${a.name}` |
| `typeMismatchAttachment` | +12 | `att-typemismatch-<name>` |

### What the message asks for

| Signal key | Weight | Finding id |
| --- | --- | --- |
| `passwordField` | +26 | `content-passwordField` |
| `formToExternalHost` | +16 | `content-formToExternalHost` |
| `loginLure` | +8 | `content-loginLure` |
| `credentialRequest` | +20 | `content-credential-request` |
| `credentialRequestHigh` | +28 | `content-credential-request` |
| `credentialRequestWithLink` | +12 | `content-credential-request` |
| `walletAddress` | +20 | `content-walletAddress` |
| `paymentAccountRequest` | +14 | `content-paymentAccountRequest` |
| `upiVpa` | +12 | `content-upiVpa` |
| `upiCollect` | +16 | `content-upiCollect` |
| `becRequest` | +22 | `content-bec` |
| `macroPrompt` | +10 | `content-macroPrompt` |
| `qrInBody` | +7 | `content-qrInBody` |

### Pressure and formatting

| Signal key | Weight | Finding id |
| --- | --- | --- |
| `pressurePerHit` | +5 | `content-pressure` |
| `pressureCap` | +18 | `content-pressure` |
| `threatPerHit` | +5 | `content-threat` |
| `threatCap` | +14 | `content-threat` |
| `callbackPressure` | +7 | `content-callbackPressure` |
| `chatAppCallback` | +8 | `content-chatAppCallback` |
| `genericGreeting` | +4 | `content-genericGreeting` |
| `allCapsSubject` | +3 | `content-allCapsSubject` |
| `allCapsBody` | +3 | `content-allCapsBody` |
| `exclamationRun` | +3 | `content-exclamationRun` |
| `brandCasingAnomaly` | +6 | `content-brandCasingAnomaly` |
| `spacedLetters` | +4 | `content-spacedLetters` |
| `hiddenText` | +8 | `content-hidden-text` |
| `obfuscatedBody` | +9 | `content-zero-width` |

### Encoding and characters

| Signal key | Weight | Finding id |
| --- | --- | --- |
| `oddCharset` | +4 | `content-oddCharset` |
| `base64Body` | +6 | `content-base64Body` |
| `entityFlood` | +7 | `content-entityFlood` |
| `mixedScriptBody` | +18 | `content-mixedScriptBody` |

### Transport

| Signal key | Weight | Finding id |
| --- | --- | --- |
| `privateHop` | +7 | `transport-private-hop` |
| `receivedFromMismatch` | +5 | `transport-from-mismatch` |
| `receivedSingleHop` | +4 | `transport-receivedSingleHop` |
| `receivedTimeGap` | +8 | `transport-receivedTimeGap` |
| `receivedDateInversion` | +12 | `transport-receivedDateInversion` |
| `dateHeaderSkew` | +7 | `transport-dateHeaderSkew` |
| `internalRelayName` | +7 | `transport-internalRelayName` |
| `hostingSendingIp` | +4 | `transport-hostingSendingIp` |
| `residentialSendingIp` | +9 | `transport-residentialSendingIp` |

### Bundled indicator list

| Signal key | Weight | Finding id |
| --- | --- | --- |
| `knownBadDomain` | +45 | `rep-knownBadDomain` |
| `knownBadIp` | +40 | `rep-knownBadIp` |
| `knownBadWallet` | +40 | `rep-knownBadWallet` |
| `knownBadUpi` | +40 | `rep-knownBadUpi` |
| `knownBadSender` | +40 | `rep-knownBadSender` |
| `knownBadSubject` | +14 | `rep-knownBadSubject` |
| `knownBadPath` | +12 | `rep-knownBadPath` |

### Sender history on this device

| Signal key | Weight | Finding id |
| --- | --- | --- |
| `firstContact` | +2 | `history-firstContact` |
| `senderDomainChanged` | +18 | `history-senderDomainChanged` |
| `toneShift` | +8 | `history-toneShift` |
| `firstMoneyRequest` | +10 | `history-firstMoneyRequest` |
| `newLinkDomain` | +9 | `history-newLinkDomain` |

### Relief for legitimate mail

| Signal key | Weight | Finding id |
| --- | --- | --- |
| `bulkSender` | -6 | `context-bulk` |

## Context rules that keep the false positives at zero

These are not weights; they are the conditions under which a weight is applied at
all. Each exists because a real legitimate message would otherwise trip it.

- **Authentication credit is withdrawn, not ignored.** SPF/DKIM/DMARC passing on a
  domain that is impersonating a brand proves the sender controls *some* domain.
- **A hosting IP only counts when the sender did not authenticate.** Every bulk
  sender uses a hosting range; when SPF, DKIM and DMARC pass for the domain the
  message claims, the IP is authorised and the finding is dropped.
- **A consumer line counts at half weight when the sender authenticated** — a small
  business on a home line is not a phisher.
- **"Sign in" wording is only a lure when there is a link** and either the sender
  did not authenticate or a link looks wrong. A genuine password-reset mail says
  "sign in" too.
- **A UPI ID in a payment receipt is not a request for money**: the weight drops to
  3 when the message reads as a receipt with no ask.
- **Bank details in an invoice are normal**: the account/IFSC signal drops to 4 when
  the sender authenticated and does not claim the details changed.
- **Scanning a QR code is only a payment signal with money in the message**; a 2FA
  set-up email says "scan this QR" and is not a scam.
- **A phone number alone is not a signal**: it counts only when the message offers
  it as the urgent remedy for a problem.
- **Bulk mail is allowed to be urgent.** `List-Unsubscribe` / `Precedence: bulk`
  halves urgency, threat, capitals and exclamation weights, and cuts shortener
  weight to 40%.
- **Documentation-reserved TLDs are never treated as impersonation.** Nobody can
  register under `.example`, `.test` or `.invalid`, so a brand token there is a
  placeholder — which is why the corpus can use them for both classes.

## Signals that need something the browser does not have

- **Domain age** needs an RDAP lookup. The self-hosted `/api` route does it for the
  sender domain and every link; the browser and the extension do not, and the
  report says so instead of guessing.
- **Redirect chains** need outbound HTTP. Same rule: the API enriches, the local
  engine reports the link structure it can see.
- **Sender history** needs a local store. The web app keeps it in `localStorage`,
  the extension in `chrome.storage.local`, the Android app on the device. The
  engine takes the record as input and never reads storage itself, so a scan with
  no history behaves exactly as before.

## Extending the indicator list

`core/knownbad.js` ships a seed list plus a matcher. Every bundled domain is a
documentation-reserved name, so the repository never accuses a real third party.
Drop your own list in the same shape (a file, a local-storage key, or
`data/knownbad.json` on the server) and pass it as `opts.knownBadList`.
