<img src="brand/logo.png" alt="PhishDesk" width="245">

**Is this message a scam? Find out without sending it to anyone.**

Paste a suspect message and PhishDesk tells you what kind of attack it is — fake
internship, UPI/KYC refund scam, courier fee, sextortion, phishing for
credentials — with the exact lines that triggered it and one safe next step. Every
finding cites the header line, URL or attachment behind it. No black box, no
hidden model, no telemetry.

**The analysis runs locally.** In the web app the engine is loaded into the page
and runs there; in the browser extension it runs in the extension's worker; in
the Android app it runs on the phone. **Message content is never uploaded.**
There is one engine in `core/`, and every surface runs that same code.

**v1.3** reads real mail properly (folded headers, base64 and quoted-printable
parts), checks screenshots and QR codes, understands Hindi and Hinglish scam
wording, and adds an "I already paid" page. Every signal and weight is in
[`docs/SIGNALS.md`](docs/SIGNALS.md); results on real mail are in
[`docs/ACCURACY.md`](docs/ACCURACY.md).

**Deploy target: Vercel, from this repo's `main` branch.** The configuration is
in `vercel.json`, so importing the repository is the whole setup (see *Deploy*).
The hosted copy analyses in your browser, so it uploads nothing either; the only
request the page makes is for its own files.

```
$ curl -s https://<your-deployment>/api/health
{"ok":true,"time":"2027-01-02T00:20:11.402Z","version":"1.3.0"}
```

---

## What it detects

| Surface | What it checks |
| --- | --- |
| **Authentication** | SPF, DKIM and DMARC from `Authentication-Results`, with `Received-SPF` and `DKIM-Signature` fallbacks, each shown as pass / fail / inconclusive / not present with a one-line explanation. |
| **Sender identity** | Return-Path and Reply-To alignment, display-name spoofing against known brands, a sender domain that carries a brand it does not own, a display name showing a false address, DKIM signed by an unrelated domain. |
| **Links** | Every URL in text and HTML: lookalike and homoglyph (punycode / Cyrillic-Greek) domains, a brand used as a subdomain of somebody else's domain (`hdfcbank.com.netbanking-verify.example`), brand names in foreign domains, IP literals, shorteners, anchor text that hides its destination, anchor text naming a brand the link does not go to, a destination hidden in a `?url=` parameter, high-abuse TLDs, and redirect chains across domains. Resolvable links are followed through their redirects and aged by RDAP registration date. Each link is also shown **defanged** (`hxxps://paypa1[.]example/login`) with one click to copy. |
| **Attachments** | Executables, double extensions, macro-enabled Office files, right-to-left override tricks, and a declared content type that does not match the filename. |
| **Transport** | The whole Received chain read as a sequence: hop count, time between hops, timestamps that run backwards, a Date header out of step with the first relay stamp, relays named like internal hosts, and whether the message entered from a hosting range or a consumer line. |
| **What the message asks for** | A password field or a form in the body, login lures, crypto wallet addresses, bank account + IFSC or IBAN payment instructions, UPI IDs and collect-request language, "enable macros", QR codes, phone callbacks and WhatsApp/Telegram contact. |
| **Encoding and characters** | Mixed Latin/Cyrillic or Greek words, unusual charsets, base64-only bodies, numeric-entity floods, letters spaced out to break matching, and a brand written with lookalike characters. |
| **Formatting tells** | Generic greetings, all-caps subjects and bodies, exclamation runs. |
| **Reputation** | A bundled indicator list (domains, IPs, wallets, UPI IDs, senders, subject lines, URL path fragments) with a documented format you can extend with your own feed. |
| **Sender history** | Held on the device, never uploaded: first contact, a known sender's name on a new address, a sudden change of tone, a first money request, a link to a domain that sender has never used. |
| **Scam patterns** | Sixteen categories: fake job/internship, lottery/prize, investment and crypto, courier/delivery, bank-KYC-UPI refund, tech support, account suspension, extortion/sextortion, fake government or tax notice, digital arrest, electricity disconnection, fake app (APK), fake family emergency, casino, dating, fake loan. The India-relevant ones (UPI/KYC, fake internships, courier/OTP) carry more weight. Each hit quotes the line that matched. |
| **Screenshots and QR codes** | Pick, paste or share a picture. The text (English and Hindi) and any QR code are read on the device. A UPI code is spelled out: who is paid, how much, and that scanning sends money. The first use downloads a reader of about 9 MB, which then works offline. |
| **I already paid** | Ordered emergency steps for India (1930, the bank, cybercrime.gov.in) and a complaint draft filled in from the report. Nothing typed there is saved. |
| **Family share card** | A picture with the verdict and what to do, in English or Hindi, with nothing from the message in it. |
| **Export** | Indicators as **CSV** (ticket) or **JSON** (SIEM): domains, defanged URLs, addresses, hop IPs, attachments, Message-ID. |
| **Browser extension** | Chrome MV3 extension that reads the message open in Gmail or Outlook web and puts the verdict banner above it, computed inside the extension — see [`extension/README.md`](extension/README.md). |
| **Android app** | Sideloaded Kotlin app: checks notifications from WhatsApp, SMS and mail apps and incoming SMS on the device, and raises its own alert. No internet permission at all — see [`android/README.md`](android/README.md). |
| **Share target** | Android share sheet → PhishDesk: share a message from WhatsApp or SMS and land on its verdict. |

## See it working

Two short screen recordings, recorded from this repository with a real Chrome:

- [`docs/media/verdict-walkthrough.mp4`](docs/media/verdict-walkthrough.mp4) — paste a
  raw message, get the verdict, the scam category, "what else was checked" and the
  evidence chain behind each weight.
- [`docs/media/phone-offline.mp4`](docs/media/phone-offline.mp4) — the same app at
  phone size: a UPI/KYC message is analysed, then the page is reloaded with the
  network cut to show the installed shell opening offline.

**What is not in these videos, honestly:** the Chrome extension's banner. Chrome in
the environment these were recorded in will not serve an unpacked extension's
content scripts, so the banner could not be filmed working — and a demo that fakes
it would be worse than no demo. Install it yourself with the steps in
[`extension/README.md`](extension/README.md); the engine it runs is the same one in
these recordings.

## How the verdict is produced

`core/analyzer.js` holds a single `WEIGHTS` table; every finding is a named piece
of evidence with a fixed weight and the score is their sum. Two rules keep the
false-positive rate low:

- **Authentication only counts when the identity holds up.** "DMARC passed" on a
  domain that is impersonating a brand proves the attacker controls *a* domain,
  which was never in doubt. When the sender is contradicted (brand impersonation,
  a false display name, a request for a secret, a private hop), the credit is
  withdrawn and the finding says so.
- **Bulk mail is allowed to be urgent.** `List-Unsubscribe` / `Precedence: bulk`
  damps urgency wording and shorteners instead of ignoring them, because
  marketing uses both legitimately.

Thresholds: `>= 40` phishing, `>= 18` suspicious, otherwise clean. They sit
between the highest legitimate score and the lowest malicious score on the
corpus below.

Every weight, and the finding id it produces, is listed in
[`docs/SIGNALS.md`](docs/SIGNALS.md) — generated from the `WEIGHTS` table itself,
so the document cannot drift from the code. The context rules that keep a
legitimate message clean are listed there too: a hosting IP only counts when the
sender did not authenticate, "sign in" wording only counts as a lure when there
is a link and something about it is wrong, a UPI ID in a receipt is not a request
for money, bank details on a genuine invoice are normal, and bulk mail is allowed
to be urgent.

The three-line summary at the top of every report is written by an evidence
narrator from those findings. An optional language-model pass can rewrite it when
`PHISHDESK_LLM_KEY` is set; it receives only the findings digest, never the raw
email, and the report always states which writer ran. **No key ships with this
repo, so the public deployment uses the narrator.**

## One engine, three hosts

`core/` holds the rules: parser, analyzer, scam categories, link and homoglyph
checks, defanging, IOC export and the three-line verdict. It has no Node
builtins and makes no network calls.

| Host | How it runs the engine |
| --- | --- |
| Web app (`public/app.js`) | imports `core/*.js` directly as ES modules; a scan is a function call in the page |
| Extension (`extension/background.js`) | imports `extension/vendor/core.mjs`, bundled from `core/` by `npm run build:ext` |
| Android (`android/`) | `npm run build:core` bundles `core/` into the app's assets; a headless WebView runs it on the phone |
| Tests and corpus | import `core/` directly, so the accuracy numbers describe the shipped engine |

`npm run build` produces both bundles. `server.js` still serves `/api` for anyone
who wants to run their own instance, but the app no longer calls it.

## Measured accuracy

```
$ npm run check
# tests 74   # pass 74   # fail 0
exact verdict     62/62  100.0%   (our own samples)
```

The eight legitimate samples added in v1.2 are there to be *hard*: a bank writing
from its own subdomain, a 2FA e-mail that says "scan this QR code", a support
number with no pressure attached, a UPI payment receipt, a vendor invoice that
carries account details, internal mail relayed through a datacenter, a real
DocuSign share, and marketing that shouts in capitals. Each one is a rule that
would be easy to get wrong, and each is pinned by a test.

**Read that number honestly.** On real mail it does not reach
100%: on messages kept aside for measuring, v1.3.0 flags 77.4% of phishing and scam mail,
0.6% of ordinary genuine mail and 16.3% of old newsletters. The method, its limits and the
misses are in [`docs/ACCURACY.md`](docs/ACCURACY.md). The corpus in `corpus/` was written by the same
person who wrote the rules, so 100% is a *regression baseline*, not an estimate
of real-world accuracy. It proves the rules do what they claim on realistic
messages and that a change which breaks a case will fail CI. It does not prove
how the engine performs on a live inbox, which needs a labelled set collected
from real mail. If you want to contribute one, `corpus/labels.json` is the format.

Every sample is `.example` / documentation-IP only, so the corpus test runs
offline and deterministic — the analyzer runs with no enrichment (no redirects,
no RDAP), the same evidence a mail server has before any lookup.

## Run it

Node 20 or newer.

```bash
git clone https://github.com/KiraxD/phishdesk-forensics
cd phishdesk-forensics
npm install
npm run build             # bundles core/ for the extension and the Android app
npm start                 # http://localhost:3000
```

You do not need the server to use PhishDesk: `public/` plus `core/` is a static
app that analyses in the browser. The server exists so you can also self-host the
API, keep server-side history, and enrich links.

With Docker:

```bash
docker build -t phishdesk .
docker run --rm -p 3000:3000 -v phishdesk-data:/data phishdesk
```

`DATA_DIR` must be a writable directory that survives restarts; the volume above
does that. Without it, history resets when the container does.

### Test it

```bash
npm test          # unit tests (node:test)
npm run corpus    # accuracy over the labelled corpus
npm run check     # both, and fails if accuracy drops below 90%
```

CI runs all of that on Node 20 and 22 on every push and pull request
(`.github/workflows/ci.yml`), plus a boot test that starts the server and calls
the API.

### Install it on a phone

PhishDesk is a PWA, so there is no store and no fee:

- **Android (Chrome):** open the live URL, menu → **Add to Home screen** → Install.
- **iPhone (Safari):** open the live URL, Share → **Add to Home Screen**.

It then opens full screen, keeps its shell offline, and the analysis runs on the
phone.

### Share a message to it (Android)

Once installed on Android, PhishDesk appears in the system share sheet. In
WhatsApp, SMS or any other app: long-press the message → **Share** → **PhishDesk**.
It opens straight to the verdict for that message, with the scam category, the
lines that triggered it and the safe next step.

This is the only route that works across apps without a native app: the share
sheet is the operating system handing you the text, so nothing is read in the
background.

**What iOS does and does not allow.** Safari on iOS has no Web Share Target
support, so PhishDesk cannot appear in the iOS share sheet. On iPhone the app
installs and works, and you paste the message into it. That is a platform limit,
not something this project can fix without a native app.

**What a browser app cannot do.** It cannot read another app's notifications, SMS or
WhatsApp messages on its own. On Android that takes a native app with permissions the
user grants by hand, which is what [`android/`](android/README.md) is for. iOS does not
allow it at all.

## Configuration

All environment variables are read once in `lib/config.js` and validated at boot;
an invalid value stops the process with the variable named.

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `3000` | Port to listen on. |
| `HOST` | `0.0.0.0` | Bind address. |
| `DATA_DIR` | `./data` | Where the JSON report store lives. |
| `NODE_ENV` | `development` | `production` turns on HSTS and asset caching. |
| `LOG_LEVEL` | `info` | `debug`, `info`, `warn`, `error`. Logs are one JSON object per line. |
| `RATE_LIMIT_PER_MIN` | `60` | Sustained requests per minute per client. |
| `RATE_LIMIT_BURST` | `20` | Bucket size. |
| `MAX_EMAIL_BYTES` | `2000000` | Largest accepted message. |
| `MAX_JSON_BYTES` | `4194304` | Largest accepted request body. |
| `PUBLIC_BASE_URL` | derived from the request | Origin used in links handed to the extension. |
| `PHISHDESK_API_TOKEN` | unset | Needed to store, list, read or delete reports and to follow links, sent as `Authorization: Bearer …`. Without it the API analyses and keeps nothing. |
| `TRUST_PROXY` | `1` on Vercel, else `0` | How many proxies may name the client address used for rate limiting. |
| `PHISHDESK_LLM_KEY` | unset | Enables the optional model-written summary. |
| `PHISHDESK_LLM_BASE` | `https://api.openai.com/v1` | OpenAI-compatible endpoint. |
| `PHISHDESK_LLM_MODEL` | `gpt-4o-mini` | Model name for that endpoint. |

No secret is required to run PhishDesk, and none is in the repo. `.env` files are
ignored by git.

## Deploy

The repository is the source of truth for production.

### Vercel

`vercel.json` describes everything, so importing the repo is the whole setup.
The GitHub connection on the Vercel account is not linked yet, so pushes do not deploy by themselves yet. Import the
repository once in the dashboard (Add New → Project) to turn that on.

| Piece | How |
| --- | --- |
| Build | `npm run build:web` — `scripts/build-static.mjs` copies `public/` and `core/` into `dist/` and fails the build if the service worker lists a module that is not there |
| Output | `dist/` — the app and the engine, served from the same origin so `/core/*.js` loads as ES modules |
| API | `api/index.js` exports the same Express app `npm start` runs, so `/api/*` works as a serverless function |
| Version | `/api/health` reads `package.json`, so it reports what is deployed, not a constant |
| Secrets | none. There is no key in the repo and none needed to run it; the optional model pass reads `PHISHDESK_LLM_KEY` from the environment and stays off when it is unset |
| Data | `DATA_DIR` defaults to `/tmp/phishdesk-data` on Vercel (the code directory is read-only there) and to `./data` everywhere else |

A clean clone reproduces the deployment exactly:

```bash
git clone https://github.com/KiraxD/phishdesk-forensics && cd phishdesk-forensics
npm ci
npm run build:web      # dist/
npm start              # or: npx vercel deploy --prod
```

### Deployment status (2 January 2027, v1.2.0)

**Live:** https://phishdesk-forensics-kiraxds-projects.vercel.app — production on
the Vercel account, serving this repository's `main`. Verified against the live
site: `/api/health` returns `1.2.0`, `/core/netrep.js` is served, the service
worker registers `pfd-shell-v7`, and a scan in a real browser produced a verdict
with **zero** network requests.

- **Vercel**: the project `phishdesk-forensics` exists and holds the production
  deployment. The account still has no Vercel-to-GitHub OAuth connection, so a
  push to `main` does not deploy on its own yet. Until that link is made, a
  release is one upload of the tracked files to `POST /v13/deployments` with a
  short-lived project token (created in the dashboard, deleted right after).
- **GitHub Pages**: Pages is enabled on the `gh-pages` branch, but every Pages URL
  on this account returns GitHub's "Site not found" page — checked on two other
  repositories on the same account as well. The account is showing a billing
  problem, which also stops Actions, so Pages is not a route here.

The client-only build is verified locally too: `npm run build:web`, then serving
`dist/` and scanning in a browser made zero network requests, and the scan still
worked with the server stopped.

### Any Node host

```bash
DATA_DIR=/var/lib/phishdesk PORT=8080 NODE_ENV=production npm start
```

Docker, Fly, Railway and a plain VM all work the same way: set `DATA_DIR`, keep
the process alive, put a TLS proxy in front. If you run more than one instance,
move the report store off the local filesystem and the rate limiter onto a shared
store — see *Known limits*.

## API

All responses are JSON. Errors are always
`{"error":{"code","message","requestId","details?"}}` with a matching HTTP status.

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Liveness, server time, version. |
| `GET` | `/api/samples` | The three built-in samples. |
| `GET` | `/api/sample/:key` | One sample's raw message. |
| `POST` | `/api/analyze` | `{ raw, label?, enrich? }` or a raw text body. Full report. |
| `POST` | `/api/quick` | What the extension calls: `{ from, subject, text, html }`. Compact verdict, reasons, scam category, auth rows, report link. CORS open on this path only. |
| | | *The rows below need `PHISHDESK_API_TOKEN`.* |
| `GET` | `/api/report/:id` | One report. |
| `GET` | `/api/report/:id/iocs` | Indicator bundle. |
| `GET` | `/api/report/:id/export.csv` / `.json` | The same bundle as a download. |
| `GET` | `/api/history?limit=` | Recent analyses. |
| `DELETE` | `/api/report/:id` | Delete one report. |

## Layout

```
server.js                 Express app: middleware, API routes, static SPA, boot
lib/config.js             environment parsing and validation (the only process.env reader)
lib/http.js               request ids, JSON logging, security headers, rate limit, error handler
lib/validate.js           input validators used by every endpoint
core/mime.js              MIME parts, base64 and quoted-printable, HTML to words
core/disguise.js          invisible characters, lookalike and styled letters
core/advice.js            drops "never share your OTP" sentences before looking for asks
core/qr.js                says what a QR code would do
core/complaint.js         the complaint draft
public/features.js        screenshots, QR reading, emergency page, share card
core/parser.js            raw-email parser (folding, Received, auth-results, addresses)
core/brands.js            brands with every domain they send from, and free-mail providers
core/netrep.js            hosting/residential ranges, high-abuse TLDs, domain shape
core/transport.js         Received chain: hops, timing, internal relays, entry IP class
core/content.js           body signals: forms, wallets, UPI, QR, callbacks, encoding, formatting
core/knownbad.js          bundled indicator list and matcher (extendable)
core/history.js           sender history held on the device, as a pure function
core/auth.js              SPF/DKIM/DMARC rows with one-line explanations
core/analyzer.js          weighted-evidence engine, verdict, explanation
core/scams.js             scam categories, matched lines, safe next step
core/summary.js           the three-line verdict (evidence narrator + optional model)
core/links.js             URL extraction, host classification, text/destination mismatch
core/homoglyph.js         punycode decoder and homoglyph folding, no dependencies
core/defang.js            defang / refang URLs and hosts
core/attachments.js       attachment extraction and risky-type flags
lib/enrich.js             redirect following and RDAP age (SSRF guards, short timeouts)
core/ioc.js               indicator extraction, CSV and JSON bundles
lib/store.js              JSON report store (atomic writes)
lib/samples.js            three built-in .example samples
public/                   SPA: index.html, app.js, style.css, PWA manifest, service worker, icons
extension/                Chrome MV3 extension (see extension/README.md)
corpus/                   labelled samples + labels.json
test/                     unit tests and the corpus runner
```

## Security

- **SSRF guard.** Only URLs found in the message are fetched, and private,
  loopback, link-local and reserved addresses are refused (`lib/enrich.js`).
  Samples use `.example` domains so nothing real is touched.
- **No stored raw mail.** A message is parsed in memory; only the analysis is
  written to the store.
- **Limits on every endpoint:** body size, field length, message size, link
  enrichment count, and a per-client token bucket (`429` with `Retry-After`).
- **Security headers** on every response: CSP, `X-Content-Type-Options`,
  `X-Frame-Options`, `Referrer-Policy`, `Permissions-Policy`, COOP, and HSTS in
  production.
- **Reports are unlisted, not private.** Anyone with a `/r/<id>` link can read it.
  Ids are random 48-bit base64url strings. Do not paste real customer mail into a
  public deployment.
- **No secrets in the repo.** The optional model key is environment-only.

## Known limits

Stated plainly, because a README that only lists strengths is marketing:

- **Rate limiting is in-process.** Correct for one instance; behind several
  replicas each has its own bucket. Move it to Redis (or your proxy) before
  scaling out.
- **The report store is a JSON file.** Fine for a demo and a single user; it
  rewrites the whole file on each save and is capped at 500 reports. Use
  SQLite/Postgres for real volume.
- **The corpus is self-authored.** 100% on it is a regression baseline, not a
  real-world accuracy claim (see *Measured accuracy*).
- **Link enrichment depends on the network, and the browser does not do it.**
  Following redirects and looking up domain ages needs outbound DNS and HTTP, so
  the local engine skips it: the verdict rests on headers, language, link
  structure, homoglyphs and attachment names. The self-hosted `/api` route can
  still enrich if you want that trade.
- **History and shared links live in one browser.** Reports are kept in that
  device's `localStorage` (last 25). A `/r/<id>` link opens the report on the
  device that made it, not on someone else's.
- **The indicator list is a seed, not a feed.** `core/knownbad.js` ships
  documentation-reserved names and pattern fragments, so the repository never
  accuses a real third party. It matches your own list the same way; it does not
  know what is being phished today.
- **Sender history is per device, and starts empty.** A first-contact note means
  this device has not seen the sender, not that nobody has. Clearing site data
  clears it.
- **Domain age needs a network lookup.** The self-hosted `/api` route asks RDAP
  about the sender domain and every link; the browser and the extension do not,
  and the report says "not available" rather than guessing.
- **The Android APK is source only so far.** The app is written and the build
  workflow is in the repo, but no APK has been built and installed yet, so the
  notification listener and SMS receiver are unproven on a real phone.
- **The Android app needs permissions that deserve thought.** Notification access
  and SMS reading are broad; that is why the app has no internet permission and
  why onboarding explains each one and the app works without them.
- **The extension reads only what the page shows.** Gmail and Outlook web do not
  expose transport headers, so SPF/DKIM/DMARC read as "not visible in this view"
  there. Use the app with the raw message for the full check.

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md). Short version: `npm run check` must pass,
new detections need a corpus sample, and a change that raises false positives on
`corpus/legit/` will not be merged.

## Licence

MIT — see [LICENSE](LICENSE).

Built in December 2026 with AI assistance, and maintained as a real tool since.
