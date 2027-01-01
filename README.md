# PhishDesk — Phishing Forensics Desk

Paste a suspect email and get a verdict you can defend: **phishing**,
**suspicious** or **clean**, with every finding citing the exact header line,
URL or attachment that produced it.

**Live app: <https://phishdesk-forensics.embarko.app>**

Built as an entry for the **Embarko Student Challenge** (December 2026), with AI
assistance. The analysis engine is deterministic: the score is a weighted sum of
named findings, and the three-line summary is composed from those findings, not
invented. Nothing here claims a capability the code does not have.

## What it does

| | |
| --- | --- |
| **Intake** | Paste a raw email with headers, drop a `.eml`, or load one of three built-in samples. |
| **Authentication** | SPF, DKIM and DMARC read from `Authentication-Results` (with `Received-SPF` and `DKIM-Signature` as fallbacks), each shown as pass / fail / inconclusive / not present with a one-line explanation of what that outcome means. |
| **Headers** | Unfolded header table tied to raw line numbers, sender / Reply-To / Return-Path alignment, display-name spoofing, and the full Received chain with hop IPs. |
| **Links** | Every URL extracted from text and HTML, classified for lookalike and **homoglyph** (punycode / Cyrillic-Greek) domains, IP literals, shorteners and anchor text that hides its destination. Resolvable links are followed through their redirect chain and aged by RDAP registration date. Each link is also shown **defanged** (`hxxps://paypa1[.]example/login`) with one click to copy. |
| **Attachments** | Executables, double extensions, macro-enabled Office files and right-to-left override tricks. |
| **Verdict** | Confidence, weighted score, the full evidence chain, and a **three-line plain-English summary**. |
| **Export** | The indicators for this message as **CSV** (ticket) or **JSON** (SIEM): domains, defanged URLs, addresses, hop IPs, attachments, Message-ID. |
| **History** | Past analyses, plus a read-only shareable report at `/r/<id>`. |
| **Extension** | A Chrome MV3 extension that reads the email open in Gmail or Outlook web and puts the verdict banner above it — see [`extension/README.md`](extension/README.md). |

## How the verdict works

`lib/analyzer.js` holds a single `WEIGHTS` table. Each finding is a named piece
of evidence with a fixed weight, and the score is their sum:

```
dmarcFail 22   spfFail 15   dkimFail 12   returnPathMismatch 14
replyToMismatch 10   displayNameBrandSpoof 16   lookalikeLink 28
homoglyphLink 26   punycodeLink 18   textDestMismatch 22   freshDomain7 24
executableAttachment 30   doubleExtensionAttachment 34   pressurePerHit 5 (cap 20)
spfPass -8   dkimPass -8   dmarcPass -11   ...
```

A logistic curve maps the net score to a verdict and a confidence. There is no
black box: open any report and every point in the score is a line you can read,
with the header line or artifact it came from.

## The three-line summary

The report opens with three lines: the verdict, the strongest reasons, and what
to do. Two writers can produce them, and the report always says which one ran:

- **Evidence narrator** (default, no network). `lib/summary.js` composes the
  lines from the findings the analyzer already produced, so it cannot state
  anything the evidence chain does not contain.
- **Language model** (optional). If `PHISHDESK_LLM_KEY` or `OPENAI_API_KEY` is
  set in the environment, the same findings are sent to a chat-completions
  endpoint with instructions to restate, not investigate. The model never sees
  the raw email, only the findings digest. Any failure falls back to the
  narrator. No key ships with this repo, so the public deployment runs the
  narrator.

Set `PHISHDESK_LLM_BASE` and `PHISHDESK_LLM_MODEL` to point at a different
OpenAI-compatible endpoint or model.

## Run it

```bash
npm install
npm start                 # http://localhost:3000
```

Node 20 or newer. Two environment variables matter:

| Variable | Default | Meaning |
| --- | --- | --- |
| `PORT` | `3000` | Port to listen on (host `0.0.0.0`). |
| `DATA_DIR` | `./data` | Where the JSON report store lives. Point this at a persistent volume in production. |

Nothing else is required: no database server, no build step, no Dockerfile.

## Layout

```
server.js               Express app: static UI, JSON API, /r/<id> report pages
lib/parser.js           raw-email parser (folding, Received, auth-results, addresses)
lib/auth.js             SPF/DKIM/DMARC summary rows with one-line explanations
lib/links.js            URL extraction, host classification, text/destination mismatch
lib/homoglyph.js        punycode decoder + homoglyph skeleton folding (no dependencies)
lib/defang.js           defang / refang URLs and hosts
lib/attachments.js      attachment extraction and risky-type flags
lib/enrich.js           redirect following + RDAP domain age (SSRF guards, short timeouts)
lib/analyzer.js         the weighted-evidence engine and the plain-English explanation
lib/summary.js          the three-line verdict (evidence narrator + optional model)
lib/ioc.js              indicator extraction, CSV and JSON bundles
lib/store.js            JSON history store (atomic writes, no dependencies)
lib/samples.js          three built-in .example samples
public/                 SPA: index.html, app.js, style.css, PWA manifest, service worker, icons
extension/              Chrome MV3 extension (see extension/README.md)
```

### API

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Liveness and server time. |
| `GET` | `/api/samples`, `/api/sample/:key` | The built-in samples. |
| `POST` | `/api/analyze` | `{ raw, label?, enrich? }` or a raw text body. Returns the full report. |
| `POST` | `/api/quick` | What the extension calls: `{ from, subject, text, html }`. Returns a compact verdict, the top reasons, the auth rows and a report link. CORS is open on this path only. |
| `GET` | `/api/report/:id` | One report. |
| `GET` | `/api/report/:id/iocs` | Indicator bundle as JSON. |
| `GET` | `/api/report/:id/export.csv` / `export.json` | The same bundle as a download. |
| `GET` | `/api/history` | Recent analyses. |
| `DELETE` | `/api/report/:id` | Remove one report. |

## Deploy

Any Node host that runs `node server.js` and gives it a writable directory:

```bash
DATA_DIR=/var/lib/phishdesk PORT=8080 npm start
```

On **Embarko** the app is a Node service; upload the project (or connect your AI)
and it builds and serves it at `https://<name>.embarko.app`. Set `DATA_DIR` to a
path that survives a redeploy, otherwise history resets. The extension's default
endpoint is this deployment; `PUBLIC_BASE_URL` can override the origin used in
links the extension receives.

## Safety

- No email is ever sent, and no address in a message is contacted.
- Only URLs found in the message are fetched. Private, loopback, link-local and
  reserved addresses are refused (SSRF guard in `lib/enrich.js`), and the samples
  use `.example` domains so nothing real is touched.
- Uploaded emails are parsed in memory and only the analysis is stored. The raw
  message is not written to disk.
- Reports are readable by anyone holding the `/r/<id>` link. Ids are random
  48-bit base64url strings, not sequential.

## Licence

MIT.
