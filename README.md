# Phishing Forensics Desk

Paste or upload a raw email and get a **transparent, evidence-cited forensic verdict**.
No LLM, no paid services — the judgement is a weighted-evidence engine and every
finding links back to the exact header line or artifact that produced it.

## Run

```bash
npm install
npm start           # listens on process.env.PORT (default 3000), host 0.0.0.0
```

Persistence is a JSON file under `process.env.DATA_DIR` (falls back to `./data`).

## Screens

1. **Intake** — paste, drag-and-drop a `.eml`, or load three built-in samples.
2. **Headers** — unfolded header table with raw line numbers, SPF/DKIM/DMARC
   results per domain, identity alignment, and the Received chain.
3. **Links & attachments** — every URL with host classification (IP-literal,
   punycode, shortener, lookalike, text≠destination), redirect chains
   (≤5 hops, 4s timeout) and RDAP domain age; attachment type/double-extension flags.
4. **Verdict** — phishing / suspicious / clean, confidence %, weighted score, and
   an evidence chain where each reason cites its artifact.
5. **History** + shareable read-only report at `/r/<id>`.

## Safety

- No email is ever sent and no address in a message is contacted.
- Only URLs found in the message are fetched; private/loopback/reserved
  addresses are refused (SSRF guard), and the samples use `.example` domains so
  nothing real is touched.

## How the verdict works

SPF/DKIM/DMARC, sender & reply-path alignment, lookalike domains
(`0→o 1→l 3→e 4→a 5→s`, `rn→m`), link structure, RDAP domain age, attachment
types and pressure language each carry a fixed weight (see `lib/analyzer.js`
`WEIGHTS`). The weights sum to a score mapped to a verdict. Nothing is guessed.

## Layout

```
server.js                 Express app: static UI + JSON API + /r/<id>
lib/parser.js             raw-email parser (folding, Received, auth-results, addresses)
lib/links.js              URL extraction + host classification + lookalike normalisation
lib/attachments.js        attachment extraction + executable/double-extension flags
lib/enrich.js             redirect following + RDAP (with SSRF guards, 4s timeouts)
lib/analyzer.js           weighted-evidence engine + plain-English explanation
lib/store.js              JSON history store
lib/samples.js            three built-in .example samples
public/                   SPA (index.html, app.js, style.css), report page, PWA (manifest, sw.js, icons)
```

Built as an entry for a student security challenge.
