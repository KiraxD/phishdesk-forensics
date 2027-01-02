# Contributing

Thanks for taking a look. PhishDesk is small on purpose: one Express service, no
build step, no database server, no framework.

## Before you open a pull request

```bash
npm install
npm run check      # unit tests + corpus accuracy (fails under 90%)
```

`npm run check` is what CI runs. If it passes locally, it will pass there.

## Adding a detection

1. Add the rule to the right module: identity and transport signals in
   `core/analyzer.js`, link structure in `core/links.js`, language and scam
   categories in `core/scams.js`.
2. Give it a weight in the `WEIGHTS` table and make sure the finding cites the
   artifact that produced it (`evidence`).
3. Add at least one sample to `corpus/phishing/` that fails without the rule and
   passes with it, and update `corpus/labels.json`.
4. If the rule could plausibly fire on legitimate mail, add a sample to
   `corpus/legit/` that proves it does not.

A change that raises the false-positive count on `corpus/legit/` will not be
merged, however good it looks on the malicious side.

## Style

- ES modules, Node 20+, no new runtime dependencies unless there is no reasonable
  way to avoid it (the analyzer, parser, punycode decoder and IOC export are all
  dependency-free today).
- Comments explain *why*, not *what*. If a weight or a threshold is surprising,
  the reason belongs next to it.
- Errors go through `lib/http.js` helpers so every response has the same shape.
- Read config from `lib/config.js`; never touch `process.env` in a request path.

## Commits

Conventional-ish and readable: a one-line summary in the imperative mood, then a
short body explaining the reason. One logical change per commit.

## Reporting a false positive

Open an issue with the raw message (redact real addresses) and what you expected.
False positives are the most useful bug report this project gets.

## Security

Please do not open a public issue for a security problem. Email the maintainer
listed on the repository profile first.
