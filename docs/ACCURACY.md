# Accuracy on real mail

The corpus in `corpus/` was written by the person who wrote the rules, so its 100%
only proves that nothing broke. These numbers come from messages nobody here wrote.

Measured on 2 January 2027 with version 1.3.0, without redirect or domain-age lookups.
"Flagged" means suspicious or phishing.

| | Messages | v1.2.0 flagged | v1.3.0 flagged |
| --- | --- | --- | --- |
| Phishing and scam mail (higher is better) | 5,318 | 62.8% | **77.4%** |
| Ordinary genuine mail (lower is better) | 1,957 | 2.4% | **0.6%** |
| Genuine newsletters (lower is better) | 129 | 79.8% | **16.3%** |

Of the 5,318, v1.3.0 called 2,647 phishing and 1,471 suspicious, and missed 1,200.

## How it was measured

- **Phishing:** [phishing_pot](https://github.com/rf-peixoto/phishing_pot), mail caught by
  a honeypot.
- **Genuine:** the SpamAssassin public corpus, through the npm package
  `@stdlib/datasets-spam-assassin`. "Ordinary" is its two easy sets, "newsletters" its
  hard set.
- Each set was split in two by a hash of the file name. Rules were tuned on one half and
  the table is from the other. The phishing rows leave out a quarter of that half, because
  it was used for an earlier measurement.

Neither set is copied into this repository. To repeat it:

```bash
node scripts/measure.mjs --phish phishing_pot/email --skip 4
node scripts/measure.mjs --ham easy-ham-1 --ham easy-ham-2
node scripts/measure.mjs --ham hard-ham-1
```

## What to know before quoting it

- **The genuine mail is from 2002.** It has no SPF, DKIM or DMARC results. Modern mail
  does, so the false-alarm rate in a real inbox is not known. A modern set is the biggest
  gap here. As a small check, 66 of 66 templates from
  [postmark-templates](https://github.com/ActiveCampaign/postmark-templates) stay clean.
- **Campaigns repeat.** The two phishing halves share some senders and layouts, so a
  brand-new campaign is probably harder than 77.4% suggests.
- **A few genuine misses were seen early.** About 25 from the measured half were printed
  once while testing. No rule was written for them.
- **The honeypot set is broad.** It includes dating, casino and miracle-cure spam.
- **Nothing here measures Indian SMS or WhatsApp scams.** Those rules have unit tests and
  no independent data behind them yet.

## What it still misses

- Advertising-style spam from a domain that passes every check and names no known brand.
- Brands that are not in `core/brands.js`.
- Scams in languages other than English, Hindi and Hinglish, beyond the common account,
  payment and prize phrases in Portuguese, Spanish, German, French and Dutch.
- Messages that are only a picture, unless the picture is checked as a screenshot.
- Lures that link to a real service, such as a file on Google Drive.

## What it still gets wrong

- Newsletters that run sweepstakes, or discuss scams, because they use the same words.
