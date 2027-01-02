# Accuracy on real mail

The corpus in `corpus/` was written by the person who wrote the rules, so its 100%
only proves that nothing broke. These numbers come from messages nobody here wrote.

Measured on 2 January 2027, version 1.3.0, without redirect or domain-age lookups.

| | Messages | v1.2.0 | v1.3.0 |
| --- | --- | --- | --- |
| Phishing and scam mail flagged | 1,726 | 62.0% | **75.0%** |
| Genuine mail wrongly flagged | 2,086 | 7.2% | **5.5%** |

"Flagged" means suspicious or phishing. Of the 1,726, v1.3.0 called 594 phishing,
700 suspicious and 432 clean. Of the 2,086 genuine messages it called 45 phishing,
70 suspicious and 1,971 clean.

## How it was measured

- **Phishing:** [phishing_pot](https://github.com/rf-peixoto/phishing_pot), mail caught
  by a honeypot. A quarter of one half was used.
- **Genuine:** the easy and hard ham sets of the SpamAssassin public corpus, through
  the npm package `@stdlib/datasets-spam-assassin`.
- Each set was split in two by a hash of the file name. Rules were tuned on one
  half. The table is the other half, measured once at the end.

Neither set is copied into this repository. To repeat it:

```bash
node scripts/measure.mjs --phish phishing_pot/email --ham easy-ham-1 --ham easy-ham-2 --ham hard-ham-1 --every 4
```

## What to know before quoting it

- **The genuine mail is from 2002.** It has no SPF, DKIM or DMARC results and is mostly
  mailing lists, so 5.5% says little about a modern inbox. A modern set is the biggest
  gap in this measurement. As a small check, 66 of 66 templates from
  [postmark-templates](https://github.com/ActiveCampaign/postmark-templates) stay clean.
- **The honeypot set is broad.** It includes dating, casino and miracle-cure spam that asks
  for nothing a phishing rule looks for.
- **Nothing here measures Indian SMS or WhatsApp scams.** Those rules have unit tests and
  no independent data behind them yet.

## What it still misses

- Spam sent from a domain that passes every check and names no known brand.
- Portuguese, Spanish, German, French and Dutch scams. The wording rules cover English,
  Hindi and Hinglish.
- Messages that are only a picture, unless the picture is checked as a screenshot.
- Lures that link to a real service, such as a file on Google Drive.

## What it still gets wrong

- List mail whose links name one site and go to another, like an old newsletter footer.
- News and discussion about scams, because it uses the same words.
