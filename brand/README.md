# PhishDesk brand

PhishDesk is the counter where you hand over a suspicious message and get it back stamped.

**The mark** is a P that is also a fish hook: the bowl is the eye of the hook and the stem
curls into the barb. It is drawn in `public/brand.js`, and `brand/make-icons.mjs` makes
every icon from it. Use violet on light, white on violet, or light violet on dark. Keep
half the mark's width clear around it. Do not tilt it: only the verdict stamp tilts.

**Colour**

| Name | Light | Dark | Used for |
| --- | --- | --- | --- |
| Stamp violet | `#4527b0` | `#b3a1ff` | the mark, main buttons, focus |
| Inland blue | `#dfe9f3` | `#191334` | the page |
| Ink | `#1b1440` | `#f1eefc` | text |
| Scam red | `#b0182c` | `#ff8f94` | a scam verdict, emergency steps |
| Caution amber | `#7d5000` | `#f5c260` | a suspicious verdict |
| Clear green | `#0b6547` | `#6fdcae` | a clean verdict |

Violet never means a verdict, and red, amber and green never decorate.

**Type** is Anek by Ek Type, for both Latin and Devanagari (SIL Open Font License, in
`public/fonts/OFL.txt`). Headlines and the stamp are bold and condensed. Monospace is only
for raw email.

**Words** are plain. Say "check", "scam" and "warning sign". The name is PhishDesk, one
word with a capital D.
