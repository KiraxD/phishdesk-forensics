# PhishDesk browser extension

A Chrome (Manifest V3) extension that puts a PhishDesk verdict banner above the
email you have open in **Gmail** or **Outlook on the web**. No button to press:
open a message and the banner appears with the verdict and the reasons.

```
extension/
  manifest.json          MV3 manifest: two mail hosts, one endpoint, storage
  background.js          service worker: posts the extracted fields to /api/quick
  content/banner.js      the banner itself (shared by both mail clients)
  content/banner.css     banner styles, namespaced so the mail app cannot break it
  content/gmail.js       Gmail: find the open message, extract, mount the banner
  content/outlook.js     Outlook web: same job, different DOM
  options.html/.js       endpoint setting + connection test
  icons/                 toolbar and store icons
```

## Install (unpacked)

1. Open `chrome://extensions`.
2. Turn on **Developer mode** (top right).
3. Click **Load unpacked** and pick this `extension/` folder.
4. Open Gmail or Outlook web and open any message. The banner appears above the
   message body.

Chrome 116 or newer. Nothing else to install: the extension talks to the hosted
PhishDesk by default.

## Point it at your own PhishDesk

Click the toolbar icon, or right-click the extension → **Options**. Set the
endpoint (for example `http://localhost:3000` while developing), press **Test
connection**, then **Save**. Chrome will ask for permission for that one host at
that moment; the extension does not request every site up front.

## What it reads, exactly

On Gmail and Outlook web only, for the message currently open:

| Read | Why |
| --- | --- |
| Sender line (display name and address) | display-name spoofing and lookalike sender domains |
| Subject | pressure and urgency language |
| Message body, text and HTML | links, pressure language, structure |
| The links inside that body | lookalike, punycode/homoglyph, shortener and text-vs-destination checks |

Sent to the PhishDesk endpoint: those four fields and nothing else. The raw
email, the mailbox, the thread list, contacts, attachments, cookies and other
sites are never read, and no message content is stored by the extension — only
the most recent verdicts sit in memory while the tab is open.

## The honest limitation

Gmail and Outlook web do not render the message's transport headers, so the page
has no `Authentication-Results`. The extension therefore reports SPF, DKIM and
DMARC as **not visible in this view** rather than pretending they passed. The
banner still catches the things a page does show: spoofed display names,
lookalike and homoglyph domains, shorteners, links whose text hides their
destination, and pressure language. For the full header verdict, paste the raw
message (or drop the `.eml`) into PhishDesk itself.

The extension is a convenience layer over the same API the web app uses:
`POST /api/quick`. It creates a real report each time, so the banner's "Full
report" link opens the same evidence chain the web app shows.
