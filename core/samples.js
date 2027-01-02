// lib/samples.js
// Built-in samples: two messages as they arrive on a phone, and three emails. ALL hosts use reserved TLDs (.example) so that
// enrichment never touches anything real. Each is crafted to exercise a
// different part of the engine. Raw CRLF/folding preserved intentionally.

export const SAMPLES = [
  {
    key: "kyc",
    name: "Bank KYC text",
    blurb: "An SMS that says your account closes today.",
    expected: "phishing",
    raw: "Dear customer, your SBI YONO account will be blocked today. Update your PAN now at http://sbi-kyc-verify.example/pan and share the OTP with our officer.",
  },
  {
    key: "bijli",
    name: "बिजली बिल मैसेज",
    blurb: "A Hindi message that threatens to cut your electricity tonight.",
    expected: "suspicious",
    raw: "प्रिय ग्राहक, आपका बिजली कनेक्शन आज रात 9:30 बजे काट दिया जाएगा। पिछले महीने का बिल अपडेट नहीं हुआ है। तुरंत बिजली अधिकारी को कॉल करें।",
  },
  {
    key: "phish",
    name: "Fake PayPal email",
    blurb: "A copied brand, a hidden link and a dangerous attachment.",
    expected: "phishing",
    raw: `Return-Path: <bounce@mail-delivery92.example>
Received: from mail-delivery92.example (unknown [203.0.113.42])
	by mx.corp.example (Postfix) with ESMTPS id 4F2A1
	for <victim@corp.example>; Tue, 16 Dec 2026 02:14:55 -0800 (PST)
Received: from webmailer.paypa1-secure.example (localhost [127.0.0.1])
	by mail-delivery92.example with local id 9981
	for <victim@corp.example>; Tue, 16 Dec 2026 02:14:54 -0800
Authentication-Results: mx.corp.example;
	spf=fail smtp.mailfrom=mail-delivery92.example;
	dkim=fail header.d=paypa1-secure.example;
	dmarc=fail header.from=paypa1-secure.example
Received-SPF: fail (corp.example: domain of mail-delivery92.example does not
	designate 203.0.113.42 as permitted sender) client-ip=203.0.113.42
From: "PayPal Service" <no-reply@paypa1-secure.example>
Reply-To: "PayPal Support" <recover-team@gmx-mailbox.example>
To: victim@corp.example
Subject: =?UTF-8?B?VXJnZW50OiBZb3VyIGFjY291bnQgaGFzIGJlZW4gbGltaXRlZA==?=
Date: Tue, 16 Dec 2026 02:14:53 -0800
Message-ID: <a7f3.9981@paypa1-secure.example>
MIME-Version: 1.0
Content-Type: multipart/mixed; boundary="b=_bound_771"

--b=_bound_771
Content-Type: text/html; charset=UTF-8

<html><body>
<p>Dear Customer,</p>
<p><b>Unusual activity</b> was detected on your account. Your account has been
limited. You must <b>verify your account</b> within 24 hours or it will be
permanently suspended.</p>
<p>Please confirm your identity immediately:</p>
<p><a href="http://198.51.100.9/paypal/login/verify.php">https://www.paypal.com/account/verify</a></p>
<p>Alternate secure link:
<a href="http://xn--pypal-4ve.example/restore">Restore access</a></p>
<p>Failure to act now will result in account closure.</p>
<p>— PayPal Security Team</p>
</body></html>

--b=_bound_771
Content-Type: application/octet-stream; name="Account_Statement.pdf.exe"
Content-Disposition: attachment; filename="Account_Statement.pdf.exe"
Content-Transfer-Encoding: base64

TVqQAAMAAAAEAAAA//8AALg...

--b=_bound_771--
`,
  },
  {
    key: "suspicious",
    name: "IT password reset",
    blurb: "Rushes you to sign in, and replies go to someone else.",
    expected: "phishing",
    raw: `Return-Path: <helpdesk@it-notices.example>
Received: from relay.it-notices.example (relay.it-notices.example [198.18.4.7])
	by mx.corp.example (Postfix) with ESMTPS id 1180C
	for <staff@corp.example>; Mon, 15 Dec 2026 09:02:11 -0800 (PST)
Authentication-Results: mx.corp.example;
	spf=softfail smtp.mailfrom=it-notices.example;
	dkim=none;
	dmarc=none header.from=it-notices.example
From: "Corp IT Help Desk" <helpdesk@it-notices.example>
Reply-To: <it-support@mailproxy-team.example>
To: staff@corp.example
Subject: Action required: your password expires today
Date: Mon, 15 Dec 2026 09:02:10 -0800
Message-ID: <reset-7781@it-notices.example>
MIME-Version: 1.0
Content-Type: text/plain; charset=UTF-8

Hello,

Our records show your network password expires today. To avoid being locked
out, please reset it as soon as possible using the self-service portal:

    http://portal.it-notices.example/reset?u=staff

If you do not act, your account may be suspended until IT can verify your
identity.

Thank you,
Corp IT Help Desk
`,
  },
  {
    key: "clean",
    name: "Real newsletter",
    blurb: "Sent by who it says, with nothing to worry about.",
    expected: "clean",
    raw: `Return-Path: <news@updates.acme.example>
Received: from out.updates.acme.example (out.updates.acme.example [198.51.100.20])
	by mx.corp.example (Postfix) with ESMTPS id 55A90
	for <team@corp.example>; Sun, 14 Dec 2026 07:30:00 -0800 (PST)
Authentication-Results: mx.corp.example;
	spf=pass smtp.mailfrom=updates.acme.example;
	dkim=pass header.d=acme.example;
	dmarc=pass header.from=acme.example
DKIM-Signature: v=1; a=rsa-sha256; d=acme.example; s=news2026;
	h=from:to:subject:date; bh=abcd; b=efgh
From: "Acme Team" <news@updates.acme.example>
To: team@corp.example
Subject: Your December product update is here
Date: Sun, 14 Dec 2026 07:29:58 -0800
Message-ID: <dec-update-44@updates.acme.example>
MIME-Version: 1.0
Content-Type: text/html; charset=UTF-8

<html><body>
<h1>December highlights</h1>
<p>Thanks for being part of Acme. Here is what shipped this month.</p>
<ul>
<li>Faster dashboards</li>
<li>New export options</li>
</ul>
<p>Read the full notes:
<a href="https://blog.acme.example/december-2026">blog.acme.example/december-2026</a></p>
<p>You are receiving this because you subscribed. Manage preferences on our site.</p>
</body></html>
`,
  },
];

export function getSample(key) {
  return SAMPLES.find((s) => s.key === key) || null;
}
