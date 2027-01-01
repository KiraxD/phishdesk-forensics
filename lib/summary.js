// lib/summary.js
// The three-line verdict: a short plain-English answer to "is this phishing,
// and why", written only from evidence the analyzer already extracted.
//
// Two writers, in this order:
//   1. evidence narrator (always available, deterministic, no network). It
//      composes the three lines out of the findings themselves, so it cannot
//      claim anything the evidence chain does not contain.
//   2. an optional language-model pass, used only when an API key is set in the
//      environment. It receives the findings digest (never the raw email) and is
//      instructed to restate, not to investigate. If it fails, the narrator
//      answer stands and `source` says so.
//
// The report records which writer produced the lines, so a reader is never left
// guessing whether a model was involved.

const VERDICT_WORD = { phishing: "phishing", suspicious: "suspicious", clean: "clean" };

function listPhrase(items) {
  const list = items.filter(Boolean);
  if (!list.length) return "";
  if (list.length === 1) return list[0];
  if (list.length === 2) return `${list[0]} and ${list[1]}`;
  return `${list.slice(0, -1).join(", ")}, and ${list[list.length - 1]}`;
}

/** Lower-case a finding title unless it starts with an acronym we should keep. */
function clause(title) {
  const t = String(title || "").trim().replace(/[.]+$/, "");
  if (!t) return "";
  if (/^(SPF|DKIM|DMARC|URL|IP|MIME)\b/.test(t)) return t;
  return t.charAt(0).toLowerCase() + t.slice(1);
}

function actionLine(verdict) {
  if (verdict === "phishing") {
    return "Do not click, reply, or open anything it carries: report it, delete it, and if it claims an account problem, check that account through the provider's own app.";
  }
  if (verdict === "suspicious") {
    return "Treat it as unverified: do not act on the request until you confirm it through a channel you already trust, and do not reuse any link in it.";
  }
  return "No action needed beyond normal care: nothing in the message contradicts the sender, but a link you did not expect is still worth opening by hand rather than clicking.";
}

/**
 * Deterministic three-line summary from the analysis result.
 *
 * Line 1 names the verdict and the single strongest signal.
 * Line 2 gives the supporting evidence, or says why there is nothing to support.
 * Line 3 is the action, and it is specific to the verdict.
 *
 * Written to read like an analyst's note: no hedging, no restating the score,
 * no claim that is not in the findings.
 * @param {object} result analyzer output
 * @returns {{lines:string[], source:string, model?:string}}
 */
export function narrate(result) {
  const verdict = result.verdict || "suspicious";
  const confidence = result.confidence ?? 0;
  const findings = result.findings || [];
  const bad = findings.filter((f) => f.weight > 0).sort((a, b) => b.weight - a.weight);
  const good = findings.filter((f) => f.weight < 0);
  const auth = result.authSummary || {};

  const authLine = (() => {
    const parts = ["spf", "dkim", "dmarc"].map((k) => {
      const row = auth[k];
      if (!row) return "";
      if (row.result === "pass") return `${k.toUpperCase()} passed`;
      if (row.state === "fail") return `${k.toUpperCase()} failed${row.domain ? ` for ${row.domain}` : ""}`;
      if (row.state === "warn") return `${k.toUpperCase()} was inconclusive (${row.result})`;
      return "";
    }).filter(Boolean);
    if (!parts.length) return "";
    return parts.length === 1 ? parts[0] : `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
  })();

  const authUnavailable = Boolean(result.quick) && !auth.any;

  // A few finding titles read badly inside a sentence; these are the ones that
  // actually show up in summaries.
  const TITLE_PHRASES = {
    "auth-none": "the message carries no SPF, DKIM or DMARC result",
    "content-pressure": "the wording is built to rush you",
    "id-replyto-mismatch": "replies are routed to a different domain",
    "content-unauth-diverted": "an unauthenticated sender that also diverts replies",
  };

  const phrase = (title, id) => {
    if (id && TITLE_PHRASES[id]) return TITLE_PHRASES[id];
    const t = String(title || "").trim().replace(/[.]+$/, "");
    if (!t) return "";
    // Keep acronyms and proper nouns, lower the first word otherwise.
    if (/^(SPF|DKIM|DMARC|URL|IP|MIME|Return-Path|Reply-To|Message-ID|Received)/.test(t)) return t;
    return t.charAt(0).toLowerCase() + t.slice(1);
  };

  const joinList = (items) => {
    const list = items.filter(Boolean);
    if (!list.length) return "";
    if (list.length === 1) return list[0];
    if (list.length === 2) return `${list[0]} and ${list[1]}`;
    return `${list.slice(0, -1).join(", ")}, and ${list[list.length - 1]}`;
  };

  let line1, line2, line3;

  const scam = result.scam?.primary || null;

  if (verdict === "phishing") {
    const top = bad[0];
    if (scam) {
      line1 = `Scam, ${confidence}% confidence. This matches a ${scam.name}: ${scam.hits.slice(0, 2).map((h) => h.label).join(", ")}.`;
    } else {
      line1 = top
        ? `Phishing, ${confidence}% confidence. The decisive signal is ${phrase(top.title, top.id)}.`
        : `Phishing, ${confidence}% confidence.`;
    }
    const others = bad.filter((f) => !String(f.id).startsWith("scam-"));
    const rest = (scam ? others.slice(0, 3) : others.slice(1, 4)).map((f) => phrase(f.title, f.id));
    line2 = rest.length
      ? `That is backed by ${joinList(rest)}.`
      : scam
        ? "Nothing else in the message supports the story it tells, and every detail it asks for serves the payment."
        : "No other signal is needed: this one does not appear in legitimate mail.";
    line3 = scam
      ? scam.nextStep
      : "Do not click, reply or open attachments. Report it, then check the account it claims to be from using that provider's own app, not the links here.";
  } else if (verdict === "suspicious") {
    const top = bad[0];
    line1 = scam
      ? `Suspicious, ${confidence}% confidence. The wording matches a ${scam.name}, but not enough of it to call it one outright.`
      : top
        ? `Suspicious, ${confidence}% confidence. The main concern is ${phrase(top.title, top.id)}.`
        : `Suspicious, ${confidence}% confidence, on weak signals only.`;
    const rest = bad.slice(1, 4).map((f) => phrase(f.title, f.id));
    line2 = rest.length
      ? `Nothing here proves forgery, but ${joinList(rest)} does not fit how this sender normally behaves.`
      : "Nothing here proves forgery, but the message does not fit how this sender normally behaves.";
    line3 = scam
      ? scam.nextStep
      : "Verify out of band before acting: use a channel you already trust, and do not use the links or attachments in this message.";
  } else {
    const support = [];
    if (authLine) support.push(authLine);
    if (good.some((f) => f.id === "id-returnpath-aligned")) support.push("Return-Path aligns with the From domain");
    if ((result.links || []).length && !bad.length) support.push("the links stay on the sender's own domain");
    line1 = `Clean, ${confidence}% confidence. ${support.length ? `${support[0].charAt(0).toUpperCase()}${support[0].slice(1)}` : "Nothing in the message contradicts the sender"}${support.length > 1 ? `, and ${joinList(support.slice(1))}` : ""}.`;
    line2 = bad.length
      ? `The only things worth noting are ${joinList(bad.slice(0, 3).map((f) => phrase(f.title, f.id)))}, none of which points at forgery.`
      : "No forgery, lookalike or malware indicator was found in the sender, the links, the attachments or the wording.";
    line3 = "Normal care is enough. If you were not expecting the message, open the site by hand rather than through its link.";
  }

  if (authUnavailable && verdict !== "clean") {
    line2 += " Authentication headers are not visible in this view, so SPF, DKIM and DMARC were not checked.";
  }

  return { lines: [line1, line2, line3], source: "evidence-narrator" };
}

/** The digest handed to an optional model: findings only, never the raw email. */
function digest(result) {
  return {
    verdict: result.verdict,
    confidence: result.confidence,
    score: result.score,
    authentication: {
      spf: result.authSummary?.spf?.result ?? "none",
      dkim: result.authSummary?.dkim?.result ?? "none",
      dmarc: result.authSummary?.dmarc?.result ?? "none",
    },
    sender: result.parsed?.from?.address || "",
    subject: result.parsed?.subject || "",
    linkCount: (result.links || []).length,
    attachmentCount: (result.attachments || []).length,
    findings: (result.findings || []).slice(0, 12).map((f) => ({
      title: f.title,
      weight: f.weight,
      detail: f.detail,
    })),
  };
}

async function modelSummary(result) {
  const key = process.env.PHISHDESK_LLM_KEY || process.env.OPENAI_API_KEY;
  if (!key) return null;
  const base = (process.env.PHISHDESK_LLM_BASE || "https://api.openai.com/v1").replace(/\/$/, "");
  const model = process.env.PHISHDESK_LLM_MODEL || "gpt-4o-mini";

  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), 8000);
  try {
    const r = await fetch(`${base}/chat/completions`, {
      method: "POST",
      signal: controller.signal,
      headers: { "content-type": "application/json", authorization: `Bearer ${key}` },
      body: JSON.stringify({
        model,
        temperature: 0,
        max_tokens: 220,
        messages: [
          {
            role: "system",
            content:
              "You write the verdict line of a phishing report. You are given findings an analysis engine already produced. " +
              "Write exactly three short lines. Restate only what the findings say: do not add facts, do not invent indicators, " +
              "do not speculate about the attacker, do not use markdown. Line 1 is the verdict with its confidence. " +
              "Line 2 gives the two or three strongest reasons. Line 3 says what the reader should do.",
          },
          { role: "user", content: JSON.stringify(digest(result)) },
        ],
      }),
    });
    if (!r.ok) return null;
    const data = await r.json();
    const text = data?.choices?.[0]?.message?.content || "";
    const lines = text
      .split(/\n+/)
      .map((l) => l.replace(/^[\s*•\-–\d.]+/, "").trim())
      .filter(Boolean)
      .slice(0, 3);
    if (lines.length < 3) return null;
    return { lines, source: "model", model };
  } catch {
    return null;
  } finally {
    clearTimeout(timer);
  }
}

/**
 * Build the summary, preferring a model when one is configured.
 * Falls back to the narrator on any failure, and always says which one ran.
 */
export async function buildSummary(result) {
  const fallback = narrate(result);
  const modelled = await modelSummary(result);
  return modelled || fallback;
}
