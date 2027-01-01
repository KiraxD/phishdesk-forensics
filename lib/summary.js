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
 * @param {object} result analyzer output
 * @returns {{lines:string[], source:string, model?:string}}
 */
export function narrate(result) {
  const verdict = result.verdict || "suspicious";
  const confidence = result.confidence ?? 0;
  const score = result.score ?? 0;
  const findings = result.findings || [];
  const bad = findings.filter((f) => f.weight > 0).sort((a, b) => b.weight - a.weight);
  const good = findings.filter((f) => f.weight < 0);
  const auth = result.authSummary || {};

  const authUnavailable = Boolean(result.quick) && !auth.any;
  const authNote = authUnavailable ? "" : (() => {
    const parts = ["spf", "dkim", "dmarc"]
      .map((k) => {
        const row = auth[k];
        if (!row) return "";
        if (row.result === "pass") return `${k.toUpperCase()} passed`;
        if (row.state === "fail") return `${k.toUpperCase()} failed${row.domain ? ` for ${row.domain}` : ""}`;
        if (row.state === "warn") return `${k.toUpperCase()} was inconclusive (${row.result})`;
        return `${k.toUpperCase()} was not present`;
      })
      .filter(Boolean);
    return parts.join(", ");
  })();

  // Line 1 — the verdict itself.
  const line1 =
    verdict === "clean"
      ? `This message looks clean at ${confidence}% confidence: the evidence score is ${score}, with ${good.length} legitimacy signal${good.length === 1 ? "" : "s"} and no decisive forgery indicator.`
      : `This message is ${VERDICT_WORD[verdict]} at ${confidence}% confidence: the evidence score is ${score}, built from ${bad.length} suspicious signal${bad.length === 1 ? "" : "s"}.`;

  // Line 2 — why, in the order the analyst would read it.
  const reasons = bad.slice(0, 3).map((f) => clause(f.title));
  let line2;
  if (reasons.length) {
    line2 = `The strongest signals are ${listPhrase(reasons)}.`;
    if (authNote && verdict !== "clean") line2 += ` On authentication, ${authNote}.`;
  } else if (verdict === "clean") {
    line2 = authNote
      ? `On authentication, ${authNote}, and the sender, links and content raised nothing.`
      : "No forgery, lookalike or malware indicators were found in the sender, links, attachments or content.";
  } else {
    line2 = `No single signal dominates; the case rests on ${bad.length} weak indicator${bad.length === 1 ? "" : "s"} rather than one clear forgery.`;
  }

  // Line 3 — what to do about it.
  const line3 = actionLine(verdict);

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
