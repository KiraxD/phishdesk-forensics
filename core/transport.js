// core/transport.js
// What the Received chain says about how the message actually travelled.
//
// Every Received header is a stamp written by a machine that handled the mail,
// in the order it was handled. Read as a sequence, they answer questions a
// single header cannot: how many machines touched this, how long did it take,
// did time run backwards, did it pass through a relay that looks internal, and
// was the last hop a rented server or a consumer line.
//
// All of it is static analysis of headers already in the message. Nothing is
// looked up and nothing is contacted.

import { classifyIp, looksInternalRelay } from "./netrep.js";

function headerEvidence(header, note) {
  if (!header) return null;
  return {
    kind: "header",
    header: header.rawName || header.name,
    line: header.line,
    endLine: header.endLine,
    text: header.rawLines.map((l) => l.text).join("\n"),
    lines: header.rawLines.map((l) => l.n),
    note: note || "",
  };
}

/** Parse the trailing date of a Received header. Returns ms or null. */
export function receivedTime(value) {
  const m = String(value || "").match(/;\s*([^;]+)$/);
  const raw = (m ? m[1] : String(value || "")).trim();
  if (!raw) return null;
  // "Tue, 16 Dec 2026 02:14:55 -0800 (PST)" — drop the trailing comment.
  const cleaned = raw.replace(/\s*\([^)]*\)\s*$/, "");
  const t = Date.parse(cleaned);
  return Number.isFinite(t) ? t : null;
}

/** Parse a Date header value to ms, or null. */
export function headerTime(value) {
  if (!value) return null;
  const t = Date.parse(String(value).replace(/\s*\([^)]*\)\s*$/, "").trim());
  return Number.isFinite(t) ? t : null;
}

const GAP_MS = 45 * 60 * 1000;        // a hop that sat for 45+ minutes
const INVERSION_MS = 2 * 60 * 1000;   // later hop stamped earlier than the previous
const DATE_SKEW_MS = 24 * 60 * 60 * 1000;

function minutes(ms) {
  const m = Math.round(ms / 60000);
  if (m < 120) return `${m} minutes`;
  const h = Math.round(m / 60);
  if (h < 48) return `${h} hours`;
  return `${Math.round(h / 24)} days`;
}

/**
 * Analyse the transport path.
 *
 * @param {object} parsed result of parseEmail()
 * @returns {{hits:Array, summary:object}} hits carry a `key` the analyzer maps
 *          to a weight; summary is shown in the report's transport section.
 */
export function analyzeTransport(parsed) {
  const hops = parsed.received || [];
  const hits = [];

  const times = hops.map((h) => receivedTime(h.value ?? h.header?.value ?? ""));
  const ips = hops.map((h) => h.ip || "");
  const classes = hops.map((h, i) => classifyIp(ips[i], h.from));

  // --- How many machines handled it -------------------------------------
  // A message that claims to come from a company's mail infrastructure but was
  // handed over exactly once came from a single sender with no relay of its own.
  if (hops.length === 1) {
    hits.push({
      key: "receivedSingleHop",
      category: "transport",
      title: "Only one Received hop",
      detail:
        "The message was handed over in a single hop. A sender with its own mail infrastructure normally shows at least an outbound relay and the receiving server, so a lone hop points at a single scripted sender.",
      evidence: headerEvidence(hops[0].header, "the only hop"),
    });
  }

  // --- Time between hops -------------------------------------------------
  // hops[0] is the most recent stamp, so walk forward in time as the index grows.
  let gapReported = false;
  let inversionReported = false;
  for (let i = 0; i < times.length - 1; i++) {
    const newer = times[i];
    const older = times[i + 1];
    if (newer == null || older == null) continue;
    const delta = newer - older;
    if (delta > GAP_MS && !gapReported) {
      gapReported = true;
      hits.push({
        key: "receivedTimeGap",
        category: "transport",
        title: `Received hops are ${minutes(delta)} apart`,
        detail: `The message sat for about ${minutes(delta)} between two relays (${hops[i + 1].from || "unknown"} and ${hops[i].from || "unknown"}). Long holds are common when a message is queued by a compromised mailbox or a slow open relay, and unusual in direct delivery.`,
        evidence: headerEvidence(hops[i].header, `${minutes(delta)} after the hop below it`),
      });
    }
    if (-delta > INVERSION_MS && !inversionReported) {
      inversionReported = true;
      hits.push({
        key: "receivedDateInversion",
        category: "transport",
        title: "Received timestamps run backwards",
        detail: `A later relay stamped this message ${minutes(-delta)} earlier than the relay before it (${hops[i].from || "unknown"} vs ${hops[i + 1].from || "unknown"}). Clocks drift by seconds, not by ${minutes(-delta)}: the chain was written by something that did not track real handover times.`,
        evidence: headerEvidence(hops[i].header, "stamped earlier than the hop below it"),
      });
    }
  }

  // --- Date header vs the first stamp ------------------------------------
  const dateHeader = headerTime(parsed.date);
  const firstStamp = times[0];
  if (dateHeader != null && firstStamp != null && Math.abs(firstStamp - dateHeader) > DATE_SKEW_MS) {
    const behind = dateHeader - firstStamp;
    hits.push({
      key: "dateHeaderSkew",
      category: "transport",
      title: `Date header is ${minutes(Math.abs(behind))} ${behind > 0 ? "ahead of" : "behind"} the first relay stamp`,
      detail: `The sender's Date header and the receiving server's first Received stamp disagree by about ${minutes(Math.abs(behind))}. A sender whose clock is that far out is usually a scripted or misconfigured sender rather than a real mail system.`,
      evidence: headerEvidence(parsed.dateHeader, `Date: ${parsed.date}`),
    });
  }

  // --- Internal-looking relay -------------------------------------------
  const internal = hops.filter((h) => looksInternalRelay(h.from));
  if (internal.length && hops.length > 1) {
    hits.push({
      key: "internalRelayName",
      category: "transport",
      title: `Relay name looks internal: ${internal[0].from}`,
      detail: `One hop is announced as "${internal[0].from}", which is not a public mail hostname. When a message claiming an external origin passes through a host named like that, it was handed in by something on the sender's own network rather than by the domain it names.`,
      evidence: headerEvidence(internal[0].header, `from ${internal[0].from}`),
    });
  }

  // --- What kind of line delivered it ------------------------------------
  // The last hop (the earliest stamp) is where the message entered the mail
  // stream, so that is the one whose character matters.
  const entryIdx = hops.length - 1;
  const entryClass = entryIdx >= 0 ? classes[entryIdx] : { class: "unknown", reason: "" };
  if (entryClass.class === "hosting") {
    hits.push({
      key: "hostingSendingIp",
      category: "transport",
      title: `Message entered from a hosting address (${ips[entryIdx] || "no IP"})`,
      detail: `The earliest hop came from ${ips[entryIdx] || "an unnamed host"}, ${entryClass.reason}. Rented servers are where most one-shot phishing runs, but every bulk sender uses them too, so this only counts against a message that is not authenticated as the domain it claims.`,
      evidence: headerEvidence(hops[entryIdx]?.header, entryClass.reason),
    });
  } else if (entryClass.class === "residential") {
    hits.push({
      key: "residentialSendingIp",
      category: "transport",
      title: `Message entered from a consumer line (${ips[entryIdx] || "no IP"})`,
      detail: `The earliest hop came from ${ips[entryIdx] || "an unnamed host"}, ${entryClass.reason}. An organisation does not send from a home broadband line, so a message claiming to be one and arriving this way was sent by an individual or a compromised machine.`,
      evidence: headerEvidence(hops[entryIdx]?.header, entryClass.reason),
    });
  }

  const summary = {
    hopCount: hops.length,
    timedHops: times.filter((t) => t != null).length,
    entryIp: ips[entryIdx] || "",
    entryClass: entryClass.class,
    entryReason: entryClass.reason,
    hostingIps: ips.filter((ip, i) => ip && classes[i].class === "hosting"),
    residentialIps: ips.filter((ip, i) => ip && classes[i].class === "residential"),
    spanMinutes:
      times[0] != null && times[times.length - 1] != null
        ? Math.round((times[0] - times[times.length - 1]) / 60000)
        : null,
  };

  return { hits, summary };
}
