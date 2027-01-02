// core/history.js
// What the device already knows about this sender.
//
// A single message can look ordinary; the same sender's third message that
// suddenly asks for money cannot. That comparison needs memory, and the only
// place this project is allowed to keep memory is the user's own device — so the
// engine takes a history record as input and returns findings, and the host
// (browser localStorage, extension storage, the Android app) does the storing.
//
// Everything here is pure: same record in, same findings out, no I/O. That keeps
// it testable and keeps the "nothing is uploaded" promise literal — the record
// never leaves the device that built it.
//
// The record is deliberately small and boring, so a user can read it:
//   { v, key, firstSeen, lastSeen, count, domains[], linkDomains[],
//     pressureAvg, sawMoneyRequest, verdicts[] }
// No message bodies, no subjects, no attachment names: nothing that would be
// worth stealing if the store leaked.

export const RECORD_VERSION = 1;

const MAX_DOMAINS = 12;
const MAX_LINK_DOMAINS = 40;
const MAX_VERDICTS = 10;

/** The key a sender is filed under: the bare From address, lowercased. */
export function senderKey(fromAddress) {
  const a = String(fromAddress || "").trim().toLowerCase();
  return a || "";
}

/** A display name specific enough to recognise somebody by. */
function nameKey(name) {
  const n = String(name || "").trim().toLowerCase().replace(/\s+/g, " ");
  return n.length >= 5 && !n.includes("@") ? n : "";
}

/**
 * The record to compare a message with: this address if it has written before,
 * otherwise a known sender using the same display name from another address. The
 * second case is how an impostor shows up, because the address always differs.
 * Returns an empty record for someone new, so "first contact" can be reported.
 */
export function findPrior(store, address, name) {
  const key = senderKey(address);
  if (!key) return null;
  if (store?.[key]) return store[key];
  const wanted = nameKey(name);
  const twin = wanted && Object.values(store || {}).find((r) => r?.count && nameKey(r.name) === wanted);
  return twin || newRecord(key);
}

/** An empty record for a sender seen for the first time. */
export function newRecord(key, now = Date.now()) {
  return {
    v: RECORD_VERSION,
    key,
    firstSeen: now,
    lastSeen: now,
    count: 0,
    domains: [],
    linkDomains: [],
    pressureAvg: 0,
    sawMoneyRequest: false,
    verdicts: [],
  };
}

function pushCapped(list, value, cap) {
  if (!value) return list;
  const next = list.includes(value) ? list : [...list, value];
  return next.slice(-cap);
}

/**
 * Fold one analysis into a sender's record.
 *
 * @param {object|null} record previous record (or null)
 * @param {object} obs { fromAddress, fromDomain, linkDomains, pressureCount, moneyRequest, verdict }
 * @param {number} now epoch ms
 */
export function updateRecord(record, obs, now = Date.now()) {
  const key = senderKey(obs.fromAddress);
  const r = record && record.key === key ? { ...record } : newRecord(key, now);
  const count = (r.count || 0) + 1;
  const pressure = Number(obs.pressureCount || 0);
  const pressureAvg = ((r.pressureAvg || 0) * (count - 1) + pressure) / count;

  return {
    v: RECORD_VERSION,
    key,
    name: String(obs.fromName || r.name || "").slice(0, 80),
    firstSeen: r.firstSeen || now,
    lastSeen: now,
    count,
    domains: pushCapped(r.domains || [], String(obs.fromDomain || "").toLowerCase(), MAX_DOMAINS),
    linkDomains: (obs.linkDomains || []).reduce(
      (acc, d) => pushCapped(acc, String(d || "").toLowerCase(), MAX_LINK_DOMAINS),
      r.linkDomains || []
    ),
    pressureAvg: Math.round(pressureAvg * 100) / 100,
    sawMoneyRequest: Boolean(r.sawMoneyRequest || obs.moneyRequest),
    verdicts: [...(r.verdicts || []), obs.verdict || ""].filter(Boolean).slice(-MAX_VERDICTS),
  };
}

/**
 * Compare a message against what the device remembers about its sender.
 *
 * Only called when a record exists. Each hit names the comparison it made, so a
 * reader can see that "first contact" is a fact about their own mailbox, not a
 * judgement about the sender.
 *
 * @param {object} record previous record
 * @param {object} obs { fromAddress, fromDomain, linkDomains, pressureCount, moneyRequest }
 */
export function evaluateHistory(record, obs) {
  const hits = [];
  if (!record || !record.count) {
    return {
      hits: [
        {
          key: "firstContact",
          category: "history",
          title: "First message from this sender on this device",
          detail:
            "This address has not written to this device before. Most first messages are ordinary — a new sender is normal — so this is context, not an accusation. It matters when the message also asks for money, a password or a decision.",
          evidence: { kind: "text", ref: "local history", text: `no earlier message from ${senderKey(obs.fromAddress)}` },
        },
      ],
      isFirst: true,
    };
  }

  const known = (record.domains || []).filter(Boolean);
  const domain = String(obs.fromDomain || "").toLowerCase();
  if (record.key !== senderKey(obs.fromAddress) && known.length && domain && !known.includes(domain)) {
    hits.push({
      key: "senderDomainChanged",
      category: "history",
      title: `Same name as a sender you know, different address (${domain})`,
      detail: `"${record.name}" has written to this device before from ${record.key}. This message uses the same name but comes from ${senderKey(obs.fromAddress)}. People do change address, and impostors copy names, so confirm it on a channel you already use.`,
      evidence: {
        kind: "text",
        ref: "local history",
        text: `known: ${record.key}\nthis message: ${senderKey(obs.fromAddress)}`,
      },
    });
    return { hits, isFirst: false }; // the rest compares habits of the same address
  }

  // A tone shift: the sender was calm before and is rushing the reader now, or
  // has started asking for money after never having done so.
  const pressure = Number(obs.pressureCount || 0);
  const baseline = Number(record.pressureAvg || 0);
  if (pressure >= 3 && pressure >= baseline + 2) {
    hits.push({
      key: "toneShift",
      category: "history",
      title: "Sudden change of tone from a sender you know",
      detail: `Earlier messages from this address carried about ${baseline.toFixed(1)} pressure cue${baseline === 1 ? "" : "s"} on average; this one carries ${pressure}. A sender whose register changes that sharply is often a compromised mailbox being used by someone else.`,
      evidence: { kind: "text", ref: "local history", text: `baseline ${baseline} → now ${pressure} pressure cues` },
    });
  }
  if (obs.moneyRequest && !record.sawMoneyRequest) {
    hits.push({
      key: "firstMoneyRequest",
      category: "history",
      title: "First money request from this sender",
      detail: `This address has written ${record.count} time${record.count === 1 ? "" : "s"} before without asking for a payment; this message does. A first payment request on a known thread is the point where invoice fraud lands, and it is worth confirming on a channel you already trust.`,
      evidence: { kind: "text", ref: "local history", text: `no earlier payment request from ${senderKey(obs.fromAddress)}` },
    });
  }

  const knownLinks = record.linkDomains || [];
  const fresh = (obs.linkDomains || []).filter((d) => d && !knownLinks.includes(d));
  if (knownLinks.length >= 3 && fresh.length && record.count >= 2) {
    hits.push({
      key: "newLinkDomain",
      category: "history",
      title: `Link to a domain this sender has never used (${fresh[0]})`,
      detail: `Earlier messages from this address linked to ${knownLinks.slice(0, 3).join(", ")}; this one links to ${fresh.slice(0, 3).join(", ")}. A known sender suddenly pointing at a new domain is the usual shape of a hijacked account or a spoofed display name.`,
      evidence: { kind: "url", ref: fresh[0], text: `new for this sender: ${fresh.slice(0, 3).join(", ")}` },
    });
  }

  return { hits, isFirst: false };
}
