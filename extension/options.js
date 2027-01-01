// options.js — settings page for the PhishDesk extension.
// One setting (the endpoint) plus a connection test, so a self-hosted PhishDesk
// can be used without editing the manifest by hand.

const DEFAULT_ENDPOINT = "https://phishdesk-forensics.embarko.app";

const input = document.getElementById("endpoint");
const status = document.getElementById("status");

function say(message, kind = "") {
  status.textContent = message;
  status.className = "status" + (kind ? " " + kind : "");
}

function normalise(value) {
  return String(value || "").trim().replace(/\/+$/, "");
}

async function load() {
  const { phishdeskEndpoint } = await chrome.storage.sync.get({ phishdeskEndpoint: DEFAULT_ENDPOINT });
  input.value = phishdeskEndpoint || DEFAULT_ENDPOINT;
}

/**
 * Chrome only lets the worker call a host the extension has permission for. The
 * default endpoint is declared in the manifest; anything else is requested here,
 * at the moment the user chooses it, rather than asking for every site up front.
 */
async function ensurePermission(base) {
  try {
    const origin = new URL(base).origin + "/*";
    const has = await chrome.permissions.contains({ origins: [origin] });
    if (has) return true;
    return await chrome.permissions.request({ origins: [origin] });
  } catch {
    return false;
  }
}

async function save({ quiet = false } = {}) {
  const base = normalise(input.value) || DEFAULT_ENDPOINT;
  let parsed;
  try {
    parsed = new URL(base);
  } catch {
    say("That is not a valid URL.", "err");
    return false;
  }
  if (!/^https?:$/.test(parsed.protocol)) {
    say("Use an http or https address.", "err");
    return false;
  }

  const granted = await ensurePermission(base);
  if (!granted) {
    say("Chrome did not grant access to that host, so the banner cannot call it.", "err");
    return false;
  }

  await chrome.storage.sync.set({ phishdeskEndpoint: base });
  input.value = base;
  if (!quiet) say("Saved. Reload a Gmail or Outlook tab to use it.", "ok");
  return true;
}

async function test() {
  const base = normalise(input.value) || DEFAULT_ENDPOINT;
  say("Testing…");
  try {
    const res = await fetch(`${base}/api/health`, { headers: { accept: "application/json" } });
    if (!res.ok) return say(`PhishDesk answered ${res.status}.`, "err");
    const data = await res.json();
    if (!data.ok) return say("Reached the server, but it does not look like PhishDesk.", "err");
    say(`Connected. Server time ${new Date(data.time).toLocaleString()}.`, "ok");
  } catch (e) {
    say(`Could not reach ${base} (${e.message}).`, "err");
  }
}

document.getElementById("save").addEventListener("click", () => save());
document.getElementById("test").addEventListener("click", test);
document.getElementById("reset").addEventListener("click", async () => {
  input.value = DEFAULT_ENDPOINT;
  await save({ quiet: true });
  say("Back to the default endpoint.", "ok");
});

load();
