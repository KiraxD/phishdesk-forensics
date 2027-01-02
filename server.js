// server.js — local entry point: build the app, seed, listen, shut down cleanly.
//
// The app itself lives in lib/app.js so a serverless platform can import the
// same instance without a second copy of the routes (see api/index.js).

import { createApp } from "./lib/app.js";
import { config } from "./lib/config.js";
import { createLogger } from "./lib/http.js";
import { analyze } from "./core/analyzer.js";
import { getSample } from "./core/samples.js";
import { saveReport, listReports, newId } from "./lib/store.js";
import { narrate } from "./core/summary.js";

const log = createLogger(config.logLevel);
const app = createApp();

// ---------------------------------------------------------------------------
// Boot
// ---------------------------------------------------------------------------
// Seed history with one of each sample on first boot (empty store only), so the
// History screen shows the range of verdicts. Idempotent: only when empty.
function seedHistoryIfEmpty() {
  if (!config.apiToken) return; // nothing is stored without an owner
  try {
    if (listReports(1).length > 0) return;
    for (const key of ["clean", "suspicious", "phish"]) {
      const s = getSample(key);
      if (!s) continue;
      const result = analyze(s.raw, {});
      result.summary = narrate(result);
      saveReport({
        id: newId(),
        createdAt: new Date().toISOString(),
        label: `sample: ${s.name}`,
        seeded: true,
        enriched: false,
        result,
      });
    }
    log.info("seeded history with sample analyses");
  } catch (e) {
    log.warn("history seed skipped", { error: e.message });
  }
}
seedHistoryIfEmpty();

const server = app.listen(config.port, config.host, () => {
  log.info("listening", { port: config.port, host: config.host, env: config.nodeEnv, dataDir: config.dataDir });
});

function shutdown(signal) {
  log.info("shutting down", { signal });
  server.close(() => process.exit(0));
  setTimeout(() => process.exit(1), 10_000).unref();
}
process.on("SIGTERM", () => shutdown("SIGTERM"));
process.on("SIGINT", () => shutdown("SIGINT"));
