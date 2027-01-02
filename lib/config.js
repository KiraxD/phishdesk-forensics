// lib/config.js
// One place where the environment is read and validated. Nothing else in the
// codebase touches process.env directly, so a bad value fails at boot with a
// clear message instead of somewhere deep in a request.

const DEFAULTS = {
  PORT: "3000",
  HOST: "0.0.0.0",
  // A serverless platform mounts the code read-only and gives /tmp only, so the
  // report store has to live there instead of beside the code.
  DATA_DIR: process.env.VERCEL ? "/tmp/phishdesk-data" : "./data",
  NODE_ENV: "development",
  LOG_LEVEL: "info",
  RATE_LIMIT_PER_MIN: "60",
  RATE_LIMIT_BURST: "20",
  MAX_EMAIL_BYTES: "2000000",
  MAX_JSON_BYTES: "4194304",
  ENRICH_TIMEOUT_MS: "4000",
  PUBLIC_BASE_URL: "",
  PHISHDESK_API_TOKEN: "",
  // How many proxies in front of the app are trusted to name the client. Vercel
  // is one; a directly exposed server is none, and then X-Forwarded-For is only
  // something the client typed.
  TRUST_PROXY: process.env.VERCEL ? "1" : "0",
  PHISHDESK_LLM_KEY: "",
  PHISHDESK_LLM_BASE: "https://api.openai.com/v1",
  PHISHDESK_LLM_MODEL: "gpt-4o-mini",
};

function num(raw, fallback, { min = 0, max = Number.MAX_SAFE_INTEGER, name = "" } = {}) {
  const n = Number(raw);
  if (!Number.isFinite(n) || n < min || n > max) {
    throw new Error(`Invalid ${name || "number"}: ${JSON.stringify(raw)} (expected ${min}..${max})`);
  }
  return n;
}

export function loadConfig(env = process.env) {
  const get = (k) => (env[k] == null || env[k] === "" ? DEFAULTS[k] : env[k]);
  const nodeEnv = String(get("NODE_ENV"));

  return {
    nodeEnv,
    isProduction: nodeEnv === "production",
    port: num(get("PORT"), 3000, { min: 1, max: 65535, name: "PORT" }),
    host: String(get("HOST")),
    dataDir: String(get("DATA_DIR")),
    logLevel: String(get("LOG_LEVEL")),
    rateLimit: {
      perMinute: num(get("RATE_LIMIT_PER_MIN"), 60, { min: 1, max: 100000, name: "RATE_LIMIT_PER_MIN" }),
      burst: num(get("RATE_LIMIT_BURST"), 20, { min: 1, max: 100000, name: "RATE_LIMIT_BURST" }),
    },
    limits: {
      maxEmailBytes: num(get("MAX_EMAIL_BYTES"), 2_000_000, { min: 1024, name: "MAX_EMAIL_BYTES" }),
      maxJsonBytes: num(get("MAX_JSON_BYTES"), 4_194_304, { min: 1024, name: "MAX_JSON_BYTES" }),
    },
    apiToken: String(get("PHISHDESK_API_TOKEN") || ""),
    trustProxy: num(get("TRUST_PROXY"), 0, { min: 0, max: 10, name: "TRUST_PROXY" }),
    enrichTimeoutMs: num(get("ENRICH_TIMEOUT_MS"), 4000, { min: 200, max: 60000, name: "ENRICH_TIMEOUT_MS" }),
    publicBaseUrl: String(get("PUBLIC_BASE_URL") || "").replace(/\/$/, ""),
    llm: {
      enabled: Boolean(env.PHISHDESK_LLM_KEY || env.OPENAI_API_KEY),
      base: String(get("PHISHDESK_LLM_BASE")).replace(/\/$/, ""),
      model: String(get("PHISHDESK_LLM_MODEL")),
    },
  };
}

export const config = loadConfig();
export { DEFAULTS };
