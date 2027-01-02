// lib/http.js
// Transport-level concerns for the API: request ids, structured logs, security
// headers, a token-bucket rate limiter, consistent error bodies and a single
// error handler. Nothing here knows about phishing; it is the plumbing every
// endpoint shares.

import crypto from "node:crypto";

// ---- structured logging ----
// One JSON object per line, which is what every log shipper expects. Levels are
// filtered by config.logLevel so production can stay quiet.

const LEVELS = { debug: 10, info: 20, warn: 30, error: 40 };

export function createLogger(level = "info") {
  const min = LEVELS[String(level).toLowerCase()] ?? LEVELS.info;
  const emit = (lvl, msg, fields = {}) => {
    if (LEVELS[lvl] < min) return;
    const line = { ts: new Date().toISOString(), level: lvl, msg, ...fields };
    const out = lvl === "error" || lvl === "warn" ? process.stderr : process.stdout;
    out.write(JSON.stringify(line) + "\n");
  };
  return {
    debug: (m, f) => emit("debug", m, f),
    info: (m, f) => emit("info", m, f),
    warn: (m, f) => emit("warn", m, f),
    error: (m, f) => emit("error", m, f),
  };
}

// ---- errors ----
export class HttpError extends Error {
  constructor(status, code, message, details) {
    super(message);
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

export const badRequest = (message, details) => new HttpError(400, "bad_request", message, details);
export const notFound = (message = "Not found") => new HttpError(404, "not_found", message);
export const unauthorized = (message) => new HttpError(401, "unauthorized", message);
export const tooLarge = (message) => new HttpError(413, "payload_too_large", message);
export const rateLimited = (retryAfterSeconds) =>
  new HttpError(429, "rate_limited", "Too many requests. Slow down and try again shortly.", { retryAfterSeconds });

// ---- middleware ----

/**
 * Express 4 does not catch a rejected promise from an async handler, and an
 * unhandled rejection takes the process down. Every async route goes through
 * this so a throw becomes a normal error response.
 */
export function asyncHandler(fn) {
  return (req, res, next) => Promise.resolve(fn(req, res, next)).catch(next);
}
export function requestContext(logger) {
  return (req, res, next) => {
    const id = req.get("x-request-id") || crypto.randomUUID();
    req.id = id;
    res.setHeader("x-request-id", id);
    const started = process.hrtime.bigint();
    res.on("finish", () => {
      const ms = Number(process.hrtime.bigint() - started) / 1e6;
      logger.info("request", {
        id,
        method: req.method,
        path: req.path,
        status: res.statusCode,
        ms: Math.round(ms * 10) / 10,
        ip: req.ip,
      });
    });
    next();
  };
}

export function securityHeaders({ isProduction }) {
  return (_req, res, next) => {
    res.setHeader("x-content-type-options", "nosniff");
    res.setHeader("x-frame-options", "SAMEORIGIN");
    res.setHeader("referrer-policy", "no-referrer");
    res.setHeader("permissions-policy", "geolocation=(), microphone=(), camera=()");
    res.setHeader("cross-origin-opener-policy", "same-origin");
    // The SPA needs inline styles for a few dynamic values and fetches only its
    // own origin; fonts come from Google. Keep this list minimal.
    res.setHeader(
      "content-security-policy",
      [
        "default-src 'self'",
        "img-src 'self' data: blob:",
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com",
        "font-src 'self' https://fonts.gstatic.com",
        // wasm-unsafe-eval lets the on-device text reader run; it does not allow
        // script eval.
        "script-src 'self' 'wasm-unsafe-eval'",
        "worker-src 'self'",
        "connect-src 'self'",
        "frame-ancestors 'self'",
        "base-uri 'self'",
        "form-action 'self'",
      ].join("; ")
    );
    if (isProduction) {
      res.setHeader("strict-transport-security", "max-age=31536000; includeSubDomains");
    }
    next();
  };
}

/**
 * Token bucket per client key. In-memory on purpose: one process, no shared
 * store, and a restart clearing the buckets is acceptable. Behind a load
 * balancer this needs a shared store instead, which is noted in the README.
 */
export function rateLimit({ perMinute, burst }) {
  const refillPerMs = perMinute / 60000;
  const buckets = new Map();
  const MAX_KEYS = 10000;

  return (req, res, next) => {
    const key = req.ip || req.socket?.remoteAddress || "unknown";
    const now = Date.now();
    let b = buckets.get(key);
    if (!b) {
      if (buckets.size >= MAX_KEYS) buckets.clear(); // crude bound on memory
      b = { tokens: burst, last: now };
      buckets.set(key, b);
    }
    b.tokens = Math.min(burst, b.tokens + (now - b.last) * refillPerMs);
    b.last = now;
    if (b.tokens < 1) {
      const retry = Math.ceil((1 - b.tokens) / refillPerMs / 1000);
      res.setHeader("retry-after", String(retry));
      return next(rateLimited(retry));
    }
    b.tokens -= 1;
    res.setHeader("x-ratelimit-limit", String(perMinute));
    next();
  };
}

/** True when the request carries the configured bearer token. */
export function hasToken(req, token) {
  if (!token) return false;
  const given = (req.get("authorization") || "").replace(/^Bearer\s+/i, "");
  const a = crypto.createHash("sha256").update(given).digest();
  const b = crypto.createHash("sha256").update(token).digest();
  return crypto.timingSafeEqual(a, b);
}

/** JSON 404 for unknown API paths, so clients never get the SPA shell. */
export function apiNotFound() {
  return (req, _res, next) => next(notFound(`No API route for ${req.method} ${req.path}`));
}

/** One place that turns an error into the same body shape every time. */
export function errorHandler(logger) {
  // eslint-disable-next-line no-unused-vars
  return (err, req, res, _next) => {
    const status = err instanceof HttpError ? err.status : err.status || 500;
    const code = err instanceof HttpError ? err.code : status === 413 ? "payload_too_large" : "internal_error";
    if (status >= 500) {
      logger.error("request failed", { id: req.id, path: req.path, error: err.message, stack: err.stack });
    } else {
      logger.warn("request rejected", { id: req.id, path: req.path, code, error: err.message });
    }
    if (res.headersSent) return;
    res.status(status).json({
      error: {
        code,
        message: status >= 500 && !(err instanceof HttpError) ? "Something went wrong on our side." : err.message,
        requestId: req.id,
        ...(err.details ? { details: err.details } : {}),
      },
    });
  };
}
