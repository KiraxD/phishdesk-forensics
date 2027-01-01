// lib/validate.js
// Small, explicit input validators. Every API field goes through one of these,
// so a wrong type or an oversized string is a 400 with the field named, not a
// stack trace.

import { badRequest, tooLarge } from "./http.js";

export function asObject(value, name = "body") {
  if (value == null || typeof value !== "object" || Array.isArray(value)) {
    throw badRequest(`${name} must be a JSON object.`);
  }
  return value;
}

export function asString(value, { name, max = 500, required = false, trim = true } = {}) {
  if (value == null || value === "") {
    if (required) throw badRequest(`${name} is required.`);
    return "";
  }
  if (typeof value !== "string") throw badRequest(`${name} must be a string.`);
  if (value.length > max) throw tooLarge(`${name} is too long (max ${max} characters).`);
  return trim ? value.trim() : value;
}

export function asBoolean(value, { name } = {}) {
  if (value == null) return undefined;
  if (typeof value === "boolean") return value;
  if (value === "true" || value === "1") return true;
  if (value === "false" || value === "0") return false;
  throw badRequest(`${name} must be true or false.`);
}

export function asInt(value, { name, min = 0, max = 1000, fallback } = {}) {
  if (value == null || value === "") return fallback;
  const n = Number(value);
  if (!Number.isInteger(n) || n < min || n > max) {
    throw badRequest(`${name} must be an integer between ${min} and ${max}.`);
  }
  return n;
}

/** Report ids are 8-char base64url from crypto.randomBytes(6). */
export function asReportId(value) {
  const id = String(value || "");
  if (!/^[A-Za-z0-9_-]{6,32}$/.test(id)) throw badRequest("Invalid report id.");
  return id;
}
