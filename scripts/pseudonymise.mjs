#!/usr/bin/env node
// Pseudonymise personal data before it reaches a model.
// Same value -> same token (the agent can still group and join),
// but without the key a token cannot be reversed or guessed.
import { createHmac, randomBytes } from "node:crypto";
import { chmodSync, existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
export const KEY_PATH = join(ROOT, ".keys", "redaction.key");

/** One key per developer, created on first use, never committed, guarded by env-guard. */
export function loadKey(path = KEY_PATH) {
  if (!existsSync(path)) {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    writeFileSync(path, randomBytes(32).toString("hex"), { mode: 0o600, flag: "wx" });
  }
  chmodSync(path, 0o600);
  const key = readFileSync(path, "utf8").trim();
  if (key.length < 32) throw new Error("redaction key is too short");
  return key;
}

export const pseudonymise = (key, kind, value) =>
  `${kind}#${createHmac("sha256", key).update(String(value).trim().toLowerCase()).digest("hex").slice(0, 10)}`;

const PERSONAL_FIELDS = { userId: "user", customerId: "user", email: "email", ip: "ip", phone: "phone", name: "name", bookingRef: "booking" };
const SECRET_FIELD = /(password|secret|token|authorization|cookie|apikey|api_key)$/i;
const PATTERNS = [
  { kind: "email", regex: /[\w.+-]+@[\w-]+(?:\.[\w-]+)+/g },
  { kind: "ip", regex: /\b(?:\d{1,3}\.){3}\d{1,3}\b/g },
];
const REMOVED = [
  { label: "[REDACTED:TOKEN]", regex: /\bBearer\s+[\w.~+/-]+=*/g },
  { label: "[REDACTED:JWT]", regex: /\beyJ[\w-]+\.[\w-]+\.[\w-]+/g },
];

function luhnValid(digits) {
  let sum = 0;
  [...digits].reverse().forEach((digit, index) => {
    let value = Number(digit);
    if (index % 2 === 1) value = value * 2 > 9 ? value * 2 - 9 : value * 2;
    sum += value;
  });
  return sum % 10 === 0;
}

function redactText(key, text) {
  let output = text;
  for (const { label, regex } of REMOVED) output = output.replace(regex, label);
  output = output.replace(/\b(?:\d[ -]?){13,19}\b/g, (match) => (luhnValid(match.replace(/\D/g, "")) ? "[REDACTED:CARD]" : match));
  for (const { kind, regex } of PATTERNS) output = output.replace(regex, (match) => pseudonymise(key, kind, match));
  return output;
}

export function redact(key, value, field = "") {
  if (Array.isArray(value)) return value.map((item) => redact(key, item, field));
  if (value && typeof value === "object") return Object.fromEntries(Object.entries(value).map(([name, inner]) => [name, redact(key, inner, name)]));
  if (SECRET_FIELD.test(field)) return "[REDACTED:SECRET]";
  if (PERSONAL_FIELDS[field] && value !== null && value !== "") return pseudonymise(key, PERSONAL_FIELDS[field], value);
  return typeof value === "string" ? redactText(key, value) : value;
}

const format = (value) => (Array.isArray(value) ? `[\n${value.map((item) => `  ${JSON.stringify(item)}`).join(",\n")}\n]` : JSON.stringify(value, null, 2));

/** Fail closed: if anything goes wrong, nothing from the original is returned. */
export function redactOrWithhold(rawJson, key = loadKey()) {
  try {
    return format(redact(key, JSON.parse(rawJson)));
  } catch (error) {
    return JSON.stringify({ withheld: true, reason: `redaction failed (${error.name}); nothing from the original response was returned` }, null, 2);
  }
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [mode, ...rest] = process.argv.slice(2);
  if (mode === "redact") console.log(redactOrWithhold(readFileSync(rest[0], "utf8")));
  else if (mode === "hash") console.log(pseudonymise(loadKey(), rest[0], rest[1]));
  else console.error("usage: pseudonymise.mjs redact <file.json> | hash <kind> <value>");
}
