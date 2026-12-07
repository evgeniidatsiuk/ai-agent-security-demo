#!/usr/bin/env node
// A tiny agent gateway: default-deny tool allowlist, risk tiers, and a
// hash-chained audit log. This is the idea behind an MCP proxy or a control
// plane such as Preloop, small enough to read in one sitting.
import { createHash } from "node:crypto";
import { appendFileSync, existsSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { loadKey, redact } from "../scripts/pseudonymise.mjs";

const HERE = dirname(fileURLToPath(import.meta.url));
export const POLICY = JSON.parse(readFileSync(join(HERE, "policy.json"), "utf8"));
export const AUDIT_PATH = join(HERE, "..", "audit.log");

/** First matching rule wins. A tool that is not listed does not exist for the agent. */
export function decide(tool, args = {}, policy = POLICY) {
  const rules = policy.tools[tool];
  if (!rules) return { verdict: policy.default, rule: "default: tool is not on the allowlist" };
  for (const [index, rule] of rules.entries()) {
    const value = rule.when ? args[rule.when.field] : undefined;
    if (rule.when && !(typeof value === "number" && value <= rule.when.max)) continue;
    const condition = rule.when ? `${rule.when.field} <= ${rule.when.max}` : "always";
    return { verdict: rule.verdict, approver: rule.approver, rule: `${tool}#${index + 1} (${condition})` };
  }
  return { verdict: policy.default, rule: "default: no rule matched" };
}

const hashOf = (previous, body) => createHash("sha256").update(previous + JSON.stringify(body)).digest("hex");

function readLog(path) {
  return existsSync(path) ? readFileSync(path, "utf8").split("\n").filter(Boolean).map((line) => JSON.parse(line)) : [];
}

/** Every decision is recorded. Each entry commits to the one before it. */
export function record(entry, path = AUDIT_PATH) {
  const previous = readLog(path).at(-1)?.hash ?? "genesis";
  const body = { at: new Date().toISOString(), ...entry, args: redact(loadKey(), entry.args ?? {}) };
  appendFileSync(path, `${JSON.stringify({ ...body, previous, hash: hashOf(previous, body) })}\n`);
}

export function verify(path = AUDIT_PATH) {
  let previous = "genesis";
  for (const [index, { hash, previous: claimed, ...body }] of readLog(path).entries()) {
    if (claimed !== previous || hashOf(previous, body) !== hash) return { ok: false, brokenAt: index + 1 };
    previous = hash;
  }
  return { ok: true, entries: readLog(path).length };
}

export function call(agent, tool, args, path = AUDIT_PATH) {
  const decision = decide(tool, args);
  record({ agent, tool, args, ...decision }, path);
  return decision;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const [mode, tool, json] = process.argv.slice(2);
  if (mode === "call") console.log(JSON.stringify(call("cli", tool, JSON.parse(json ?? "{}"))));
  else if (mode === "verify") console.log(JSON.stringify(verify()));
  else console.error("usage: gateway.mjs call <tool> '<json args>' | verify");
}
