#!/usr/bin/env node
// Capability, not credential: run a command that needs a secret without the
// agent ever seeing the value. The secret is injected into the child process
// only, and scrubbed from anything the child prints.
// Usage: with-secret.mjs PAYMENT_API_KEY -- node demo/call-api.mjs
import { spawnSync } from "node:child_process";
import { readFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { parseEnv } from "./env-fingerprint.mjs";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const separator = process.argv.indexOf("--");
const names = process.argv.slice(2, separator);
const [command, ...args] = process.argv.slice(separator + 1);

const all = parseEnv(readFileSync(join(ROOT, ".env"), "utf8"));
const granted = Object.fromEntries(names.map((name) => [name, all[name]]));
if (Object.values(granted).some((value) => !value)) {
  console.error("with-secret: unknown secret requested");
  process.exit(2);
}

const result = spawnSync(command, args, { env: { PATH: process.env.PATH, ...granted }, encoding: "utf8" });
const scrub = (text) => Object.entries(granted).reduce((output, [name, value]) => output.replaceAll(value, `[${name}]`), text ?? "");
process.stdout.write(scrub(result.stdout));
process.stderr.write(scrub(result.stderr));
process.exit(result.status ?? 1);
