#!/usr/bin/env node
// Let an agent reason about configuration without holding any value:
// it sees variable names and a keyed fingerprint of each value.
// Usage: env-fingerprint.mjs .env [.env.staging]
import { readFileSync } from "node:fs";
import { pathToFileURL } from "node:url";
import { loadKey, pseudonymise } from "./pseudonymise.mjs";

export function parseEnv(text) {
  const entries = {};
  for (const line of text.split("\n")) {
    const match = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
    if (match) entries[match[1]] = match[2].replace(/^(['"])(.*)\1$/, "$2");
  }
  return entries;
}

export function fingerprints(text, key) {
  return Object.fromEntries(Object.entries(parseEnv(text)).map(([name, value]) => [name, value === "" ? "(empty)" : pseudonymise(key, "fp", value)]));
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) {
  const key = loadKey();
  const [first, second] = process.argv.slice(2).map((file) => ({ file, values: fingerprints(readFileSync(file, "utf8"), key) }));
  const names = [...new Set([...Object.keys(first.values), ...Object.keys(second?.values ?? {})])].sort();
  const width = Math.max(...names.map((name) => name.length));
  for (const name of names) {
    const left = first.values[name] ?? "(missing)";
    if (!second) {
      console.log(`${name.padEnd(width)}  ${left}`);
      continue;
    }
    const right = second.values[name] ?? "(missing)";
    const verdict = left === right ? "same" : left === "(missing)" || right === "(missing)" ? "MISSING" : "differs";
    console.log(`${name.padEnd(width)}  ${left.padEnd(13)}  ${right.padEnd(13)}  ${verdict}`);
  }
}
