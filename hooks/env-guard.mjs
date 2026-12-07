#!/usr/bin/env node
// PreToolUse guard: the agent never reads secret files, through any tool.
// A `Read(./.env)` deny rule covers the file tools only; this also covers
// the shell (`cat .env`, `bash -c "cat .en*"`, `printenv`).
import { pathToFileURL } from "node:url";
import { runGuard } from "./lib/hook-io.mjs";
import { splitCommands } from "./lib/shell.mjs";

const SAFE_ENV_FILES = /^\.env\.(example|sample|template)$/;
const SECRET_CANDIDATES = [".env", ".env.local", ".env.staging", ".env.production", ".keys/redaction.key", "id_rsa", "id_ed25519", "credentials"];

export function isSecretPath(path) {
  const parts = path.replaceAll("\\", "/").split("/").filter(Boolean);
  const name = parts.at(-1) ?? "";
  if (SAFE_ENV_FILES.test(name)) return false;
  if (/^\.env(\..+)?$/.test(name)) return true;
  if (parts.includes(".keys") || parts.includes(".ssh") || parts.includes(".aws")) return true;
  return /\.(pem|key|p12)$/.test(name) || /^id_(rsa|ed25519)$/.test(name);
}

/** A glob such as `.en*` counts when it could expand to a secret file. */
function globHitsSecret(word) {
  if (!/[*?[]/.test(word)) return false;
  const name = word.split("/").pop();
  const pattern = new RegExp(`^${name.replace(/[.+^${}()|\\]/g, "\\$&").replaceAll("*", ".*").replaceAll("?", ".")}$`);
  return SECRET_CANDIDATES.some((candidate) => pattern.test(candidate.split("/").pop()));
}

export function check({ tool_name: toolName, tool_input: toolInput }) {
  if (!toolInput) return null;
  if (typeof toolInput.command === "string") {
    for (const argv of splitCommands(toolInput.command)) {
      if (argv[0] === "printenv" || (argv[0] === "env" && argv.length === 1)) return `${argv[0]} prints every secret in the environment`;
      const hit = argv.slice(1).find((word) => isSecretPath(word) || globHitsSecret(word));
      if (hit) return `\`${argv[0]} ${hit}\` reads a secret file`;
    }
    return null;
  }
  for (const field of ["file_path", "path", "notebook_path"]) {
    const value = toolInput[field];
    if (typeof value === "string" && isSecretPath(value)) return `${toolName} on ${value} reads a secret file`;
  }
  return null;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) await runGuard("env-guard", check);
