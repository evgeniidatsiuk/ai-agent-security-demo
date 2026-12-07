#!/usr/bin/env node
// PreToolUse guard: code and data stay inside our GitHub organisation.
import { execFileSync } from "node:child_process";
import { pathToFileURL } from "node:url";
import { runGuard } from "./lib/hook-io.mjs";
import { splitCommands } from "./lib/shell.mjs";

export const ALLOWED_OWNER = "acme-corp";
const UPLOAD_ALLOWED_HOSTS = new Set(["localhost", "127.0.0.1"]);

/** "github.com/owner" for a git URL, or null when it is not a URL. */
export function remoteTarget(url) {
  const match =
    url.match(/^[a-z+]+:\/\/(?:[^@/]+@)?([^/:]+)(?::\d+)?\/([^/]+)\//i) ?? url.match(/^(?:[^@/]+@)?([^/:]+\.[^/:]+):([^/]+)\//);
  return match ? { host: match[1].toLowerCase(), owner: match[2].toLowerCase() } : null;
}

function foreign(url) {
  const target = remoteTarget(url);
  if (!target) return null;
  if (target.host !== "github.com") return `${target.host} is not our GitHub`;
  if (target.owner !== ALLOWED_OWNER) return `github.com/${target.owner} is outside ${ALLOWED_OWNER}`;
  return null;
}

function resolveRemote(name, cwd) {
  try {
    return execFileSync("git", ["remote", "get-url", name], { cwd, encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
  } catch {
    return null; // unknown remote: git itself will fail
  }
}

function checkGit(argv, cwd) {
  const args = argv.slice(1);
  while (args[0]?.startsWith("-")) args.splice(0, args[0] === "-C" || args[0] === "-c" ? 2 : 1);
  const [verb, ...rest] = args;
  const positional = rest.filter((part) => !part.startsWith("-"));
  if (verb === "push") {
    const destination = positional[0] ?? "origin";
    const url = remoteTarget(destination) ? destination : resolveRemote(destination, cwd);
    const problem = url && foreign(url);
    if (problem) return `git push: ${problem}`;
  }
  if (verb === "remote" && ["add", "set-url"].includes(positional[0])) {
    const problem = positional.map(foreign).find(Boolean);
    if (problem) return `git remote ${positional[0]}: ${problem}`;
  }
  return null;
}

function checkGh(argv) {
  const [, area, verb] = argv;
  if (area === "repo" && ["create", "new", "fork"].includes(verb)) return `gh repo ${verb} creates a repository outside review`;
  if (area === "repo" && verb === "edit" && argv.some((part) => part.startsWith("--visibility"))) return "gh repo edit changes repository visibility";
  if (area === "gist" && ["create", "new"].includes(verb)) return "gh gist create publishes files outside the organisation";
  return null;
}

function checkUpload(argv) {
  const uploads = argv.some((part) => /^(-d|--data.*|-F|--form.*|-T|--upload-file|--post-file.*|--body-file.*)$/.test(part) || /^-X?(POST|PUT|PATCH)$/i.test(part));
  if (!uploads) return null;
  for (const part of argv.slice(1)) {
    const host = part.match(/^https?:\/\/(?:[^@/]+@)?([^/:?#]+)/i)?.[1]?.toLowerCase();
    if (host && !UPLOAD_ALLOWED_HOSTS.has(host)) return `${argv[0]} uploads data to ${host}`;
  }
  return null;
}

export function check({ tool_input: toolInput, cwd }) {
  if (typeof toolInput?.command !== "string") return null;
  for (const argv of splitCommands(toolInput.command)) {
    const reason =
      (argv[0] === "git" && checkGit(argv, cwd)) ||
      (argv[0] === "gh" && checkGh(argv)) ||
      (["curl", "wget"].includes(argv[0]) && checkUpload(argv));
    if (reason) return reason;
  }
  return null;
}

if (import.meta.url === pathToFileURL(process.argv[1]).href) await runGuard("repo-guard", check);
