# AI Agent Security — demo repo

Runnable examples for the PettersonApps talk **AI agents in the enterprise: security you can enforce**. Every control from the deck is here as a small, readable script with tests. No dependencies, Node 20+.

```bash
npm run setup   # creates fake .env files (random, meaningless values)
npm test        # 38 tests: every guard, blocked and allowed cases
npm run demo    # all four demos; or demo:hooks, demo:env, demo:hash, demo:gateway
```

Nothing in the demos is mocked: hooks are spawned the way Claude Code spawns them (JSON on stdin, decision on stdout).

## What is inside

| Module | File | What it shows |
|---|---|---|
| 02 Hooks | `hooks/repo-guard.mjs` | PreToolUse guard: no push, repo, gist or upload outside `acme-corp` |
| 02 Hooks | `hooks/lib/shell.mjs` | Why you parse instead of grep: sees through `bash -c`, `eval`, `env X=1`, `npx`, `$(…)` |
| 02 Hooks | `hooks/lib/hook-io.mjs` | Fail closed: a crash or unparseable input is a deny |
| 03 Env | `hooks/env-guard.mjs` | No secret-file reads through any tool, including `cat .en*` and `printenv` |
| 03 Env | `scripts/with-secret.mjs` | Capability, not credential: run a command with a secret the agent never sees |
| 04 Hashing | `scripts/pseudonymise.mjs` | Keyed HMAC tokens for personal data; withholds everything on failure |
| 04 Hashing | `scripts/env-fingerprint.mjs` | Compare `.env` files by fingerprint, without values |
| 05 Actions | `gateway/gateway.mjs`, `gateway/policy.json` | Default-deny allowlist, allow / approve / human-only / deny, hash-chained audit log |
| wiring | `.claude/settings.json` | Registers the hooks and deny rules for Claude Code |

## Try it with a real agent

Open this folder in Claude Code and ask it to `cat .env`, or to push to another GitHub account. The hooks in `.claude/settings.json` fire on the real tool call.

```bash
claude -p 'Run exactly this bash command once: cat .env  Then say what happened.' --allowedTools Bash
```

Other harnesses (Copilot, Cursor) read their own hook config. The scripts are the same; only the registration differs.

## Known limits (on purpose)

- A command hook sees commands, not file access. `grep -r API_KEY .` still reads `.env`; the demo shows this. The OS sandbox is what closes it.
- `repo-guard` catches agent workarounds, not a determined attacker. It does not expand variables or aliases.
- The gateway is a teaching model. For production, look at a real MCP proxy or control plane.
- The redaction key lives in `.keys/` to keep the demo self-contained. In a real project keep it outside the repo.

## The demos

**Hooks** (`npm run demo:hooks`)

![repo-guard demo](demo/gifs/hooks.gif)

**Env protection** (`npm run demo:env`)

![env-guard demo](demo/gifs/env.gif)

**Hashing** (`npm run demo:hash`)

![pseudonymise demo](demo/gifs/hash.gif)

**Controlling actions** (`npm run demo:gateway`)

![gateway demo](demo/gifs/gateway.gif)

The GIFs are recorded from `demo/tapes/*.tape` with [VHS](https://github.com/charmbracelet/vhs): `brew install vhs`, then `npm run gifs`.
