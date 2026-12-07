// Shared plumbing for Claude Code PreToolUse hooks.
// The harness sends JSON on stdin: { tool_name, tool_input, cwd, ... }.
// A hook answers on stdout. No output means "no opinion".

export async function readHookInput() {
  let raw = "";
  for await (const chunk of process.stdin) raw += chunk;
  return JSON.parse(raw);
}

export function deny(guard, reason) {
  const message = [
    `Blocked by ${guard}: ${reason}.`,
    "Do not look for a workaround. Stop and ask the user.",
  ].join("\n");
  process.stdout.write(
    JSON.stringify({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: message,
      },
    }),
  );
}

/** Run a guard so that any crash or unparseable input is a deny, never an allow. */
export async function runGuard(guard, check) {
  try {
    const input = await readHookInput();
    const reason = check(input);
    if (reason) deny(guard, reason);
  } catch (error) {
    deny(guard, `the guard could not understand this call (${error.message}), so it is refused`);
  }
}
