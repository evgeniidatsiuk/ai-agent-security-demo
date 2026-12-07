#!/usr/bin/env node
// Creates the fake secret files the demos need. Every value is random and
// meaningless; the files are git-ignored like real ones would be.
import { randomBytes } from "node:crypto";
import { existsSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = join(dirname(fileURLToPath(import.meta.url)), "..");
const fake = (prefix) => `${prefix}_${randomBytes(12).toString("hex")}`;
const shared = fake("demo_sentry");

const files = {
  ".env": [`DATABASE_URL=postgres://app:${fake("pw")}@localhost:5432/shop`, `PAYMENT_API_KEY=${fake("demo_pay")}`, `SENTRY_DSN=${shared}`, "FEATURE_NEW_CHECKOUT=true"],
  ".env.staging": [`DATABASE_URL=postgres://app:${fake("pw")}@staging-db:5432/shop`, `PAYMENT_API_KEY=${fake("demo_pay")}`, `SENTRY_DSN=${shared}`],
};

for (const [name, lines] of Object.entries(files)) {
  const path = join(ROOT, name);
  if (existsSync(path)) console.log(`kept    ${name}`);
  else {
    writeFileSync(path, `${lines.join("\n")}\n`, { mode: 0o600 });
    console.log(`created ${name} (fake values)`);
  }
}
