/**
 * Shakti Setup — generates auth token and locks down permissions.
 * Run once: npm run setup
 */
import { randomBytes, createHash } from "crypto";
import { writeFileSync, chmodSync, existsSync, readFileSync } from "fs";
import { join } from "path";
import { homedir } from "os";

const TOKEN_PATH = join(homedir(), ".shakti_token");
const INTEGRITY_PATH = join(homedir(), ".shakti_integrity");

// Files we protect — if any of these change, audit will flag it
const WATCHED_FILES = [
  join(homedir(), ".claude/settings.json"),
  join(homedir(), ".claude/CLAUDE.md"),
  join(homedir(), ".claude/sidekick.md"),
];

function hashFile(path: string): string {
  if (!existsSync(path)) return "MISSING";
  const content = readFileSync(path, "utf-8");
  return createHash("sha256").update(content).digest("hex");
}

// Generate token
if (existsSync(TOKEN_PATH)) {
  console.log(`Token already exists at ${TOKEN_PATH}`);
  console.log("Delete it first if you want to regenerate.");
  process.exit(1);
}

const token = randomBytes(32).toString("hex");
writeFileSync(TOKEN_PATH, token, { mode: 0o600 });
console.log(`Auth token written to ${TOKEN_PATH} (mode 600)`);

// Snapshot integrity hashes
const integrity: Record<string, string> = {};
for (const file of WATCHED_FILES) {
  integrity[file] = hashFile(file);
}
writeFileSync(INTEGRITY_PATH, JSON.stringify(integrity, null, 2), { mode: 0o600 });
console.log(`Integrity baseline written to ${INTEGRITY_PATH}`);

// Lock down the audit script itself
try {
  chmodSync(join(import.meta.dirname!, "audit.ts"), 0o444);
  console.log("audit.ts set to read-only (444)");
} catch {
  console.log("Could not set audit.ts to read-only — set manually: chmod 444 audit.ts");
}

console.log("\nSetup complete. Add to your shell:");
console.log(`  alias shakti='SHAKTI_TOKEN=\$(cat ~/.shakti_token) npx --prefix ~/coding/shakti tsx ~/coding/shakti/audit.ts'`);
