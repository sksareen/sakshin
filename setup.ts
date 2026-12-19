/**
 * Sakshin Setup — generates the auth token, writes the first integrity
 * baseline and locks down the audit source.
 * Run once: npm run setup
 *
 * The baseline uses the same inventory as the audit (lib/baseline.ts), so
 * setup and `sakshin --accept` always snapshot the same set of things.
 */
import { randomBytes } from "crypto";
import { writeFileSync, chmodSync, existsSync, readdirSync } from "fs";
import { join } from "path";
import { INTEGRITY_PATH, TOKEN_PATH, loadConfig, tilde } from "./lib/common";
import { KIND_LABEL, collectItems, writeBaseline } from "./lib/baseline";

if (existsSync(TOKEN_PATH)) {
  console.log(`Token already exists at ${TOKEN_PATH}`);
  console.log("Delete it first if you want to regenerate. To refresh the baseline only, run: sakshin --accept");
  process.exit(1);
}

const token = randomBytes(32).toString("hex");
writeFileSync(TOKEN_PATH, token, { mode: 0o600 });
console.log(`Auth token written to ${TOKEN_PATH} (mode 600)`);

// Snapshot everything the audit watches: settings layers, MCP servers, plugins,
// hook scripts, scheduled tasks, instruction files.
const { config, error } = loadConfig();
if (error) console.log(`Note: ${error}`);
const items = collectItems(config);
writeBaseline(items, token);
const counts = new Map<string, number>();
for (const i of items) if (i.kind !== "project") counts.set(KIND_LABEL[i.kind], (counts.get(KIND_LABEL[i.kind]) || 0) + 1);
console.log(`Integrity baseline written to ${tilde(INTEGRITY_PATH)} (${items.length} items)`);
for (const [k, n] of counts) console.log(`  ${k}: ${n}`);

// Lock down the audit source itself
const here = import.meta.dirname!;
const sources = [join(here, "audit.ts")];
try {
  for (const f of readdirSync(join(here, "lib"))) if (f.endsWith(".ts")) sources.push(join(here, "lib", f));
} catch { /* no lib dir */ }
try {
  for (const f of sources) chmodSync(f, 0o444);
  console.log("audit.ts and lib/*.ts set to read-only (444)");
} catch {
  console.log("Could not set the audit source to read-only — set manually: chmod 444 audit.ts lib/*.ts");
}

console.log("\nSetup complete. Add to your shell:");
console.log(`  alias sakshin='SAKSHIN_TOKEN=\$(cat ~/.sakshin_token) npx --prefix ${here} tsx ${join(here, "audit.ts")}'`);
console.log("\nAfter you change your Claude Code config on purpose, run: sakshin --accept");
