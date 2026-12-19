/**
 * Test helpers: copy a fixture profile into a throwaway HOME and run the
 * auditor against it. Fixtures are plain files with three placeholders:
 *   __HOME__          absolute path of the fake home
 *   __TAGS[text]__    text encoded as invisible Unicode tag characters
 *   __ZW[n]__         a run of n zero-width characters
 * so the repository itself never contains hidden characters.
 */
import { spawnSync } from "node:child_process";
import { cpSync, mkdtempSync, readFileSync, readdirSync, realpathSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

export const REPO = join(dirname(fileURLToPath(import.meta.url)), "..");
export const TOKEN = "test-token-0123456789";
const TSX = join(REPO, "node_modules", "tsx", "dist", "cli.mjs");

export interface Finding {
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  category: string;
  message: string;
  file?: string;
  line?: number;
  evidence?: string;
  fix?: string;
}

export const tags = (s: string) => [...s].map((c) => String.fromCodePoint(0xe0000 + c.charCodeAt(0))).join("");

function expand(dir: string, home: string) {
  for (const e of readdirSync(dir, { withFileTypes: true })) {
    const p = join(dir, e.name);
    if (e.isDirectory()) { expand(p, home); continue; }
    if (statSync(p).size > 2_000_000) continue;
    const before = readFileSync(p, "utf-8");
    const after = before
      .replaceAll("__HOME__", home)
      .replace(/__TAGS\[([^\]]*)\]__/g, (_, t) => tags(t))
      .replace(/__ZW\[(\d+)\]__/g, (_, n) => "\u200b".repeat(Number(n)));
    if (after !== before) writeFileSync(p, after);
  }
}

const made: string[] = [];

/** Fresh fake HOME built from tests/fixtures/<profile>/home, with a token on disk. */
export function makeHome(profile: "clean" | "dirty" | "empty"): string {
  const home = realpathSync(mkdtempSync(join(tmpdir(), `sakshin-${profile}-`)));
  made.push(home);
  if (profile !== "empty") {
    cpSync(join(REPO, "tests", "fixtures", profile, "home"), home, { recursive: true });
    expand(home, home);
  }
  writeFileSync(join(home, ".sakshin_token"), TOKEN + "\n", { mode: 0o600 });
  return home;
}

export function cleanup() {
  for (const h of made.splice(0)) rmSync(h, { recursive: true, force: true });
}

const NO_PROBES = mkdtempSync(join(tmpdir(), "sakshin-noprobes-"));

export function run(home: string, args: string[], env: Record<string, string | undefined> = {}) {
  const r = spawnSync(process.execPath, [TSX, join(REPO, "audit.ts"), ...args], {
    cwd: REPO,
    encoding: "utf-8",
    maxBuffer: 64 * 1024 * 1024,
    env: { PATH: process.env.PATH, HOME: home, SAKSHIN_TOKEN: TOKEN, SAKSHIN_PROBES: NO_PROBES, ...env } as NodeJS.ProcessEnv,
  });
  return { status: r.status, stdout: r.stdout ?? "", stderr: r.stderr ?? "" };
}

export function audit(home: string, args: string[] = []) {
  const r = run(home, ["--json", "--full", ...args]);
  let json: { findings: Finding[]; system: unknown; elapsed_ms: number };
  try {
    json = JSON.parse(r.stdout);
  } catch {
    throw new Error(`audit did not print JSON (exit ${r.status}): ${r.stderr || r.stdout.slice(0, 400)}`);
  }
  return { ...r, json, findings: json.findings };
}

export const accept = (home: string) => run(home, ["--accept"]);

const RANK = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 } as const;
export const atLeast = (fs: Finding[], sev: keyof typeof RANK) => fs.filter((f) => RANK[f.severity] <= RANK[sev]);
export const show = (fs: Finding[]) => fs.map((f) => `  ${f.severity} ${f.category}: ${f.message}${f.evidence ? `\n      ${f.evidence}` : ""}`).join("\n");
