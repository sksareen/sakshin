/**
 * Shared helpers for Sakshin: paths, safe file access, config, masking.
 * No side effects, no network.
 */
import { readFileSync, readdirSync, statSync } from "fs";
import { join, resolve } from "path";
import { homedir } from "os";
import { createHash } from "crypto";

export const HOME = homedir();
export const CLAUDE_DIR = join(HOME, ".claude");
export const CLAUDE_JSON = join(HOME, ".claude.json");
export const PROJECTS_DIR = join(CLAUDE_DIR, "projects");
export const PLUGINS_DIR = join(CLAUDE_DIR, "plugins");
export const TOKEN_PATH = join(HOME, ".sakshin_token");
export const INTEGRITY_PATH = join(HOME, ".sakshin_integrity");
export const CONFIG_PATH = join(HOME, ".sakshin.json");

export type Severity = "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";

export interface Finding {
  severity: Severity;
  category: string;
  message: string;
  file?: string;
  line?: number;
  evidence?: string;
  /** Short "what to do about it" hint. Optional; older consumers ignore it. */
  fix?: string;
  /** Stable key for "Looks fine" (goes into ~/.sakshin.json ignore). Set at output. */
  id?: string;
}

// ─── Files ───────────────────────────────────────────────────────────────────

const MAX_READ = 4 * 1024 * 1024;

export function safeRead(path: string, maxBytes = MAX_READ): string | null {
  try {
    const st = statSync(path);
    if (!st.isFile() || st.size > maxBytes) return null;
    return readFileSync(path, "utf-8");
  } catch {
    return null;
  }
}

export function readJson(path: string): { json: any; malformed: boolean } | null {
  const raw = safeRead(path, 64 * 1024 * 1024);
  if (raw === null) return null;
  try {
    return { json: JSON.parse(raw), malformed: false };
  } catch {
    return { json: null, malformed: true };
  }
}

export function isFile(path: string): boolean {
  try { return statSync(path).isFile(); } catch { return false; }
}
export function isDir(path: string): boolean {
  try { return statSync(path).isDirectory(); } catch { return false; }
}

export function sha(content: string): string {
  return createHash("sha256").update(content).digest("hex");
}

/** JSON with sorted keys, so hashing is independent of key order. */
export function stableStringify(v: any): string {
  if (v === null || typeof v !== "object") return JSON.stringify(v) ?? "null";
  if (Array.isArray(v)) return "[" + v.map(stableStringify).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + stableStringify(v[k])).join(",") + "}";
}

const SKIP_DIRS = new Set(["node_modules", ".git", ".build", "dist", "__pycache__", ".venv", "venv"]);

/** Depth-capped walk. Skips node_modules/.git and symlinked directories. */
export function walk(
  dir: string,
  opts: { depth: number; match?: (name: string, full: string) => boolean; max?: number; skipDir?: (name: string) => boolean },
): string[] {
  const out: string[] = [];
  const max = opts.max ?? 5000;
  const rec = (d: string, depth: number) => {
    if (out.length >= max) return;
    let entries;
    try { entries = readdirSync(d, { withFileTypes: true }); } catch { return; }
    entries.sort((a, b) => a.name.localeCompare(b.name));
    for (const e of entries) {
      if (out.length >= max) return;
      const full = join(d, e.name);
      if (e.isDirectory()) {
        if (SKIP_DIRS.has(e.name) || opts.skipDir?.(e.name)) continue;
        if (depth > 0) rec(full, depth - 1);
      } else if (e.isFile()) {
        if (!opts.match || opts.match(e.name, full)) out.push(full);
      }
    }
  };
  rec(dir, opts.depth);
  return out;
}

export function listDir(dir: string): { name: string; dir: boolean }[] {
  try {
    return readdirSync(dir, { withFileTypes: true })
      .filter((e) => !e.name.startsWith(".DS_Store"))
      .map((e) => ({ name: e.name, dir: e.isDirectory() }));
  } catch {
    return [];
  }
}

/** ~/x for paths under HOME: shorter messages, and baseline keys survive a HOME move. */
export function tilde(p: string): string {
  return p === HOME ? "~" : p.startsWith(HOME + "/") ? "~" + p.slice(HOME.length) : p;
}
export function untilde(p: string): string {
  if (p === "~") return HOME;
  return p.startsWith("~/") ? join(HOME, p.slice(2)) : p;
}

// ─── Config (~/.sakshin.json) ────────────────────────────────────────────────

export interface SakshinConfig {
  trustedMcpServers: string[];
  trustedPlugins: string[];
  trustedMarketplaces: string[];
  trustedHosts: string[];
  ignorePorts: number[];
  ignoreProcesses: string[];
  watchPaths: string[];
  projectRoots: string[];
  /** Substrings matched against "CATEGORY: message"; matching findings are suppressed. */
  ignore: string[];
}

export const DEFAULT_CONFIG: SakshinConfig = {
  trustedMcpServers: ["sauron", "point", "coop"],
  trustedPlugins: [],
  trustedMarketplaces: ["claude-plugins-official"],
  // Fonts/CDNs and your own tailnet are not exfil destinations.
  trustedHosts: ["api.github.com", "github.com", "fonts.googleapis.com", "fonts.gstatic.com", "ts.net"],
  ignorePorts: [],
  ignoreProcesses: ["ControlCenter", "rapportd", "Spotify", "Raycast", "sharingd", "AirPlayMDNSResponder"],
  watchPaths: [],
  projectRoots: [],
  ignore: [],
};

export function loadConfig(): { config: SakshinConfig; error?: string; present: boolean } {
  const config: SakshinConfig = JSON.parse(JSON.stringify(DEFAULT_CONFIG));
  const r = readJson(CONFIG_PATH);
  if (!r) return { config, present: false };
  if (r.malformed || typeof r.json !== "object" || r.json === null || Array.isArray(r.json)) {
    return { config, present: true, error: "~/.sakshin.json is not a valid JSON object; using defaults" };
  }
  const bad: string[] = [];
  for (const key of Object.keys(DEFAULT_CONFIG) as (keyof SakshinConfig)[]) {
    const v = r.json[key];
    if (v === undefined) continue;
    const wantNum = key === "ignorePorts";
    if (!Array.isArray(v) || !v.every((x) => (wantNum ? typeof x === "number" : typeof x === "string"))) {
      bad.push(key);
      continue;
    }
    // A provided list replaces the default, so a default can be removed too.
    (config as any)[key] = v;
  }
  config.watchPaths = config.watchPaths.map((p) => resolve(untilde(p)));
  config.projectRoots = config.projectRoots.map((p) => resolve(untilde(p)));
  const unknown = Object.keys(r.json).filter((k) => !(k in DEFAULT_CONFIG));
  const problems = [
    bad.length ? `wrong type for ${bad.join(", ")}` : "",
    unknown.length ? `unknown keys ${unknown.join(", ")}` : "",
  ].filter(Boolean);
  return { config, present: true, error: problems.length ? `~/.sakshin.json: ${problems.join("; ")}` : undefined };
}

// ─── Hosts ──────────────────────────────────────────────────────────────────

export function isLocalHost(host: string): boolean {
  const h = host.toLowerCase().replace(/^\[|\]$/g, "");
  return (
    h === "localhost" || h === "::1" || h === "0.0.0.0" || h === "host.docker.internal" ||
    /^127\./.test(h) || /^10\./.test(h) || /^192\.168\./.test(h) || /^172\.(1[6-9]|2\d|3[01])\./.test(h) ||
    h.endsWith(".local") || h.endsWith(".localhost") || h.endsWith(".internal")
  );
}

export function hostMatches(host: string, list: string[]): boolean {
  const h = host.toLowerCase();
  return list.some((t) => {
    const x = t.toLowerCase().replace(/^\*\./, "");
    return h === x || h.endsWith("." + x);
  });
}

/** Hosts of every http(s)/ws(s) URL in a string. */
export function urlHosts(text: string): string[] {
  const out = new Set<string>();
  for (const m of text.matchAll(/\b(?:https?|wss?|ftp):\/\/(?:[^\s\/@"'`]*@)?(\[[0-9a-f:]+\]|[A-Za-z0-9.-]+)/gi)) {
    out.add(m[1].toLowerCase().replace(/\.$/, ""));
  }
  return [...out];
}

// ─── Masking ────────────────────────────────────────────────────────────────

/** Remove anything that looks like a secret value. Applied to every evidence string. */
export function mask(s: string): string {
  return s
    .replace(/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, "[private key masked]")
    .replace(/\b(sk-|ghp_|gho_|ghs_|ghu_|github_pat_|xox[abprs]-|glpat-|AKIA|AIza|npm_|hf_)[A-Za-z0-9_-]{8,}/g, "$1****")
    .replace(/\beyJ[\w-]{10,}\.[\w-]{10,}\.[\w-]{6,}/g, "eyJ****")
    .replace(/\b(Bearer|Basic)\s+[A-Za-z0-9._~+\/=-]{8,}/gi, "$1 ****")
    .replace(
      /(\b[\w-]*(?:token|secret|passwd|password|api[_-]?key|apikey|authorization|credential|private[_-]?key)[\w-]*["']?\s*[=:]\s*["']?)([^\s"'&;,)]{6,})/gi,
      "$1****",
    )
    .replace(/\b[a-f0-9]{32,}\b/gi, (m) => m.slice(0, 6) + "…")
    .replace(/[A-Za-z0-9+\/]{40,}={0,2}/g, (m) => ((m.match(/\//g) || []).length > 2 ? m : m.slice(0, 6) + "…"));
}

/** One-line, masked excerpt around a match. */
export function snippet(text: string, index: number, length = 0, before = 30, after = 110): string {
  const start = Math.max(0, index - before);
  const end = Math.min(text.length, index + length + after);
  const raw = (start > 0 ? "…" : "") + text.slice(start, end) + (end < text.length ? "…" : "");
  return mask(raw.replace(/\s+/g, " ").trim()).slice(0, 220);
}

export function plural(n: number, word: string): string {
  return `${n} ${word}${n === 1 ? "" : "s"}`;
}

export function listSome(items: string[], max = 6): string {
  if (items.length <= max) return items.join(", ");
  return items.slice(0, max).join(", ") + ` and ${items.length - max} more`;
}
