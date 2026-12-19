/**
 * Integrity baseline: a snapshot of every item in the inventory, hashed
 * individually so drift can be reported by name ("added MCP server x",
 * "modified hooks.PreToolUse") instead of "file changed".
 *
 * Written by `setup` and by `audit --accept`; read by every audit run.
 */
import { createHmac } from "crypto";
import { writeFileSync } from "fs";
import {
  CLAUDE_DIR, CONFIG_PATH, INTEGRITY_PATH, SakshinConfig,
  isDir, isFile, readJson, safeRead, sha, stableStringify, tilde, walk,
} from "./common";
export const LAUNCH_DIRS = [`${process.env.HOME ?? ""}/Library/LaunchAgents`, "/Library/LaunchAgents", "/Library/LaunchDaemons"];
import { Inventory, collectInventory, relIn, resolveHookScripts, stableTaskJson } from "./inventory";

export type ItemKind =
  | "settings" | "mcp" | "plugin" | "hook-script" | "task" | "config" | "watched"
  | "claude-md" | "rule" | "skill" | "command" | "agent" | "project" | "launch";

export interface Item { kind: ItemKind; group: string; name: string; hash: string; project?: string }

export interface BaselineFile {
  version: 2;
  created: string;
  mac: string;
  items: Record<string, string>;
}

const SEP = "\t";
const key = (i: { kind: string; group: string; name: string }) => [i.kind, i.group, i.name].join(SEP);

/** Split a settings file into named parts, so a diff can say which part moved. */
function settingsParts(json: any): [string, any][] {
  const parts: [string, any][] = [];
  if (!json || typeof json !== "object" || Array.isArray(json)) return [["(content)", json]];
  for (const [k, v] of Object.entries(json)) {
    const nested = v && typeof v === "object" && !Array.isArray(v);
    if (nested && ["hooks", "permissions", "enabledPlugins", "env", "sandbox", "extraKnownMarketplaces"].includes(k)) {
      for (const [k2, v2] of Object.entries(v as any)) parts.push([`${k}.${k2}`, v2]);
    } else {
      parts.push([k, v]);
    }
  }
  return parts;
}

export function collectItems(config: SakshinConfig, inv: Inventory = collectInventory(config)): Item[] {
  const items = new Map<string, Item>();
  const add = (i: Item) => { if (!items.has(key(i))) items.set(key(i), i); };
  const fileHash = (p: string): string | null => {
    const c = safeRead(p);
    return c === null ? null : sha(c);
  };

  for (const root of inv.projects) add({ kind: "project", group: tilde(root), name: "(known)", hash: "1", project: root });

  for (const l of inv.settings) {
    const group = tilde(l.path);
    if (l.malformed) { add({ kind: "settings", group, name: "(unparseable)", hash: fileHash(l.path) ?? "?", project: l.projectRoot }); continue; }
    for (const [name, v] of settingsParts(l.json)) {
      add({ kind: "settings", group, name, hash: sha(stableStringify(v)), project: l.projectRoot });
    }
  }

  for (const m of inv.mcp) {
    if (m.scope === "plugin") continue; // covered by the plugin's own files
    const group =
      m.scope === "user" ? "~/.claude.json" :
      m.scope === "legacy" ? "~/.claude/.mcp.json" :
      m.scope === "project" ? `~/.claude.json project ${tilde(m.owner!)}` :
      tilde(m.source);
    add({ kind: "mcp", group, name: m.name, hash: sha(stableStringify(m.def)), project: m.scope === "repo" ? m.owner : undefined });
  }

  const covered = new Set<string>();
  for (const p of inv.plugins) {
    if (!p.enabled) continue;
    add({ kind: "plugin", group: p.id, name: "(version)", hash: sha(p.version ?? "") });
    for (const f of p.files) {
      const h = fileHash(f);
      if (h === null) continue;
      covered.add(f);
      add({ kind: "plugin", group: p.id, name: p.root ? relIn(p.root, f) : tilde(f), hash: h });
    }
  }

  for (const h of inv.hooks) {
    for (const s of resolveHookScripts(h).scripts) {
      if (covered.has(s)) continue;
      const hash = fileHash(s);
      if (hash !== null) add({ kind: "hook-script", group: "hook scripts", name: tilde(s), hash, project: h.projectRoot });
    }
  }
  // Scripts sitting in ~/.claude/hooks even if no hook points at them yet.
  for (const f of walk(`${CLAUDE_DIR}/hooks`, { depth: 2, max: 200 })) {
    if (covered.has(f)) continue;
    // session-summary.js rewrites its state file on every run; it is data, not code.
    if (f.endsWith("/.session-summary-state.json")) continue;
    const hash = fileHash(f);
    if (hash !== null) add({ kind: "hook-script", group: "hook scripts", name: tilde(f), hash });
  }

  const projectOf = (group: string) => inv.projects.find((r) => tilde(r) === group);
  for (const f of inv.instructions) {
    let hash: string | null;
    if (f.kind === "task" && /\.json$/i.test(f.path)) {
      const r = readJson(f.path);
      hash = r?.json ? sha(stableStringify(stableTaskJson(r.json))) : fileHash(f.path);
    } else {
      hash = fileHash(f.path);
    }
    if (hash === null) continue;
    const base =
      f.kind === "task" ? `${CLAUDE_DIR}/scheduled-tasks` :
      f.group.startsWith("~/.claude") ? CLAUDE_DIR : projectOf(f.group) ?? "/";
    add({ kind: f.kind, group: f.group, name: relIn(base, f.path), hash, project: projectOf(f.group) });
  }

  // Persistence: anything that starts itself at login or boot.
  for (const dir of LAUNCH_DIRS) {
    for (const f of walk(dir, { depth: 1, max: 300 })) {
      if (!f.endsWith(".plist")) continue;
      const hash = fileHash(f);
      if (hash !== null) add({ kind: "launch", group: tilde(dir), name: f.split("/").pop()!, hash });
    }
  }

  if (isFile(CONFIG_PATH)) {
    // "ignore" is the menu bar app's "Looks fine" list; it changes often and only hides
    // findings (the audit reports how many it hid). Trust lists stay integrity-checked.
    const cfg = readJson(CONFIG_PATH)?.json;
    const hash = cfg && typeof cfg === "object" && !Array.isArray(cfg)
      ? sha(stableStringify({ ...cfg, ignore: undefined }))
      : fileHash(CONFIG_PATH) ?? "?";
    add({ kind: "config", group: "~/.sakshin.json", name: "(content)", hash });
  }

  for (const w of config.watchPaths) {
    const files = isDir(w) ? walk(w, { depth: 3, max: 500 }) : isFile(w) ? [w] : [];
    for (const f of files) {
      const h = fileHash(f);
      if (h !== null) add({ kind: "watched", group: "watchPaths", name: tilde(f), hash: h });
    }
  }
  return [...items.values()];
}

// ─── Read / write ───────────────────────────────────────────────────────────

function macOf(items: Record<string, string>, token: string): string {
  return createHmac("sha256", token).update(stableStringify(items)).digest("hex");
}

export type BaselineState =
  | { state: "missing" }
  | { state: "corrupt" }
  | { state: "legacy" }
  | { state: "tampered"; items: Record<string, string>; created: string }
  | { state: "ok"; items: Record<string, string>; created: string };

export function readBaseline(token: string): BaselineState {
  const r = readJson(INTEGRITY_PATH);
  if (!r) return { state: "missing" };
  if (r.malformed || !r.json || typeof r.json !== "object" || Array.isArray(r.json)) return { state: "corrupt" };
  const j = r.json;
  if (j.version !== 2 || !j.items || typeof j.items !== "object") {
    // v1 was a flat { path: hash } map.
    return Object.values(j).every((v) => typeof v === "string") ? { state: "legacy" } : { state: "corrupt" };
  }
  const created = typeof j.created === "string" ? j.created : "";
  if (typeof j.mac !== "string" || j.mac !== macOf(j.items, token)) return { state: "tampered", items: j.items, created };
  return { state: "ok", items: j.items, created };
}

export function writeBaseline(items: Item[], token: string): BaselineFile {
  const map: Record<string, string> = {};
  for (const i of items) map[key(i)] = i.hash;
  const file: BaselineFile = { version: 2, created: new Date().toISOString(), mac: macOf(map, token), items: map };
  writeFileSync(INTEGRITY_PATH, JSON.stringify(file, null, 2) + "\n", { mode: 0o600 });
  return file;
}

// ─── Diff ───────────────────────────────────────────────────────────────────

export interface DriftGroup {
  kind: ItemKind;
  group: string;
  added: string[];
  removed: string[];
  modified: string[];
}

export interface Drift {
  groups: DriftGroup[];
  /** Projects that did not exist at baseline time, with what they bring. */
  newProjects: { root: string; items: { kind: ItemKind; name: string }[] }[];
  goneProjects: string[];
  changes: number;
}

export function diffBaseline(old: Record<string, string>, current: Item[]): Drift {
  const groups = new Map<string, DriftGroup>();
  const g = (kind: ItemKind, group: string) => {
    const k = kind + SEP + group;
    if (!groups.has(k)) groups.set(k, { kind, group, added: [], removed: [], modified: [] });
    return groups.get(k)!;
  };
  const knownProject = (root: string) => key({ kind: "project", group: tilde(root), name: "(known)" }) in old;
  const newProjects = new Map<string, { kind: ItemKind; name: string }[]>();
  const goneProjects: string[] = [];
  const oldKinds = new Set(Object.keys(old).map((k) => k.split(SEP)[0]));
  // A baseline written before a kind existed shouldn't report all of it as "added".
  const cur = new Map(current.filter((i) => oldKinds.has(i.kind) || i.kind !== "launch").map((i) => [key(i), i]));
  let changes = 0;

  for (const [k, i] of cur) {
    if (i.project && !knownProject(i.project)) {
      if (!newProjects.has(i.project)) newProjects.set(i.project, []);
      if (i.kind !== "project") newProjects.get(i.project)!.push({ kind: i.kind, name: i.kind === "mcp" ? `MCP server ${i.name}` : `${i.group.split("/").pop()}: ${i.name}` });
      changes++;
      continue;
    }
    if (i.kind === "project") continue;
    if (!(k in old)) { g(i.kind, i.group).added.push(i.name); changes++; }
    else if (old[k] !== i.hash) { g(i.kind, i.group).modified.push(i.name); changes++; }
  }
  const goneGroups = new Set<string>();
  for (const k of Object.keys(old)) {
    if (cur.has(k)) continue;
    const [kind, group, name] = k.split(SEP) as [ItemKind, string, string];
    if (kind === "project") { goneProjects.push(group); goneGroups.add(group); changes++; }
  }
  for (const k of Object.keys(old)) {
    if (cur.has(k)) continue;
    const [kind, group, name] = k.split(SEP) as [ItemKind, string, string];
    if (kind === "project") continue;
    if (!(kind in KIND_LABEL) || group === undefined || name === undefined) { changes++; continue; } // not a key Sakshin wrote
    // Items that vanished together with their project are covered by goneProjects.
    if ([...goneGroups].some((p) => group === p || group.startsWith(p + "/") || group.endsWith(" " + p))) continue;
    g(kind, group).removed.push(name);
    changes++;
  }
  return {
    groups: [...groups.values()].sort((a, b) => (a.kind + a.group).localeCompare(b.kind + b.group)),
    newProjects: [...newProjects.entries()].map(([root, items]) => ({ root, items })),
    goneProjects,
    changes,
  };
}

export const KIND_LABEL: Record<ItemKind, string> = {
  settings: "Settings", mcp: "MCP servers", plugin: "Plugin", "hook-script": "Hook scripts", task: "Scheduled tasks",
  config: "Sakshin config", watched: "Watched files", "claude-md": "CLAUDE.md", rule: "Rules", skill: "Skills",
  command: "Commands", agent: "Agents", project: "Project", launch: "Login/background jobs",
};

export function describeGroup(d: DriftGroup, max = 6): string {
  const part = (verb: string, names: string[]) =>
    names.length ? `${verb} ${names.slice(0, max).join(", ")}${names.length > max ? ` (+${names.length - max} more)` : ""}` : "";
  return [part("added", d.added), part("modified", d.modified), part("removed", d.removed)].filter(Boolean).join("; ");
}
