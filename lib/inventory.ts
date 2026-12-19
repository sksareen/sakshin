/**
 * Inventory of everything that can change how Claude Code behaves on this
 * machine: settings layers, hooks and their scripts, MCP servers, plugins,
 * scheduled tasks and instruction files. Used by both the audit rules and the
 * integrity baseline, so they always look at the same set of things.
 */
import { statSync } from "fs";
import { basename, dirname, join, relative, resolve } from "path";
import {
  CLAUDE_DIR, CLAUDE_JSON, HOME, PLUGINS_DIR, SakshinConfig,
  isDir, isFile, listDir, readJson, safeRead, tilde, walk,
} from "./common";

export interface SettingsLayer {
  path: string;
  label: string;
  projectRoot?: string;
  json: any | null;
  malformed: boolean;
}

export interface HookRef {
  /** File that declares the hook. */
  source: string;
  /** Human label: "settings.json", "plugin point@point-mac", "project foo". */
  owner: string;
  event: string;
  matcher?: string;
  type: string;
  command: string;
  url?: string;
  pluginRoot?: string;
  projectRoot?: string;
}

export interface McpRef {
  name: string;
  scope: "user" | "project" | "repo" | "plugin" | "legacy";
  source: string;
  /** Project path or plugin id for non-user scopes. */
  owner?: string;
  def: any;
}

export interface PluginInfo {
  id: string;
  name: string;
  marketplace?: string;
  root?: string;
  version?: string;
  enabled: boolean;
  hooks: HookRef[];
  mcp: McpRef[];
  /** Files whose content defines the plugin's behaviour (manifest, hooks, MCP, skills, commands, agents). */
  files: string[];
  skills: number;
  commands: number;
  agents: number;
}

export interface InstructionFile {
  path: string;
  kind: "claude-md" | "rule" | "skill" | "command" | "agent" | "task";
  /** Group shown in drift reports. */
  group: string;
}

export interface Inventory {
  projects: string[];
  settings: SettingsLayer[];
  hooks: HookRef[];
  mcp: McpRef[];
  plugins: PluginInfo[];
  instructions: InstructionFile[];
  tasks: { files: string[]; count: number; daemon: boolean; jobs: number; teams: number };
  claudeJson: { json: any | null; malformed: boolean; present: boolean };
}

const MD = (n: string) => /\.(?:md|mdc|markdown|txt)$/i.test(n);

// ─── Hooks ──────────────────────────────────────────────────────────────────

/** Tolerant reader for the `hooks` object used by settings files and plugins. */
export function parseHooks(hooks: any, base: Omit<HookRef, "event" | "matcher" | "type" | "command" | "url">): HookRef[] {
  const out: HookRef[] = [];
  if (!hooks || typeof hooks !== "object") return out;
  for (const [event, groups] of Object.entries(hooks)) {
    const arr = Array.isArray(groups) ? groups : [groups];
    for (const g of arr as any[]) {
      if (!g || typeof g !== "object") continue;
      // Either {matcher, hooks:[…]} or a bare hook object.
      const inner = Array.isArray(g.hooks) ? g.hooks : [g];
      for (const h of inner) {
        if (!h || typeof h !== "object") continue;
        const command = typeof h.command === "string" ? h.command : "";
        const url = typeof h.url === "string" ? h.url : undefined;
        if (!command && !url && typeof h.prompt !== "string") continue;
        out.push({
          ...base, event,
          matcher: typeof g.matcher === "string" ? g.matcher : undefined,
          type: typeof h.type === "string" ? h.type : "command",
          command, url,
        });
      }
    }
  }
  return out;
}

const SYSTEM_BIN = /^\/(?:usr|bin|sbin|opt\/homebrew\/(?:bin|Cellar)|System|Library\/Developer|nix)\//;
const SCRIPT_EXT = /\.(?:js|mjs|cjs|ts|sh|bash|zsh|py|rb|pl|php)$/i;

/** Script files a hook command runs, with ~, $HOME and ${CLAUDE_PLUGIN_ROOT} expanded. */
export function resolveHookScripts(h: HookRef): { scripts: string[]; missing: string[] } {
  const scripts = new Set<string>();
  const missing = new Set<string>();
  let cmd = h.command;
  if (h.pluginRoot) cmd = cmd.replace(/\$\{CLAUDE_PLUGIN_ROOT\}|\$CLAUDE_PLUGIN_ROOT\b/g, h.pluginRoot);
  if (h.projectRoot) cmd = cmd.replace(/\$\{CLAUDE_PROJECT_DIR\}|\$CLAUDE_PROJECT_DIR\b/g, h.projectRoot);
  cmd = cmd.replace(/\$\{HOME\}|\$HOME\b/g, HOME);
  for (const m of cmd.matchAll(/"((?:[^"\\]|\\.)*)"|'([^']*)'|(\S+)/g)) {
    let tok = (m[1] ?? m[2] ?? m[3]).replace(/[;&|]+$/, "");
    if (!tok || tok.startsWith("-") || tok.includes("$")) continue;
    if (tok === "~" || tok.startsWith("~/")) tok = join(HOME, tok.slice(1));
    let full: string | null = null;
    if (tok.startsWith("/")) full = tok;
    else if (tok.includes("/") || SCRIPT_EXT.test(tok)) {
      const base = h.pluginRoot ?? h.projectRoot;
      if (base) full = join(base, tok);
    }
    if (!full) continue;
    full = resolve(full);
    if (SYSTEM_BIN.test(full)) continue;
    try {
      const st = statSync(full);
      if (st.isFile() && st.size <= 2 * 1024 * 1024) scripts.add(full);
    } catch {
      if (SCRIPT_EXT.test(full)) missing.add(full);
    }
  }
  return { scripts: [...scripts], missing: [...missing] };
}

// ─── MCP ────────────────────────────────────────────────────────────────────

function parseMcp(obj: any, base: Omit<McpRef, "name" | "def">): McpRef[] {
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return [];
  const servers = obj.mcpServers && typeof obj.mcpServers === "object" ? obj.mcpServers : obj;
  const out: McpRef[] = [];
  for (const [name, def] of Object.entries(servers)) {
    if (!def || typeof def !== "object" || Array.isArray(def)) continue;
    const d = def as any;
    if (typeof d.command !== "string" && typeof d.url !== "string" && typeof d.type !== "string") continue;
    out.push({ ...base, name, def });
  }
  return out;
}

// ─── Plugins ────────────────────────────────────────────────────────────────

function newestSubdir(dir: string): string | null {
  let best: { p: string; t: number } | null = null;
  for (const e of listDir(dir)) {
    if (!e.dir) continue;
    const p = join(dir, e.name);
    try {
      const t = statSync(p).mtimeMs;
      if (!best || t > best.t) best = { p, t };
    } catch { /* skip */ }
  }
  return best?.p ?? null;
}

function looksLikePluginRoot(dir: string): boolean {
  return (
    isFile(join(dir, ".claude-plugin", "plugin.json")) || isFile(join(dir, "hooks", "hooks.json")) ||
    isFile(join(dir, ".mcp.json")) || isDir(join(dir, "skills")) || isDir(join(dir, "commands")) || isDir(join(dir, "agents"))
  );
}

/** Find where a plugin lives without assuming one exact layout. */
function locatePlugin(name: string, marketplace: string | undefined): string | null {
  const candidates: string[] = [];
  if (marketplace) {
    candidates.push(
      join(PLUGINS_DIR, "cache", marketplace, name),
      join(PLUGINS_DIR, "marketplaces", marketplace, "plugins", name),
      join(PLUGINS_DIR, "marketplaces", marketplace, "external_plugins", name),
      join(PLUGINS_DIR, "marketplaces", marketplace, name),
      join(PLUGINS_DIR, "repos", marketplace, name),
    );
  }
  candidates.push(join(PLUGINS_DIR, "cache", name), join(PLUGINS_DIR, "repos", name), join(PLUGINS_DIR, name));
  if (marketplace && marketplace === name) candidates.push(join(PLUGINS_DIR, "marketplaces", marketplace));
  for (const c of candidates) {
    if (!isDir(c)) continue;
    if (looksLikePluginRoot(c)) return c;
    // cache/<marketplace>/<plugin>/<version>/
    const v = newestSubdir(c);
    if (v && looksLikePluginRoot(v)) return v;
  }
  return null;
}

function readInstalledPlugins(): Map<string, { root?: string; version?: string }> {
  const out = new Map<string, { root?: string; version?: string }>();
  for (const file of ["installed_plugins.json", "installed_plugins_v2.json", "config.json"]) {
    const r = readJson(join(PLUGINS_DIR, file));
    if (!r?.json || typeof r.json !== "object") continue;
    const plugins = r.json.plugins ?? r.json.installed ?? (file.startsWith("installed") ? r.json : null);
    if (!plugins || typeof plugins !== "object") continue;
    const entries: [string, any][] = Array.isArray(plugins)
      ? plugins.map((p: any) => [p?.id ?? p?.name ?? "", p])
      : Object.entries(plugins);
    for (const [id, raw] of entries) {
      if (!id || typeof id !== "string" || id === "version") continue;
      const list = Array.isArray(raw) ? raw : [raw];
      // Prefer the entry whose install path exists.
      let pick: any = null;
      for (const e of list) {
        if (!e || typeof e !== "object") continue;
        const p = e.installPath ?? e.path ?? e.installLocation;
        if (!pick || (typeof p === "string" && isDir(p))) pick = e;
      }
      if (!pick) continue;
      const p = pick.installPath ?? pick.path ?? pick.installLocation;
      out.set(id, {
        root: typeof p === "string" && isDir(p) ? p : undefined,
        version: [pick.version, pick.gitCommitSha].filter((x) => typeof x === "string").join(" ") || undefined,
      });
    }
  }
  return out;
}

function inspectPlugin(p: PluginInfo): void {
  const root = p.root;
  if (!root) return;
  const files = new Set<string>();
  const owner = `plugin ${p.id}`;
  const base = { source: "", owner, pluginRoot: root };

  const manifestPath = join(root, ".claude-plugin", "plugin.json");
  const manifest = readJson(manifestPath)?.json ?? null;
  if (isFile(manifestPath)) files.add(manifestPath);
  if (manifest && typeof manifest.version === "string" && !p.version) p.version = manifest.version;

  // Hooks: hooks/hooks.json, plus whatever the manifest points at or inlines.
  const hookFiles = new Set<string>();
  if (isFile(join(root, "hooks", "hooks.json"))) hookFiles.add(join(root, "hooks", "hooks.json"));
  const mh = manifest?.hooks;
  for (const ref of Array.isArray(mh) ? mh : [mh]) {
    if (typeof ref === "string") hookFiles.add(resolve(root, ref));
    else if (ref && typeof ref === "object") p.hooks.push(...parseHooks(ref.hooks ?? ref, { ...base, source: manifestPath }));
  }
  for (const hf of hookFiles) {
    const j = readJson(hf)?.json;
    if (!j) continue;
    files.add(hf);
    p.hooks.push(...parseHooks(j.hooks ?? j, { ...base, source: hf }));
  }
  for (const f of walk(join(root, "hooks"), { depth: 2, max: 200 })) files.add(f);
  for (const h of p.hooks) for (const s of resolveHookScripts(h).scripts) files.add(s);

  // MCP: .mcp.json, plus manifest.mcpServers (inline object or path).
  const mcpFiles = new Set<string>();
  if (isFile(join(root, ".mcp.json"))) mcpFiles.add(join(root, ".mcp.json"));
  const mm = manifest?.mcpServers;
  if (typeof mm === "string") mcpFiles.add(resolve(root, mm));
  else if (mm && typeof mm === "object") p.mcp.push(...parseMcp(mm, { scope: "plugin", source: manifestPath, owner: p.id }));
  for (const mf of mcpFiles) {
    const j = readJson(mf)?.json;
    if (!j) continue;
    files.add(mf);
    p.mcp.push(...parseMcp(j, { scope: "plugin", source: mf, owner: p.id }));
  }

  const skills = walk(join(root, "skills"), { depth: 4, max: 500, match: (n) => MD(n) });
  const commands = walk(join(root, "commands"), { depth: 3, max: 500, match: (n) => MD(n) });
  const agents = walk(join(root, "agents"), { depth: 3, max: 500, match: (n) => MD(n) });
  p.skills = skills.filter((f) => basename(f) === "SKILL.md").length;
  p.commands = commands.length;
  p.agents = agents.length;
  for (const f of [...skills, ...commands, ...agents]) files.add(f);
  p.files = [...files].sort();
}

function discoverPlugins(settings: SettingsLayer[]): PluginInfo[] {
  const enabled = new Map<string, boolean>();
  for (const layer of settings) {
    const ep = layer.json?.enabledPlugins;
    if (!ep || typeof ep !== "object") continue;
    if (Array.isArray(ep)) {
      for (const id of ep) if (typeof id === "string") enabled.set(id, true);
    } else {
      for (const [id, on] of Object.entries(ep)) enabled.set(id, on !== false);
    }
  }
  const installed = isDir(PLUGINS_DIR) ? readInstalledPlugins() : new Map();
  const ids = new Set<string>([...enabled.keys(), ...installed.keys()]);
  const plugins: PluginInfo[] = [];
  for (const id of [...ids].sort()) {
    const at = id.lastIndexOf("@");
    const name = at > 0 ? id.slice(0, at) : id;
    const marketplace = at > 0 ? id.slice(at + 1) : undefined;
    const inst = installed.get(id);
    const p: PluginInfo = {
      id, name, marketplace,
      root: inst?.root ?? locatePlugin(name, marketplace) ?? undefined,
      version: inst?.version,
      enabled: enabled.get(id) === true,
      hooks: [], mcp: [], files: [], skills: 0, commands: 0, agents: 0,
    };
    if (p.enabled) inspectPlugin(p);
    plugins.push(p);
  }
  return plugins;
}

// ─── Scheduled tasks ────────────────────────────────────────────────────────

const VOLATILE_DIR = /^(?:logs?|output|outputs|history|runs?|state|tmp|cache|results?)$/i;
const VOLATILE_KEY = /^(?:last|next|prev)[A-Z_]|(?:At|Time|Timestamp|Count|Status|State|History|Runs|Result|Duration|Pid)$|^(?:status|state|history|runs|updated|modified|pid)$/;

/** JSON with run-state fields removed, so a task that merely ran does not look modified. */
export function stableTaskJson(v: any): any {
  if (Array.isArray(v)) return v.map(stableTaskJson);
  if (v && typeof v === "object") {
    const o: any = {};
    for (const k of Object.keys(v)) if (!VOLATILE_KEY.test(k)) o[k] = stableTaskJson(v[k]);
    return o;
  }
  return v;
}

function discoverTasks(): Inventory["tasks"] {
  const dir = join(CLAUDE_DIR, "scheduled-tasks");
  const files = walk(dir, {
    depth: 4, max: 500,
    skipDir: (n) => VOLATILE_DIR.test(n),
    match: (n, full) => /\.(?:md|json|txt|ya?ml|toml)$/i.test(n) && !/\.log$/i.test(n) && (statSafe(full)?.size ?? 0) <= 512 * 1024,
  });
  const top = listDir(dir).filter((e) => !e.name.startsWith("."));
  const count = top.filter((e) => e.dir || /\.(?:md|json|ya?ml|toml)$/i.test(e.name)).length;
  const countDir = (d: string) => listDir(join(CLAUDE_DIR, d)).filter((e) => !e.name.startsWith(".")).length;
  return { files, count, daemon: isDir(join(CLAUDE_DIR, "daemon")), jobs: countDir("jobs"), teams: countDir("teams") };
}

function statSafe(p: string) {
  try { return statSync(p); } catch { return null; }
}

// ─── Everything ─────────────────────────────────────────────────────────────

function loadLayer(path: string, label: string, projectRoot?: string): SettingsLayer | null {
  const r = readJson(path);
  if (!r) return null;
  return { path, label, projectRoot, json: r.json, malformed: r.malformed };
}

export function projectName(root: string): string {
  return basename(root) || root;
}

let cached: Inventory | null = null;

export function collectInventory(config: SakshinConfig): Inventory {
  if (cached) return cached;

  const cj = readJson(CLAUDE_JSON);
  const claudeJson = { json: cj?.json ?? null, malformed: cj?.malformed ?? false, present: !!cj };

  // Projects Claude Code has been run in. Only ones that still exist.
  const projSet = new Set<string>();
  const projObj = claudeJson.json?.projects;
  if (projObj && typeof projObj === "object") {
    for (const p of Object.keys(projObj)) if (p.startsWith("/") && p !== HOME && p !== "/" && isDir(p)) projSet.add(resolve(p));
  }
  for (const p of config.projectRoots) if (isDir(p)) projSet.add(p);
  const projects = [...projSet].sort().slice(0, 300);

  // Settings layers
  const settings: SettingsLayer[] = [];
  const add = (l: SettingsLayer | null) => { if (l) settings.push(l); };
  add(loadLayer(join(CLAUDE_DIR, "settings.json"), "settings.json"));
  add(loadLayer(join(CLAUDE_DIR, "settings.local.json"), "settings.local.json"));
  for (const root of projects) {
    add(loadLayer(join(root, ".claude", "settings.json"), `${projectName(root)}/.claude/settings.json`, root));
    add(loadLayer(join(root, ".claude", "settings.local.json"), `${projectName(root)}/.claude/settings.local.json`, root));
  }

  // Hooks from settings
  const hooks: HookRef[] = [];
  for (const l of settings) {
    hooks.push(...parseHooks(l.json?.hooks, { source: l.path, owner: l.label, projectRoot: l.projectRoot }));
  }

  // MCP servers
  const mcp: McpRef[] = [];
  if (claudeJson.json) {
    mcp.push(...parseMcp(claudeJson.json.mcpServers, { scope: "user", source: CLAUDE_JSON }));
    if (projObj && typeof projObj === "object") {
      for (const [p, v] of Object.entries(projObj) as [string, any][]) {
        if (v?.mcpServers && Object.keys(v.mcpServers).length) {
          mcp.push(...parseMcp(v.mcpServers, { scope: "project", source: CLAUDE_JSON, owner: p }));
        }
      }
    }
  }
  const legacy = readJson(join(CLAUDE_DIR, ".mcp.json"));
  if (legacy?.json) mcp.push(...parseMcp(legacy.json, { scope: "legacy", source: join(CLAUDE_DIR, ".mcp.json") }));
  for (const root of projects) {
    const r = readJson(join(root, ".mcp.json"));
    if (r?.json) mcp.push(...parseMcp(r.json, { scope: "repo", source: join(root, ".mcp.json"), owner: root }));
  }

  // Plugins
  const plugins = discoverPlugins(settings);
  for (const p of plugins) {
    if (!p.enabled) continue;
    hooks.push(...p.hooks);
    mcp.push(...p.mcp);
  }

  // Instruction files
  const instructions: InstructionFile[] = [];
  const seen = new Set<string>();
  const addInstr = (path: string, kind: InstructionFile["kind"], group: string) => {
    if (seen.has(path) || !isFile(path)) return;
    seen.add(path);
    instructions.push({ path, kind, group });
  };
  const addTree = (dir: string, kind: InstructionFile["kind"], group: string, depth: number) => {
    for (const f of walk(dir, { depth, max: 800, match: (n) => MD(n) })) addInstr(f, kind, group);
  };
  addInstr(join(CLAUDE_DIR, "CLAUDE.md"), "claude-md", "~/.claude");
  addInstr(join(CLAUDE_DIR, "CLAUDE.local.md"), "claude-md", "~/.claude");
  addTree(join(CLAUDE_DIR, "rules"), "rule", "~/.claude/rules", 3);
  addTree(join(CLAUDE_DIR, "skills"), "skill", "~/.claude/skills", 4);
  addTree(join(CLAUDE_DIR, "commands"), "command", "~/.claude/commands", 3);
  addTree(join(CLAUDE_DIR, "agents"), "agent", "~/.claude/agents", 3);
  for (const root of projects) {
    const g = tilde(root);
    addInstr(join(root, "CLAUDE.md"), "claude-md", g);
    addInstr(join(root, "CLAUDE.local.md"), "claude-md", g);
    addInstr(join(root, ".claude", "CLAUDE.md"), "claude-md", g);
    addTree(join(root, ".claude", "rules"), "rule", g, 3);
    addTree(join(root, ".claude", "skills"), "skill", g, 4);
    addTree(join(root, ".claude", "commands"), "command", g, 3);
    addTree(join(root, ".claude", "agents"), "agent", g, 3);
  }

  const tasks = discoverTasks();
  for (const f of tasks.files) {
    if (!seen.has(f)) { seen.add(f); instructions.push({ path: f, kind: "task", group: "scheduled tasks" }); }
  }

  cached = { projects, settings, hooks, mcp, plugins, instructions, tasks, claudeJson };
  return cached;
}

/** Text an agent would be given from a task file: the whole file, or the prompt-like strings of a JSON one. */
export function taskPromptText(path: string): string | null {
  const raw = safeRead(path, 512 * 1024);
  if (raw === null) return null;
  if (!/\.json$/i.test(path)) return raw;
  try {
    const parts: string[] = [];
    const rec = (v: any, key: string) => {
      if (typeof v === "string") {
        if (/prompt|instruction|command|task|description|message|content|body|script/i.test(key) || v.length > 80) parts.push(v);
      } else if (Array.isArray(v)) v.forEach((x) => rec(x, key));
      else if (v && typeof v === "object") for (const [k, x] of Object.entries(v)) rec(x, k);
    };
    rec(JSON.parse(raw), "");
    return parts.join("\n\n");
  } catch {
    return raw;
  }
}

export function relIn(root: string, path: string): string {
  const r = relative(root, path);
  return r.startsWith("..") ? tilde(path) : r;
}

export { dirname };
