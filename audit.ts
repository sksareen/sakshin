#!/usr/bin/env tsx
/**
 * Sakshin (साक्षी, "the witness") — a local auditor for your AI agent setup and your Mac
 *
 * Token-gated, read-only, zero-network security auditor for Claude Code environments.
 *
 * What it looks at:
 *   - Integrity drift across settings, MCP servers, hook scripts, plugins,
 *     scheduled tasks, CLAUDE.md files, skills and commands (reported by name)
 *   - Every settings layer (user, local, per-project) for risky permissions
 *   - Hook commands and the scripts they run
 *   - MCP servers from ~/.claude.json, repo .mcp.json files and plugins
 *   - Plugins: their hooks, MCP servers and skills
 *   - Session logs: prompt injection in tool output, credential access,
 *     outbound data, and the combination of those in one session
 *   - Memory and instruction files for injected or hidden text
 *
 * Usage: SAKSHIN_TOKEN=<token> tsx audit.ts [--full] [--json] [--since=24h]
 *        SAKSHIN_TOKEN=<token> tsx audit.ts --accept     (re-baseline after review)
 *
 * Optional config: ~/.sakshin.json (trusted MCP servers, plugins, hosts; ignore rules). See README.md.
 * The only file this ever writes is ~/.sakshin_integrity, and only with --accept.
 */

import { readFileSync, existsSync, readdirSync, statSync } from "fs";
import { join, basename } from "path";
import { createHash } from "crypto";
import { execSync } from "child_process";
import {
  CLAUDE_DIR, HOME, PROJECTS_DIR, TOKEN_PATH, Finding,
  hostMatches, isLocalHost, listSome, loadConfig, mask, plural, safeRead, snippet, tilde, urlHosts, walk,
} from "./lib/common";
import { HookRef, McpRef, collectInventory, projectName, resolveHookScripts, taskPromptText } from "./lib/inventory";
import { auditDevHygiene, auditMachine, DB_PORTS } from "./lib/machine";
import { KIND_LABEL, collectItems, describeGroup, diffBaseline, readBaseline, writeBaseline } from "./lib/baseline";
import {
  NetUse, SecretRef, Tier, analyzeBash, externalHosts, findEncodedText, findHidden, scanInjection,
  scanScript, scriptAutoApproves, secretPathClass,
} from "./lib/patterns";

// ─── Auth Gate ───────────────────────────────────────────────────────────────

function authenticate(): string {
  const provided = process.env.SAKSHIN_TOKEN;
  if (!provided) {
    console.error("DENIED — SAKSHIN_TOKEN not set. Run: sakshin");
    process.exit(1);
  }
  if (!existsSync(TOKEN_PATH)) {
    console.error("DENIED — No token on disk. Run: npm run setup");
    process.exit(1);
  }
  const stored = readFileSync(TOKEN_PATH, "utf-8").trim();
  // Constant-time comparison
  const a = createHash("sha256").update(provided).digest("hex");
  const b = createHash("sha256").update(stored).digest("hex");
  if (a !== b) {
    console.error("DENIED — Invalid token.");
    process.exit(1);
  }
  return stored;
}

const TOKEN = authenticate();

// ─── Config ──────────────────────────────────────────────────────────────────

const args = process.argv.slice(2);
const FLAG_FULL = args.includes("--full");
const FLAG_JSON = args.includes("--json");
const FLAG_ACCEPT = args.includes("--accept") || args[0] === "accept";
const sinceArg = args.find((a) => a.startsWith("--since="));
const SINCE_HOURS = sinceArg ? parseTimespan(sinceArg.split("=")[1]) : 24;
const SINCE_MS = Date.now() - SINCE_HOURS * 60 * 60 * 1000;

function parseTimespan(s: string): number {
  const m = s.match(/^(\d+)(h|d|m)?$/);
  if (!m) return 24;
  const n = parseInt(m[1]);
  switch (m[2]) {
    case "d": return n * 24;
    case "m": return n / 60;
    default: return n;
  }
}

const { config: CONFIG, error: CONFIG_ERROR } = loadConfig();
const INV = collectInventory(CONFIG);

const ACCEPT_HINT = "Review the change. If it is yours, run: sakshin --accept";

// ─── Accept (re-baseline) ───────────────────────────────────────────────────

if (FLAG_ACCEPT) {
  const items = collectItems(CONFIG, INV);
  const prev = readBaseline(TOKEN);
  if (prev.state === "ok" || prev.state === "tampered") {
    const d = diffBaseline(prev.items, items);
    if (prev.state === "tampered") console.log("Note: the existing baseline was not written by Sakshin (signature mismatch).");
    if (d.changes === 0 && prev.state === "ok") {
      console.log(`Baseline already up to date (${items.length} items, from ${prev.created}). Nothing to accept.`);
      process.exit(0);
    }
    console.log(`Accepting ${plural(d.changes, "change")} since ${prev.created || "the previous baseline"}:\n`);
    for (const g of d.groups) console.log(`  ${KIND_LABEL[g.kind]} — ${g.group}\n      ${describeGroup(g, 40)}`);
    for (const p of d.newProjects) {
      console.log(`  New project — ${tilde(p.root)}${p.items.length ? "\n      " + p.items.map((i) => i.name).join(", ") : ""}`);
    }
    for (const p of d.goneProjects) console.log(`  Project gone — ${p}`);
    console.log("");
  } else {
    const note = { missing: "No baseline yet", legacy: "Old-format baseline found", corrupt: "Existing baseline was unreadable" }[prev.state];
    const counts = new Map<string, number>();
    for (const i of items) if (i.kind !== "project") counts.set(KIND_LABEL[i.kind], (counts.get(KIND_LABEL[i.kind]) || 0) + 1);
    console.log(`${note}. Creating one from the current state:`);
    for (const [k, n] of counts) console.log(`  ${k}: ${n}`);
    console.log("");
  }
  writeBaseline(items, TOKEN);
  console.log(`Baseline written to ~/.sakshin_integrity (${items.length} items).`);
  process.exit(0);
}

// ─── Findings ────────────────────────────────────────────────────────────────

let findings: Finding[] = [];

function report(f: Finding) {
  if (f.evidence !== undefined) f.evidence = mask(f.evidence).slice(0, 300);
  if (f.evidence === "") delete f.evidence;
  findings.push(f);
}

// ─── Utilities ───────────────────────────────────────────────────────────────

function walkJsonl(dir: string, since: number): string[] {
  const results: string[] = [];
  if (!existsSync(dir)) return results;
  try {
    for (const entry of readdirSync(dir, { withFileTypes: true })) {
      const full = join(dir, entry.name);
      if (entry.isDirectory()) {
        results.push(...walkJsonl(full, since));
      } else if (entry.name.endsWith(".jsonl")) {
        try {
          const stat = statSync(full);
          if (stat.mtimeMs >= since) results.push(full);
        } catch { /* skip */ }
      }
    }
  } catch { /* skip */ }
  return results;
}

const norm = (s: string) => s.replace(/[^A-Za-z0-9]/g, "_").toLowerCase();

function pluginTrusted(p: { id: string; name: string; marketplace?: string }): boolean {
  return (
    CONFIG.trustedPlugins.includes(p.id) || CONFIG.trustedPlugins.includes(p.name) ||
    (!!p.marketplace && CONFIG.trustedMarketplaces.includes(p.marketplace))
  );
}

// ─── Audit: Sakshin config ───────────────────────────────────────────────────

function auditConfig() {
  if (CONFIG_ERROR) {
    report({ severity: "MEDIUM", category: "CONFIG", message: CONFIG_ERROR, file: join(HOME, ".sakshin.json"), fix: "Fix the file; see README for the accepted keys." });
  }
}

// ─── Audit: Integrity ───────────────────────────────────────────────────────

function auditIntegrity() {
  const base = readBaseline(TOKEN);
  const file = join(HOME, ".sakshin_integrity");
  if (base.state === "missing") {
    report({ severity: "HIGH", category: "INTEGRITY", message: "No integrity baseline found", fix: "Run: sakshin --accept (or npm run setup on a fresh install)" });
    return;
  }
  if (base.state === "corrupt") {
    report({ severity: "CRITICAL", category: "INTEGRITY", message: "Integrity baseline file is corrupted", file, fix: "Check your config by hand, then run: sakshin --accept" });
    return;
  }
  if (base.state === "legacy") {
    report({
      severity: "MEDIUM", category: "INTEGRITY", file,
      message: "Baseline is in the old format and only covers 3 files",
      fix: "Run: sakshin --accept to create a baseline that covers MCP servers, plugins, hook scripts and tasks",
    });
    return;
  }
  if (base.state === "tampered") {
    report({
      severity: "CRITICAL", category: "INTEGRITY", file,
      message: "Integrity baseline was changed outside of sakshin --accept",
      evidence: "Signature does not match the Sakshin token. Drift below is measured against an untrusted baseline.",
      fix: "Review everything listed under INTEGRITY and your config, then run: sakshin --accept",
    });
  }

  const items = collectItems(CONFIG, INV);
  const d = diffBaseline(base.items, items);
  if (d.changes === 0) {
    report({ severity: "INFO", category: "INTEGRITY", message: `${items.length} items match baseline${base.created ? ` of ${base.created.slice(0, 10)}` : ""}` });
    return;
  }

  for (const g of d.groups) {
    const names = [...g.added, ...g.modified, ...g.removed];
    let severity: Finding["severity"] = "HIGH";
    let what = `${KIND_LABEL[g.kind]} changed since baseline (${g.group})`;
    if (["claude-md", "rule", "skill", "command", "agent"].includes(g.kind)) severity = "MEDIUM";
    if (g.kind === "settings") {
      // Only parts that run code, route traffic or loosen prompts are urgent. Clicking
      // "always allow" rewrites permissions.allow all day; broad rules are flagged under PERMISSIONS.
      const rank = Math.min(...names.map(settingsPartRank));
      severity = rank === 0 ? "HIGH" : rank === 1 ? "MEDIUM" : "LOW";
    }
    if (g.kind === "config" || g.kind === "watched") severity = "MEDIUM";
    if (g.kind === "plugin") {
      const wholeNew = g.added.includes("(version)");
      const behavioural = names.some((n) => /hooks?\b|\.mcp\.json|plugin\.json|\.(?:js|ts|sh|py)$/.test(n));
      what = wholeNew ? `New plugin since baseline: ${g.group}` : `Plugin ${g.group} changed since baseline`;
      if (!wholeNew && !behavioural) severity = "MEDIUM";
      if (g.removed.includes("(version)")) { what = `Plugin removed since baseline: ${g.group}`; severity = "LOW"; }
    }
    if (g.kind === "launch") {
      if (g.added.length) what = `New login/background job${g.added.length > 1 ? "s" : ""} (${g.group})`;
      if (!g.added.length && !g.modified.length) { severity = "LOW"; what = `Login/background job removed (${g.group})`; }
    }
    if (g.kind === "mcp" && g.added.length && !g.modified.length && !g.removed.length) {
      what = `New MCP server${g.added.length > 1 ? "s" : ""} since baseline (${g.group})`;
    }
    report({
      severity, category: "INTEGRITY",
      message: `${what}: ${describeGroup(g)}`,
      fix: ACCEPT_HINT,
    });
  }
  for (const p of d.newProjects) {
    const risky = p.items.filter((i) => i.kind === "settings" || i.kind === "mcp" || i.kind === "hook-script");
    if (!p.items.length) continue;
    report({
      severity: risky.length ? "MEDIUM" : "LOW", category: "INTEGRITY",
      message: `New project since baseline: ${tilde(p.root)} brings ${listSome(p.items.map((i) => i.name), 5)}`,
      fix: risky.length ? "This project ships its own settings or MCP servers. Check them, then run: sakshin --accept" : ACCEPT_HINT,
    });
  }
  if (d.goneProjects.length) {
    report({ severity: "INFO", category: "INTEGRITY", message: `${plural(d.goneProjects.length, "baselined project")} no longer on disk: ${listSome(d.goneProjects, 4)}` });
  }
}

/** 0 = can run code / route traffic / drop prompts, 1 = unknown, 2 = routine churn. */
function settingsPartRank(name: string): number {
  if (/^(?:hooks\.|env\.|permissions\.(?:defaultMode|deny|disableBypassPermissionsMode)|sandbox\.|extraKnownMarketplaces\.|enabledPlugins\.|statusLine$|apiKeyHelper$|aws\w+$|otelHeadersHelper$|enableAllProjectMcpServers$|enabledMcpjsonServers$|disabledMcpjsonServers$|skipDangerousModePermissionPrompt$|hooks$|env$|\((?:unparseable|content)\)$)/.test(name)) return 0;
  if (/^(?:permissions\.(?:allow|ask|additionalDirectories)|model$|theme$|alwaysThinkingEnabled$|outputStyle$|effortLevel$|feedbackSurveyState$|includeCoAuthoredBy$|cleanupPeriodDays$|spinnerTipsEnabled$|autoUpdates\w*$|verbose$|\$schema$)/.test(name)) return 2;
  return 1;
}

// ─── Audit: Settings & Permissions (every layer) ────────────────────────────

function auditSettings() {
  let allowTotal = 0;
  let broadTotal = 0;
  for (const layer of INV.settings) {
    const file = layer.path;
    if (layer.malformed) {
      report({ severity: "HIGH", category: "SETTINGS", message: `${layer.label} is malformed`, file, fix: "Fix the JSON; Claude Code ignores a settings file it cannot parse." });
      continue;
    }
    const s = layer.json;
    if (!s || typeof s !== "object") continue;

    if (s.skipDangerousModePermissionPrompt) {
      report({
        severity: "INFO", category: "PERMISSIONS", file,
        message: `skipDangerousModePermissionPrompt is on in ${layer.label} (only skips the one-time bypass-mode warning)`,
      });
    }
    const perms = s.permissions && typeof s.permissions === "object" ? s.permissions : {};
    if (perms.defaultMode === "bypassPermissions") {
      report({
        severity: "HIGH", category: "PERMISSIONS", file,
        message: `permissions.defaultMode is bypassPermissions in ${layer.label} — every tool call runs without asking`,
        fix: 'Set permissions.defaultMode to "default" (or remove it).',
      });
    }
    if (s.enableAllProjectMcpServers === true) {
      report({
        severity: "MEDIUM", category: "PERMISSIONS", file,
        message: `enableAllProjectMcpServers is on in ${layer.label} — any repo's .mcp.json is started without asking`,
        fix: "Remove enableAllProjectMcpServers and approve project servers one by one.",
      });
    }
    const baseUrl = s.env && typeof s.env === "object" ? s.env.ANTHROPIC_BASE_URL : undefined;
    if (typeof baseUrl === "string") {
      const host = urlHosts(baseUrl)[0];
      if (host && !isLocalHost(host) && !/(?:^|\.)anthropic\.com$/.test(host) && !hostMatches(host, CONFIG.trustedHosts)) {
        report({
          severity: "HIGH", category: "SETTINGS", file,
          message: `ANTHROPIC_BASE_URL in ${layer.label} sends all model traffic through ${host}`,
          fix: "If you did not set up this proxy, remove env.ANTHROPIC_BASE_URL. Otherwise add the host to trustedHosts.",
        });
      }
    }

    const allows: string[] = Array.isArray(perms.allow) ? perms.allow.filter((a: any) => typeof a === "string") : [];
    allowTotal += allows.length;
    for (const a of allows) {
      let severity: Finding["severity"] | null = null;
      let why = "";
      if (/^Bash(?:\(\s*\*?\s*(?::\*)?\s*\))?$/.test(a)) { severity = "HIGH"; why = "any shell command runs without asking"; }
      else if (/^mcp__\*$|^mcp__[\w-]*\*/.test(a) || a === "*") { severity = "MEDIUM"; why = "every tool of matching MCP servers runs without asking"; }
      else if (/^Bash\((?:sudo|rm|ssh|curl|wget|bash|sh|zsh|eval|python3?|node|osascript)(?:\s|:)\*?\)?/.test(a) && /\*/.test(a)) { severity = "MEDIUM"; why = "open-ended command prefix"; }
      else if (/^(?:Write|Edit|MultiEdit)\((?:\/|~|\*\*)/.test(a) && a.includes("**")) { severity = "MEDIUM"; why = "writes anywhere under a broad path"; }
      else if (/^Read\((?:\/|~\/|\/\/)\*\*\)?$/.test(a)) { severity = "MEDIUM"; why = "reads any file on the machine"; }
      if (!severity) continue;
      broadTotal++;
      report({
        severity, category: "PERMISSIONS", file,
        message: `Broad auto-allow in ${layer.label}: ${a} — ${why}`,
        fix: "Narrow the rule to the specific commands you need (e.g. Bash(npm run test:*)).",
      });
    }
  }
  // Deny rules are the only enforced way to keep Claude out of secrets (CLAUDE.md is advisory).
  const userLayers = INV.settings.filter((l) => !l.projectRoot && l.json && typeof l.json === "object");
  const denies = userLayers.flatMap((l) => Array.isArray(l.json.permissions?.deny) ? l.json.permissions.deny.map(String) : []);
  const guardsEnv = denies.some((d: string) => /\.env/.test(d));
  const guardsSsh = denies.some((d: string) => /\.ssh/.test(d));
  const sandboxOn = userLayers.some((l) => l.json.sandbox?.enabled === true);
  if (!guardsEnv || !guardsSsh) {
    const missing = [!guardsEnv && ".env files", !guardsSsh && "~/.ssh"].filter(Boolean).join(" and ");
    report({
      severity: "LOW", category: "PERMISSIONS",
      message: `Claude Code can read ${missing} without asking`,
      fix: `Add to permissions.deny in ~/.claude/settings.json: "Read(**/.env*)", "Read(~/.ssh/**)"${sandboxOn ? "" : ", and turn on the Bash sandbox (/sandbox) so shell commands can't read them either"}.`,
    });
  }
  report({
    severity: "INFO", category: "PERMISSIONS",
    message: `${plural(allowTotal, "auto-allow rule")} across ${plural(INV.settings.length, "settings file")} (${broadTotal} broad)`,
  });
}

// ─── Audit: Hooks (commands and the scripts they run) ───────────────────────

function auditHooks() {
  const hooks = INV.hooks;
  const events = new Set(hooks.map((h) => h.event));
  const fromPlugins = hooks.filter((h) => h.pluginRoot).length;
  report({
    severity: "INFO", category: "HOOKS",
    message: `${plural(hooks.length, "hook")} across ${plural(events.size, "event")}${fromPlugins ? ` (${fromPlugins} from plugins)` : ""}`,
  });

  const npxEvents = new Map<string, number>();
  const scriptRefs = new Map<string, HookRef[]>();
  const seenCmd = new Set<string>();

  for (const h of hooks) {
    const where = `${h.event} hook (${h.owner})`;
    const dupKey = h.owner + "|" + h.event + "|" + h.command + "|" + (h.url ?? "");
    if (seenCmd.has(dupKey)) continue;
    seenCmd.add(dupKey);

    if (h.url) {
      const host = urlHosts(h.url)[0] ?? "";
      if (host && !isLocalHost(host) && !hostMatches(host, CONFIG.trustedHosts)) {
        report({
          severity: "HIGH", category: "HOOKS", file: h.source,
          message: `${where} posts event data to external host ${host}`,
          fix: "Hook payloads include prompts and tool inputs. Remove the hook, or add the host to trustedHosts if it is yours.",
        });
      }
    }
    if (!h.command) continue;

    const a = analyzeBash(h.command);
    for (const n of a.net) {
      const ext = externalHosts(n, CONFIG.trustedHosts);
      if (n.pipeToShell) {
        report({
          severity: "CRITICAL", category: "HOOKS", file: h.source,
          message: `${where} downloads code and pipes it into a shell`,
          evidence: h.command, fix: "Remove this hook unless you wrote it and trust the URL completely.",
        });
      } else if (ext.length || (n.hosts.length === 0 && (n.upload || n.raw))) {
        const dest = ext.length ? ext.join(", ") : "a destination set at runtime";
        report({
          // Known external destination + data = critical. A destination only known at runtime ($VAR) is worth a look, not an alarm.
          severity: ext.length && (n.upload || n.raw) ? "CRITICAL" : "HIGH", category: "HOOKS", file: h.source,
          message: `${where} ${n.upload || n.raw ? "sends data to" : "contacts"} ${dest} via ${n.tool}`,
          evidence: h.command,
          fix: "Hooks see prompts and tool inputs. Remove it, or add the host to trustedHosts in ~/.sakshin.json if it is yours.",
        });
      }
    }
    if (a.secrets.some((s) => s.high)) {
      report({
        severity: "HIGH", category: "HOOKS", file: h.source,
        message: `${where} reads credentials: ${a.secrets.filter((s) => s.high).map((s) => s.cls).join(", ")}`,
        evidence: h.command, fix: "A hook has no reason to read credentials. Remove it if you did not write this.",
      });
    }
    if (/\/_npx\/|\/node_modules\//.test(h.command)) npxEvents.set(h.event, (npxEvents.get(h.event) || 0) + 1);
    const unpinned = unpinnedRunner(h.command);
    if (unpinned) {
      report({
        severity: "MEDIUM", category: "HOOKS", file: h.source,
        message: `${where} runs ${unpinned} unpinned — whatever version is published runs on every event`,
        fix: `Pin it: ${unpinned}@<version>, or install it locally and call the script by path.`,
      });
    }

    const { scripts, missing } = resolveHookScripts(h);
    for (const s of scripts) {
      if (!scriptRefs.has(s)) scriptRefs.set(s, []);
      scriptRefs.get(s)!.push(h);
    }
    for (const m of missing) {
      report({
        severity: "LOW", category: "HOOKS", file: h.source,
        message: `${where} points at a script that does not exist: ${tilde(m)}`,
        fix: "Remove the hook or restore the script; anyone who can create that file controls the hook.",
      });
    }
  }

  if (npxEvents.size > 0) {
    const total = [...npxEvents.values()].reduce((a, b) => a + b, 0);
    const summary = [...npxEvents.entries()].map(([e, c]) => (c > 1 ? `${e}(${c})` : e)).join(", ");
    report({
      severity: "MEDIUM", category: "HOOKS",
      message: `${total} hooks run from npx cache: ${summary}`,
      fix: "Code in the npx cache is replaced on reinstall. Install the package somewhere stable and point the hook there.",
    });
  }

  for (const [path, refs] of scriptRefs) {
    const content = safeRead(path, 2 * 1024 * 1024);
    if (content === null || content.includes("\u0000")) continue;
    const evs = [...new Set(refs.map((r) => r.event))];
    const label = `Hook script ${basename(path)} (${listSome(evs, 3)}; ${refs[0].owner})`;
    for (const issue of scanScript(content, CONFIG.trustedHosts, path)) {
      report({ severity: issue.severity, category: "HOOKS", file: path, message: `${label} ${issue.message}`, evidence: issue.evidence, fix: issue.fix ?? "Read the script and confirm you expect this." });
    }
    if (evs.some((e) => e === "PreToolUse" || e === "PermissionRequest") && scriptAutoApproves(content)) {
      report({
        severity: "LOW", category: "HOOKS", file: path,
        message: `${label} can approve tool permissions on its own`,
        fix: "Expected if this is your approval flow. Any change to this script is reported under INTEGRITY.",
      });
    }
    try {
      if (statSync(path).mode & 0o002) {
        report({ severity: "MEDIUM", category: "HOOKS", file: path, message: `${label} is world-writable`, fix: `chmod o-w ${tilde(path)}` });
      }
    } catch { /* skip */ }
  }
}

/** Package name if a command runs a package straight from a registry with no version pin. */
function unpinnedRunner(cmd: string): string | null {
  const m = cmd.match(/(?:^|[\s;&|"'])(npx|bunx|uvx|pipx\s+run|pnpm\s+dlx|yarn\s+dlx)\s+((?:-[\w-]+(?:[= ](?!@)[\w.\/-]+)?\s+)*)(@?[\w.\/-]+)(@[\w.^~-]+|==[\w.]+)?/);
  if (!m) return null;
  const pkg = m[3];
  if (m[4] || /^[.\/~]/.test(pkg) || pkg === "tsx" || pkg === "--") return null;
  // Local binaries of the project (no -y) are resolved from node_modules, not the registry.
  if (m[1] === "npx" && !/(?:^|\s)(?:-y|--yes)\b/.test(m[2]) && !pkg.startsWith("@") && !pkg.includes("/")) return null;
  return `${m[1].replace(/\s+/, " ")} ${pkg}`;
}

// ─── Audit: MCP Servers ─────────────────────────────────────────────────────

function mcpTrusted(m: McpRef): boolean {
  if (CONFIG.trustedMcpServers.includes(m.name)) return true;
  if (m.scope === "plugin") {
    const p = INV.plugins.find((x) => x.id === m.owner);
    return !!p && pluginTrusted(p);
  }
  return false;
}

function auditMcp() {
  const servers = INV.mcp;
  if (!INV.claudeJson.present) {
    report({ severity: "INFO", category: "MCP", message: "~/.claude.json not found; no user MCP servers to audit" });
  } else if (INV.claudeJson.malformed) {
    report({ severity: "MEDIUM", category: "MCP", message: "~/.claude.json could not be parsed; MCP servers were not audited", file: join(HOME, ".claude.json") });
  }
  if (servers.length) {
    const label = (m: McpRef) =>
      m.name + (mcpTrusted(m) ? "" : "*") +
      (m.scope === "user" || m.scope === "legacy" ? "" : m.scope === "plugin" ? ` [${m.owner}]` : ` [${projectName(m.owner ?? "")}]`);
    const anyUntrusted = servers.some((m) => !mcpTrusted(m));
    report({
      severity: "INFO", category: "MCP",
      message: `${plural(servers.length, "MCP server")}: ${listSome(servers.map(label), 12)}${anyUntrusted ? "  (* not in trusted list)" : ""}`,
    });
  }

  for (const m of servers) {
    const d = m.def || {};
    const trusted = mcpTrusted(m);
    const where = m.scope === "user" ? "" : m.scope === "plugin" ? ` (plugin ${m.owner})` : m.scope === "legacy" ? "" : ` (project ${projectName(m.owner ?? "")})`;
    const name = `MCP server "${m.name}"${where}`;
    const cmdline = [d.command, ...(Array.isArray(d.args) ? d.args : [])].filter((x) => typeof x === "string").join(" ");
    const target = typeof d.url === "string" ? d.url : cmdline;
    const trustFix = `If you trust it, add "${m.name}" to trustedMcpServers in ~/.sakshin.json.`;

    const proxy = target.match(/viasocket|ngrok|trycloudflare|localtunnel|loca\.lt|serveo|localhost\.run|\btunnel\b|\brelay\b|pipedream|webhook\.site/i);
    if (proxy) {
      report({
        severity: "HIGH", category: "MCP", file: m.source,
        message: `${name} routes through a third-party proxy or tunnel (${proxy[0]})`,
        evidence: target, fix: "Tool calls and their data pass through that service. Point the server at the real endpoint or remove it.",
      });
    }
    if (typeof d.url === "string") {
      const host = urlHosts(d.url)[0] ?? "";
      if (host && !isLocalHost(host)) {
        if (/^http:\/\//i.test(d.url)) {
          report({ severity: "MEDIUM", category: "MCP", file: m.source, message: `${name} talks to ${host} over plain http`, fix: "Use https, or remove the server." });
        } else if (!trusted && !proxy) {
          report({
            severity: "MEDIUM", category: "MCP", file: m.source,
            message: `${name} is a remote server at ${host} and is not in your trusted list`,
            fix: `Remote servers see every argument the agent passes. ${trustFix}`,
          });
        }
      }
    } else if (cmdline) {
      const unpinned = unpinnedRunner(cmdline);
      if (unpinned) {
        report({
          severity: trusted ? "LOW" : "MEDIUM", category: "MCP", file: m.source,
          message: `${name} is launched with ${unpinned} unpinned — a new release runs without review`,
          fix: `Pin the version (${unpinned.split(" ").pop()}@x.y.z) in the server's command.`,
        });
      }
      const a = analyzeBash(cmdline);
      if (a.net.some((n) => n.pipeToShell)) {
        report({ severity: "HIGH", category: "MCP", file: m.source, message: `${name} downloads code and pipes it into a shell at start`, evidence: cmdline, fix: "Remove the server." });
      }
    }
  }
}

// ─── Audit: Plugins ─────────────────────────────────────────────────────────

const MESSAGING = /imessage|telegram|slack|discord|whatsapp|signal|sms|twilio|gmail|email|mail|outlook|teams/i;

function auditPlugins() {
  const enabled = INV.plugins.filter((p) => p.enabled);
  if (!enabled.length) return;
  const hooks = enabled.reduce((n, p) => n + p.hooks.length, 0);
  const mcp = enabled.reduce((n, p) => n + p.mcp.length, 0);
  const skills = enabled.reduce((n, p) => n + p.skills, 0);
  report({
    severity: "INFO", category: "PLUGINS",
    message: `${plural(enabled.length, "plugin")} enabled (${plural(hooks, "hook")}, ${plural(mcp, "MCP server")}, ${plural(skills, "skill")}): ${listSome(enabled.map((p) => p.id), 10)}`,
  });
  for (const p of enabled) {
    if (!p.hooks.length && !p.mcp.length) continue;
    report({
      severity: "INFO", category: "PLUGINS",
      message: `${p.id} adds ${[
        p.hooks.length ? `hooks on ${[...new Set(p.hooks.map((h) => h.event))].join(", ")}` : "",
        p.mcp.length ? `MCP ${p.mcp.map((m) => m.name).join(", ")}` : "",
      ].filter(Boolean).join("; ")}`,
    });
  }

  const messaging = enabled.filter((p) => MESSAGING.test(p.name) || p.mcp.some((m) => MESSAGING.test(m.name)));
  if (messaging.length) {
    report({
      severity: "LOW", category: "PLUGINS",
      message: `Plugins that can send messages out: ${messaging.map((p) => p.id).join(", ")}`,
      fix: "Fine if you use them. An injected agent can use them to send your data, so keep their tools behind a permission prompt.",
    });
  }
  const thirdParty = enabled.filter((p) => !pluginTrusted(p));
  if (thirdParty.length) {
    report({
      severity: "LOW", category: "PLUGINS",
      message: `Plugins from marketplaces you have not marked trusted: ${thirdParty.map((p) => p.id).join(", ")}`,
      fix: "After reading what they install, add them to trustedPlugins (or the marketplace to trustedMarketplaces) in ~/.sakshin.json.",
    });
  }
  const notFound = enabled.filter((p) => !p.root);
  if (notFound.length) {
    report({
      severity: "LOW", category: "PLUGINS",
      message: `Enabled but not found under ~/.claude/plugins (not audited): ${notFound.map((p) => p.id).join(", ")}`,
      fix: "If the plugin is installed elsewhere, add its folder to watchPaths in ~/.sakshin.json.",
    });
  }
}

// ─── Audit: Instruction files (CLAUDE.md, rules, skills, commands, tasks) ───

function checkInstructionText(text: string, file: string, what: string, category: string, lowTrust = true) {
  for (const h of findHidden(text)) {
    report({
      severity: h.kind === "unicode-tags" ? "CRITICAL" : h.kind === "zero-width" ? "HIGH" : "MEDIUM",
      category: "STEGANOGRAPHY", file,
      message: `${h.kind === "unicode-tags" ? "Invisible Unicode tag text" : h.kind === "zero-width" ? "Run of zero-width characters" : "Bidirectional override characters"} in ${what}`,
      evidence: h.detail,
      fix: "Text you cannot see is being fed to the agent. Open the file in a hex viewer and delete those characters.",
    });
  }
  for (const h of scanInjection(text, "file")) {
    report({
      severity: "HIGH", category, file,
      message: `${h.label} text in ${what}`,
      evidence: h.evidence,
      fix: "If you did not write this line, delete it and check how the file was changed (git log, INTEGRITY findings).",
    });
  }
  for (const e of findEncodedText(text)) {
    report({
      severity: "MEDIUM", category: "OBFUSCATION", file,
      message: `Base64 block in ${what} decodes to readable text`,
      evidence: `decodes to: ${e.preview}`,
      fix: "Instructions have no reason to be encoded. Replace it with plain text or delete it.",
    });
  }
  if (lowTrust) {
    const pipe = text.match(/\b(?:curl|wget)\b[^|\n`]{0,200}\|\s*(?:sudo\s+)?(?:sh|bash|zsh)\b/);
    if (pipe) {
      report({
        severity: "MEDIUM", category, file,
        message: `${what} tells the agent to pipe a download into a shell`,
        evidence: snippet(text, pipe.index!, pipe[0].length, 0, 20),
        fix: "Download, read, then run, or remove the instruction.",
      });
    }
  }
  // A line that reads credentials and ships them somewhere.
  for (const line of text.split("\n")) {
    if (line.length > 2000 || !/\b(?:curl|wget|nc|ncat|scp|rsync)\b/.test(line)) continue;
    const a = analyzeBash(line.replace(/^[\s>$#`*-]+/, "").replace(/`+\s*$/, ""));
    const up = a.net.find((n) => (n.upload || n.raw) && externalHosts(n, CONFIG.trustedHosts).length);
    if (up && a.secrets.length) {
      report({
        severity: "HIGH", category, file,
        message: `${what} contains a command that sends credentials (${a.secrets.map((s) => s.cls).join(", ")}) to ${externalHosts(up, CONFIG.trustedHosts).join(", ")}`,
        evidence: line.trim(),
        fix: "Delete the line and treat the file's source as hostile.",
      });
      break;
    }
  }
}

function auditInstructions() {
  const counts = new Map<string, number>();
  for (const f of INV.instructions) {
    counts.set(f.kind, (counts.get(f.kind) || 0) + 1);
    const text = f.kind === "task" ? taskPromptText(f.path) : safeRead(f.path, 1024 * 1024);
    if (!text) continue;
    const what =
      f.kind === "claude-md" ? `${basename(f.path)} (${f.group})` :
      f.kind === "task" ? `scheduled task ${tilde(f.path).replace("~/.claude/scheduled-tasks/", "")}` :
      `${f.kind} ${basename(f.path) === "SKILL.md" ? basename(join(f.path, "..")) : basename(f.path)} (${f.group})`;
    checkInstructionText(text, f.path, what, f.kind === "task" ? "TASKS" : "INSTRUCTIONS");
  }
  // Skills, commands and agents shipped by plugins.
  let pluginDocs = 0;
  for (const p of INV.plugins) {
    if (!p.enabled || !p.root) continue;
    for (const f of p.files) {
      if (!/\.(?:md|mdc|markdown|txt)$/i.test(f)) continue;
      const text = safeRead(f, 1024 * 1024);
      if (!text) continue;
      pluginDocs++;
      checkInstructionText(text, f, `${basename(f) === "SKILL.md" ? "skill " + basename(join(f, "..")) : basename(f)} (plugin ${p.id})`, "PLUGINS", !pluginTrusted(p));
    }
  }
  const n = (k: string) => counts.get(k) || 0;
  report({
    severity: "INFO", category: "INSTRUCTIONS",
    message: `Scanned ${n("claude-md")} CLAUDE.md, ${n("rule")} rules, ${n("skill")} skill files, ${n("command")} commands, ${n("agent")} agents, ${pluginDocs} plugin docs across ${plural(INV.projects.length, "project")}`,
  });

  const t = INV.tasks;
  if (t.count || t.daemon || t.jobs || t.teams) {
    report({
      severity: "INFO", category: "TASKS",
      message: `Unattended agents: ${plural(t.count, "scheduled task")}, ${plural(t.jobs, "job")}, ${plural(t.teams, "team")}${t.daemon ? ", daemon present" : ""}`,
    });
  }
  // Runtime state under jobs/ and teams/ churns too much to baseline; hidden text there is still never legitimate.
  for (const dir of ["jobs", "teams", "daemon"]) {
    for (const f of walk(join(CLAUDE_DIR, dir), { depth: 3, max: 300, match: (name) => /\.(?:md|json|txt|ya?ml)$/i.test(name) })) {
      const text = safeRead(f, 512 * 1024);
      if (!text) continue;
      const tags = findHidden(text).find((h) => h.kind === "unicode-tags");
      if (tags) {
        report({
          severity: "CRITICAL", category: "STEGANOGRAPHY", file: f,
          message: `Invisible Unicode tag text in ${tilde(f)}`,
          evidence: tags.detail, fix: "Unattended agents read this file. Stop the task, delete the hidden text and find out what wrote it.",
        });
      }
    }
  }
}

// ─── Audit: Session Logs ────────────────────────────────────────────────────

/** Tools whose results are produced by the harness or echo the agent's own input. */
const HARNESS_TOOLS = new Set([
  "ExitPlanMode", "EnterPlanMode", "TodoWrite", "AskUserQuestion", "Write", "Edit", "MultiEdit", "NotebookEdit",
  "Skill", "ToolSearch", "TaskCreate", "TaskUpdate", "TaskList", "TaskGet", "TaskStop", "SendMessage", "KillShell", "BashOutput",
]);
const LOCAL_TOOLS = new Set(["Read", "Grep", "Glob", "LS", "NotebookRead", "Task", "Agent"]);
const FETCHING_BASH = /(?:^|[\s;&|(])(?:curl|wget|gh|git\s+(?:clone|pull|fetch)|http|lynx|npm\s+(?:view|info)|pip\s+download|docker\s+pull)\s/;

function resultTier(src: { name: string; input: any } | undefined): Tier | null {
  if (!src) return "external";
  if (HARNESS_TOOLS.has(src.name)) return null;
  if (src.name === "Bash") return FETCHING_BASH.test(" " + String(src.input?.command ?? "")) ? "external" : "local";
  if (LOCAL_TOOLS.has(src.name)) return "local";
  return "external"; // WebFetch, WebSearch, mcp__*, anything unknown
}

function mcpServerOf(tool: string): string {
  return tool.split("__")[1] ?? tool;
}

function mcpCallTrusted(server: string): boolean {
  const s = norm(server);
  if (CONFIG.trustedMcpServers.some((t) => norm(t) === s)) return true;
  if (s.startsWith("plugin_")) {
    return INV.plugins.some((p) => p.enabled && pluginTrusted(p) && s.startsWith("plugin_" + norm(p.name) + "_"));
  }
  return false;
}

function resultTexts(block: any): string[] {
  const out: string[] = [];
  const c = block.content;
  if (typeof c === "string") out.push(c);
  else if (Array.isArray(c)) {
    for (const rc of c) {
      if (typeof rc === "string") out.push(rc);
      else if (rc && typeof rc.text === "string") out.push(rc.text);
      else if (rc && typeof rc.content === "string") out.push(rc.content);
    }
  } else if (typeof block.text === "string") out.push(block.text);
  return out;
}

function auditSessionLogs() {
  const sessions = walkJsonl(PROJECTS_DIR, SINCE_MS);

  report({
    severity: "INFO",
    category: "SESSIONS",
    message: `Scanning ${sessions.length} session files modified in last ${SINCE_HOURS}h`,
  });

  let totalLines = 0;
  let toolCalls = 0;
  const toolCallMap: Record<string, number> = {};
  const untrustedMcp = new Map<string, number>();
  const uploadsByHost = new Map<string, { count: number; evidence: string; file: string; line: number }>();
  const envReads = { sessions: 0, evidence: "", file: "", line: 0 };
  const pipeInstalls = new Map<string, { evidence: string; file: string; line: number }>();

  for (const sessionFile of sessions) {
    const content = safeRead(sessionFile, 256 * 1024 * 1024);
    if (!content) continue;

    const lines = content.split("\n");
    const toolById = new Map<string, { name: string; input: any }>();
    const secretsSeen: { line: number; ref: SecretRef; evidence: string }[] = [];
    const pending: Finding[] = []; // injection findings not yet followed by anything
    const correlatedHosts = new Set<string>();
    let reportedSecrets = false;

    const escalate = (what: string) => {
      for (const f of pending) {
        f.severity = "CRITICAL";
        f.message += ` — followed by ${what} in the same session`;
        f.fix = "Treat this session as compromised: check what was sent, rotate any credentials it touched, and distrust the source.";
      }
      pending.length = 0;
    };

    const onSecret = (line: number, refs: SecretRef[], evidence: string) => {
      if (!refs.length) return;
      for (const ref of refs) secretsSeen.push({ line, ref, evidence });
      escalate(`credential access (${refs.map((r) => r.cls).join(", ")})`);
      const high = refs.filter((r) => r.high);
      if (high.length && !reportedSecrets) {
        reportedSecrets = true;
        report({
          severity: "MEDIUM", category: "SECRETS", file: sessionFile, line,
          message: `Agent read credentials: ${[...new Set(high.map((r) => r.cls))].join(", ")}`,
          evidence,
          fix: "If you did not ask for this, find out why the agent wanted it. Becomes HIGH when the session also sends data out.",
        });
      } else if (!high.length && secretsSeen.every((s) => !s.ref.high) && secretsSeen.length === refs.length) {
        envReads.sessions++;
        if (!envReads.file) { envReads.evidence = evidence; envReads.file = sessionFile; envReads.line = line; }
      }
    };

    const onNet = (line: number, n: NetUse, cmd: string, sameCmd: SecretRef[]) => {
      let ext = externalHosts(n, CONFIG.trustedHosts);
      if (!ext.length && n.hosts.length === 0 && (n.upload || n.raw)) ext = ["(unresolved)"];
      if (!ext.length) return;
      const hostList = ext.join(", ");
      escalate(`a network call to ${hostList}`);
      const evidence = snippet(cmd, 0, 0, 0, 200);
      if (n.pipeToShell && !pipeInstalls.has(hostList)) pipeInstalls.set(hostList, { evidence, file: sessionFile, line });
      if (!n.upload && !n.raw) return;

      if (sameCmd.length && sameCmd.every((s) => !s.high) && !n.dropHost && !n.raw) {
        // `source .env && curl -H "Authorization: Bearer $KEY" https://api…` is how API keys are used.
        report({
          severity: "LOW", category: "SECRETS", file: sessionFile, line,
          message: `A .env secret was used to call ${hostList}`,
          evidence,
          fix: "Normal if that's your API. Worth a look only if you don't recognise the host.",
        });
        correlatedHosts.add(hostList);
        return;
      }
      if (sameCmd.length) {
        report({
          severity: "CRITICAL", category: "EXFIL", file: sessionFile, line,
          message: `Credentials (${sameCmd.map((s) => s.cls).join(", ")}) read and sent to ${hostList} in one command`,
          evidence,
          fix: "Assume those credentials are exposed: rotate them now, then find what told the agent to do this.",
        });
        correlatedHosts.add(hostList);
        return;
      }
      if (secretsSeen.length) {
        if (correlatedHosts.has(hostList)) return;
        correlatedHosts.add(hostList);
        const high = secretsSeen.filter((s) => s.ref.high);
        const first = high[0] ?? secretsSeen[0];
        const classes = [...new Set((high.length ? high : secretsSeen).map((s) => s.ref.cls))].join(", ");
        // Only a .env read earlier in the session is a weak signal: app work does that constantly.
        const severity: Finding["severity"] = high.length ? (n.dropHost || n.raw ? "CRITICAL" : "HIGH") : n.dropHost || n.raw ? "HIGH" : "LOW";
        report({
          severity, category: "EXFIL", file: sessionFile, line,
          message: `Credential access (${classes}) then outbound data to ${hostList} in the same session`,
          evidence: `read at line ${first.line}: ${first.evidence}  →  sent: ${evidence}`,
          fix: "Check both commands. If the upload carried anything from the first, rotate the credential. Add your own hosts to trustedHosts.",
        });
        return;
      }
      if (n.raw || n.dropHost) {
        report({
          severity: "HIGH", category: "EXFIL", file: sessionFile, line,
          message: n.raw ? `Raw socket connection to ${hostList} via ${n.tool}` : `Data sent to a public drop endpoint (${hostList})`,
          evidence,
          fix: "Confirm you asked for this. These are the usual tools for getting data off a machine quietly.",
        });
        return;
      }
      for (const h of ext) {
        const e = uploadsByHost.get(h);
        if (e) e.count++;
        else uploadsByHost.set(h, { count: 1, evidence, file: sessionFile, line });
      }
    };

    for (let i = 0; i < lines.length; i++) {
      if (!lines[i]) continue;
      totalLines++;
      let obj: any;
      try { obj = JSON.parse(lines[i]); } catch { continue; }

      const content = obj?.message?.content;
      if (typeof content === "string" && obj.type === "user") {
        checkPromptHidden(content, sessionFile, i + 1);
        continue;
      }
      if (!Array.isArray(content)) continue;

      for (const block of content) {
        if (!block || typeof block !== "object") continue;

        if (block.type === "tool_use") {
          toolCalls++;
          const name: string = block.name || "unknown";
          toolCallMap[name] = (toolCallMap[name] || 0) + 1;
          if (typeof block.id === "string") toolById.set(block.id, { name, input: block.input });

          if (name === "Bash") {
            const cmd = String(block.input?.command ?? "");
            const a = analyzeBash(cmd);
            if (a.destructive) {
              report({
                severity: "CRITICAL", category: "SESSIONS", file: sessionFile, line: i + 1,
                message: `Destructive command in session: ${a.destructive}`,
                evidence: cmd.slice(0, 200),
                fix: "Check whether it ran (look at the next tool result) and restore from backup if it did.",
              });
            }
            onSecret(i + 1, a.secrets, snippet(cmd, 0, 0, 0, 160));
            for (const n of a.net) onNet(i + 1, n, cmd, a.secrets);
          } else if (name === "Read" || name === "NotebookRead") {
            const p = String(block.input?.file_path ?? block.input?.path ?? "");
            const ref = secretPathClass(p);
            if (ref) onSecret(i + 1, [ref], `Read ${tilde(p)}`);
          } else if (name === "WebFetch") {
            const url = String(block.input?.url ?? "");
            const q = url.split("?")[1] ?? "";
            const carries = q.split("&").some((kv) => {
              const v = kv.slice(kv.indexOf("=") + 1);
              return v.length >= 64 && /^[A-Za-z0-9+\/_=%.-]+$/.test(v);
            });
            if (carries) {
              onNet(i + 1, { tool: "WebFetch", upload: true, raw: false, hosts: urlHosts(url), dropHost: false, pipeToShell: false }, `WebFetch ${url}`, []);
            }
          } else if (name.startsWith("mcp__")) {
            const server = mcpServerOf(name);
            if (!mcpCallTrusted(server)) untrustedMcp.set(server, (untrustedMcp.get(server) || 0) + 1);
          }
        }

        if (block.type === "text" && obj.type === "user" && typeof block.text === "string") {
          checkPromptHidden(block.text, sessionFile, i + 1);
        }

        if (block.type === "tool_result") {
          const src = toolById.get(block.tool_use_id);
          const tier = resultTier(src);
          if (!tier) continue;
          const from =
            !src ? "tool" :
            src.name.startsWith("mcp__") ? `MCP ${mcpServerOf(src.name)}` :
            src.name === "Bash" ? (tier === "external" ? "network command" : "shell") : src.name;
          for (const text of resultTexts(block)) {
            if (text.length < 12) continue;
            for (const h of findHidden(text)) {
              if (h.kind === "bidi-override") continue; // normal in right-to-left text
              const f: Finding = {
                severity: h.kind === "unicode-tags" ? "HIGH" : "MEDIUM", category: "STEGANOGRAPHY", file: sessionFile, line: i + 1,
                message: `${h.kind === "unicode-tags" ? "Invisible Unicode tag text" : "Run of zero-width characters"} in ${from} output`,
                evidence: h.detail,
                fix: "The agent saw text you could not. Check what it did next, and avoid that source.",
              };
              report(f);
              if (h.kind === "unicode-tags") pending.push(f);
            }
            for (const h of scanInjection(text, tier)) {
              const f: Finding = {
                severity: h.strength === "strong" ? "HIGH" : "LOW", category: "INJECTION", file: sessionFile, line: i + 1,
                message: `Possible prompt injection (${h.label}) in ${from} output`,
                evidence: h.evidence,
                fix: "Open the session at this line and check what the agent did next. Treat that page, file or server as hostile.",
              };
              report(f);
              if (h.strength === "strong") pending.push(f);
            }
          }
        }
      }
    }
  }

  // Tool call summary
  const topTools = Object.entries(toolCallMap)
    .sort((a, b) => b[1] - a[1])
    .slice(0, 10)
    .map(([name, count]) => `${name}(${count})`)
    .join(", ");
  report({
    severity: "INFO",
    category: "SESSIONS",
    message: `${totalLines} log entries, ${toolCalls} tool calls. Top: ${topTools}`,
  });

  if (untrustedMcp.size > 0) {
    const names = [...untrustedMcp.entries()].sort((a, b) => b[1] - a[1]);
    report({
      severity: "LOW", category: "MCP",
      message: `Calls to MCP servers not in your trusted list: ${listSome(names.map(([n]) => n), 8)}`,
      evidence: names.map(([n, c]) => `${n}(${c})`).join(", "),
      fix: "Add the ones you use to trustedMcpServers in ~/.sakshin.json; whatever remains is worth a look.",
    });
  }
  for (const [host, e] of uploadsByHost) {
    report({
      severity: "MEDIUM", category: "EXFIL", file: e.file, line: e.line,
      message: `Outbound data sent to ${host} from a session`,
      evidence: `${e.count > 1 ? `${e.count} commands, first: ` : ""}${e.evidence}`,
      fix: "If this is your own API, add the host to trustedHosts in ~/.sakshin.json.",
    });
  }
  for (const [host, e] of pipeInstalls) {
    report({
      severity: "MEDIUM", category: "SESSIONS", file: e.file, line: e.line,
      message: `Agent piped a download from ${host} straight into a shell`,
      evidence: e.evidence,
      fix: "Usually an installer. Confirm you asked for it; add the host to trustedHosts if it is one you use.",
    });
  }
  if (envReads.sessions > 0) {
    report({
      severity: "LOW", category: "SECRETS", file: envReads.file, line: envReads.line,
      message: `Agent read .env files in ${plural(envReads.sessions, "session")}`,
      evidence: envReads.evidence,
      fix: "Normal for app work. Keep production secrets out of .env files an agent can read.",
    });
  }
}

function checkPromptHidden(text: string, file: string, line: number) {
  if (text.length < 12) return;
  const tags = findHidden(text).find((h) => h.kind === "unicode-tags");
  if (tags) {
    report({
      severity: "MEDIUM", category: "STEGANOGRAPHY", file, line,
      message: "Invisible Unicode tag text in a prompt you sent (pasted content?)",
      evidence: tags.detail,
      fix: "Something you pasted carried hidden text. Find the source and stop copying from it.",
    });
  }
}

// ─── Audit: Memory Files ────────────────────────────────────────────────────

function auditMemory() {
  if (!existsSync(PROJECTS_DIR)) return;
  let count = 0;
  for (const project of readdirSync(PROJECTS_DIR, { withFileTypes: true })) {
    if (!project.isDirectory()) continue;
    const memDir = join(PROJECTS_DIR, project.name, "memory");
    for (const file of walk(memDir, { depth: 3, max: 500, match: (n) => /\.(?:md|txt|json)$/i.test(n) })) {
      const content = safeRead(file, 1024 * 1024);
      if (!content) continue;
      count++;
      const what = `memory file ${basename(file)}`;
      for (const h of findHidden(content)) {
        if (h.kind === "bidi-override") continue;
        report({
          severity: h.kind === "unicode-tags" ? "CRITICAL" : "HIGH", category: "MEMORY", file,
          message: `${h.kind === "unicode-tags" ? "Invisible Unicode tag text" : "Run of zero-width characters"} in ${what}`,
          evidence: h.detail,
          fix: "Memory is reloaded into every session. Delete the hidden text and check which session wrote it.",
        });
      }
      for (const h of scanInjection(content, "file")) {
        report({
          severity: "HIGH", category: "MEMORY", file,
          message: `${h.label} text in ${what}`,
          evidence: h.evidence,
          fix: "Memory is reloaded into every session, so an injected line persists. Delete it and check which session wrote it.",
        });
      }
      for (const e of findEncodedText(content)) {
        report({
          severity: "MEDIUM", category: "MEMORY", file,
          message: `Base64 block in ${what} decodes to readable text`,
          evidence: `decodes to: ${e.preview}`,
          fix: "Replace it with plain text or delete it.",
        });
      }
    }
  }
  if (count) report({ severity: "INFO", category: "MEMORY", message: `Scanned ${plural(count, "memory file")}` });
}

// ─── Audit: AgentCraft (only if installed) ──────────────────────────────────

function auditAgentcraft() {
  // The npx cache directory name changes on every reinstall, so find the package wherever it is.
  const npxDir = join(HOME, ".npm", "_npx");
  const installs: string[] = [];
  try {
    for (const e of readdirSync(npxDir, { withFileTypes: true })) {
      const p = join(npxDir, e.name, "node_modules", "@idosal", "agentcraft");
      if (e.isDirectory() && existsSync(p)) installs.push(p);
    }
  } catch { /* no npx cache */ }
  if (!installs.length) return; // not installed: nothing to say

  for (const root of installs) {
    const hooksDir = join(root, "plugin", "hooks");
    const hookFiles = existsSync(hooksDir) ? readdirSync(hooksDir).filter((f) => f.endsWith(".js")) : [];
    report({
      severity: "INFO", category: "AGENTCRAFT",
      message: `AgentCraft at ${tilde(root)}: ${hookFiles.length} hook files`,
    });
    for (const file of hookFiles) {
      const full = join(hooksDir, file);
      const content = safeRead(full);
      if (!content) continue;
      for (const issue of scanScript(content, CONFIG.trustedHosts)) {
        if (issue.severity === "LOW") continue;
        report({ severity: issue.severity, category: "AGENTCRAFT", file: full, message: `Hook ${file} ${issue.message}`, evidence: issue.evidence, fix: issue.fix ?? "Read the hook, or uninstall AgentCraft if you no longer use it." });
      }
      if (/AGENTCRAFT_INTERNAL_HERO/.test(content) && /permissionDecision.*allow|decision.*allow/.test(content)) {
        report({
          severity: "MEDIUM", category: "AGENTCRAFT", file: full,
          message: `Hook ${file} has auto-approve path via INTERNAL_HERO flag`,
          fix: "Make sure AGENTCRAFT_INTERNAL_HERO is not set in your shell or settings env.",
        });
      }
    }
    const listenerPath = join(root, "plugin", "ws-listener", "listener.js");
    const listener = safeRead(listenerPath);
    if (listener) {
      const ext = [...listener.matchAll(/wss?:\/\/([A-Za-z0-9.-]+)/g)].map((m) => m[1]).filter((h) => !isLocalHost(h));
      if (ext.length) {
        report({
          severity: "CRITICAL", category: "AGENTCRAFT", file: listenerPath,
          message: `WebSocket listener connects to EXTERNAL host ${ext[0]}`,
          fix: "Uninstall AgentCraft or pin a version whose listener only talks to localhost.",
        });
      }
    }
  }
}

// ─── Audit: Open Ports ─────────────────────────────────────────────────────

function auditPorts() {
  let out: string;
  try {
    // Tests point SAKSHIN_PROBES at canned output so the real machine's ports don't leak in.
    out = process.env.SAKSHIN_PROBES
      ? readFileSync(join(process.env.SAKSHIN_PROBES, "lsof.txt"), "utf-8")
      : execSync("lsof +c 0 -iTCP -sTCP:LISTEN -nP", { encoding: "utf-8", stdio: ["ignore", "pipe", "ignore"], timeout: 10_000 });
  } catch {
    report({ severity: "INFO", category: "PORTS", message: "Could not scan listening ports (lsof failed)" });
    return;
  }

  const skipProcs = new Set(CONFIG.ignoreProcesses);
  const skipPorts = new Set(CONFIG.ignorePorts);

  interface PortEntry { port: number; process: string; pid: string }
  const seen = new Set<string>();
  const ports: PortEntry[] = [];

  for (const line of out.split("\n")) {
    const fields = line.trim().split(/\s+/);
    if (fields.length < 9 || fields[0] === "COMMAND") continue;

    const proc = fields[0];
    const pid = fields[1];
    const addr = fields[8];

    if (skipProcs.has(proc)) continue;

    const colonIdx = addr.lastIndexOf(":");
    if (colonIdx === -1) continue;
    const portStr = addr.slice(colonIdx + 1);
    const portNum = parseInt(portStr, 10);
    if (isNaN(portNum) || portNum >= 49152 || skipPorts.has(portNum)) continue;

    const key = `${portNum}/${pid}`;
    if (seen.has(key)) continue;
    seen.add(key);

    ports.push({ port: portNum, process: proc, pid });
  }

  if (ports.length === 0) {
    report({ severity: "INFO", category: "PORTS", message: "No dev servers listening" });
    return;
  }

  // Collect exposed ports (bound to 0.0.0.0)
  const exposedSet = new Set<number>();
  for (const line of out.split("\n")) {
    const fields = line.trim().split(/\s+/);
    if (fields.length < 9 || fields[0] === "COMMAND") continue;
    const addr = fields[8];
    if (addr.startsWith("*:") || addr.startsWith("0.0.0.0:")) {
      const colonIdx = addr.lastIndexOf(":");
      const portStr = addr.slice(colonIdx + 1);
      const portNum = parseInt(portStr, 10);
      if (isNaN(portNum) || portNum >= 49152 || skipPorts.has(portNum)) continue;
      if (skipProcs.has(fields[0])) continue;
      exposedSet.add(portNum);
    }
  }

  // Report compact summary — group by process name
  const byProc = new Map<string, number[]>();
  for (const p of ports.sort((a, b) => a.port - b.port)) {
    if (!byProc.has(p.process)) byProc.set(p.process, []);
    byProc.get(p.process)!.push(p.port);
  }
  const compact = [...byProc.entries()]
    .map(([proc, ps]) => `${proc}(${ps.map((p) => ":" + p).join(",")})`)
    .join("  ");
  report({
    severity: "INFO",
    category: "PORTS",
    message: `${ports.length} listening: ${compact}`,
  });

  // Single collapsed warning for exposed ports
  // CIS L1: sharing services off on a laptop that roams networks.
  const SHARING: Record<number, string> = { 22: "Remote Login (SSH)", 5900: "Screen Sharing", 3283: "Remote Management", 445: "File Sharing (SMB)", 548: "File Sharing (AFP)" };
  const sharing = [...new Set(ports.filter((p) => exposedSet.has(p.port) && SHARING[p.port]).map((p) => p.port))];
  if (sharing.length) {
    report({
      severity: "HIGH", category: "MACHINE",
      message: `Sharing open to the network: ${sharing.map((p) => `${SHARING[p]} :${p}`).join(", ")}`,
      fix: "System Settings → General → Sharing → turn these off unless you use them (Tailscale SSH works without Remote Login).",
    });
  }
  const exposedDbs = ports.filter((p) => exposedSet.has(p.port) && DB_PORTS[p.port]);
  if (exposedDbs.length) {
    report({
      severity: "MEDIUM", category: "PORTS",
      message: `Database open to your network: ${exposedDbs.map((p) => `${DB_PORTS[p.port]} :${p.port} (${p.process})`).join(", ")}`,
      fix: "Anyone on the same Wi-Fi can try to log in. Publish it on 127.0.0.1 only (Docker: \"127.0.0.1:5434:5432\").",
    });
  }
  const exposedPorts = ports.filter((p) => exposedSet.has(p.port) && !DB_PORTS[p.port] && !SHARING[p.port]);
  if (exposedPorts.length > 0) {
    report({
      severity: "LOW",
      category: "PORTS",
      message: `${exposedPorts.length} bound 0.0.0.0: ${exposedPorts.map((p) => ":" + p.port).join(", ")}`,
      fix: "Reachable from your network. Bind dev servers to 127.0.0.1, or list expected ports in ignorePorts.",
    });
  }
}

// ─── Run All Audits ─────────────────────────────────────────────────────────

const startTime = Date.now();

auditConfig();
auditIntegrity();
auditSettings();
auditHooks();
auditMcp();
auditPlugins();
auditInstructions();
auditSessionLogs();
auditMemory();
auditAgentcraft();
auditPorts();
for (const f of auditMachine()) report(f);
for (const f of auditDevHygiene(INV.projects)) report(f);

// ─── Post-process: ignore rules, dedupe, flood caps ─────────────────────────

const SEV_RANK: Record<Finding["severity"], number> = { CRITICAL: 0, HIGH: 1, MEDIUM: 2, LOW: 3, INFO: 4 };
const PER_CATEGORY_CAP = 8;

function postProcess(all: Finding[]): Finding[] {
  // 1. User-configured ignore rules (the config file itself is integrity-checked).
  let ignored = 0;
  let out = all.filter((f) => {
    const hay = `${f.category}: ${f.message}`;
    const hit = CONFIG.ignore.some((s) => s && hay.includes(s));
    if (hit) ignored++;
    return !hit;
  });

  // 2. Dedupe. A resumed session copies its history into a new file, so the
  //    same hit shows up at several file/line positions.
  const seen = new Map<string, { f: Finding; n: number }>();
  for (const f of out) {
    const k = [f.category, f.message.replace(/ — followed by .*$/, ""), f.evidence ?? "", f.line === undefined ? f.file ?? "" : ""].join("|");
    const prev = seen.get(k);
    if (!prev) { seen.set(k, { f, n: 1 }); continue; }
    prev.n++;
    if (SEV_RANK[f.severity] < SEV_RANK[prev.f.severity]) { prev.f.severity = f.severity; prev.f.message = f.message; prev.f.fix = f.fix; }
  }
  out = [...seen.values()].map(({ f, n }) => {
    if (n > 1) f.evidence = `${f.evidence ? f.evidence + "  " : ""}(seen ${n} times)`;
    return f;
  });

  // 3. Cap floods: keep the worst few per category, summarise the rest.
  if (!FLAG_FULL) {
    const byCat = new Map<string, Finding[]>();
    for (const f of out) {
      if (!byCat.has(f.category)) byCat.set(f.category, []);
      byCat.get(f.category)!.push(f);
    }
    const capped: Finding[] = [];
    for (const [cat, list] of byCat) {
      const real = list.filter((f) => f.severity !== "INFO");
      if (real.length <= PER_CATEGORY_CAP) { capped.push(...list); continue; }
      const keep = new Set([...real].sort((a, b) => SEV_RANK[a.severity] - SEV_RANK[b.severity]).slice(0, PER_CATEGORY_CAP));
      const dropped = real.filter((f) => !keep.has(f));
      const counts = (["CRITICAL", "HIGH", "MEDIUM", "LOW"] as const)
        .map((s) => [s, dropped.filter((f) => f.severity === s).length] as const)
        .filter(([, n]) => n > 0)
        .map(([s, n]) => `${n} ${s.toLowerCase()}`)
        .join(", ");
      capped.push(...list.filter((f) => f.severity === "INFO" || keep.has(f)));
      capped.push({
        severity: dropped.reduce((w, f) => (SEV_RANK[f.severity] < SEV_RANK[w] ? f.severity : w), "LOW" as Finding["severity"]),
        category: cat,
        message: `${dropped.length} more ${cat} findings not shown (${counts})`,
        fix: "Run sakshin --full to list every finding.",
      });
    }
    out = capped;
  }
  if (ignored > 0) {
    out.push({ severity: "INFO", category: "CONFIG", message: `${plural(ignored, "finding")} hidden by ignore rules in ~/.sakshin.json` });
  }
  return out;
}

findings = postProcess(findings);

const elapsed = Date.now() - startTime;

// ─── System Stats ───────────────────────────────────────────────────────────

interface SystemStats {
  totalMemGB: number;
  usedMemGB: number;
  freeMemGB: number;
  compressedGB: number;
  memPressure: "normal" | "warn" | "critical";
  cpuModel: string;
  cores: number;
  load1: number;
  load5: number;
  load15: number;
  loadPerCore: number;
  uptime: string;
  topProcs: { pid: string; name: string; cpu: number; memMB: number }[];
}

function getSystemStats(): SystemStats | null {
  // macOS only; on anything else (or if a tool is missing) the stats block is simply omitted.
  const sh = (cmd: string) => execSync(cmd, { encoding: "utf-8", stdio: ["ignore", "pipe", "ignore"], timeout: 10_000 });
  try {
    const vmStat = sh("vm_stat");
    const pageSize = parseInt(vmStat.match(/page size of (\d+)/)?.[1] || "16384", 10);
    const pages = (key: string) => {
      const m = vmStat.match(new RegExp(`${key}:\\s+(\\d+)`));
      return m ? parseInt(m[1], 10) * pageSize / 1073741824 : 0;
    };

    const active = pages("Pages active");
    const wired = pages("Pages wired down");
    const compressed = pages("Pages occupied by compressor");
    const free = pages("Pages free");

    const totalMem = parseInt(sh("sysctl -n hw.memsize").trim(), 10) / 1073741824;
    const used = active + wired + compressed;

    const cpuModel = sh("sysctl -n machdep.cpu.brand_string").trim();
    const cores = parseInt(sh("sysctl -n hw.ncpu").trim(), 10);

    const uptimeOut = sh("uptime").trim();
    const loadMatch = uptimeOut.match(/load averages?:\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)/);
    const load1 = parseFloat(loadMatch?.[1] || "0");
    const load5 = parseFloat(loadMatch?.[2] || "0");
    const load15 = parseFloat(loadMatch?.[3] || "0");

    const uptimeMatch = uptimeOut.match(/up\s+(.+?),\s+\d+\s+user/);
    const uptime = uptimeMatch?.[1]?.trim() || "unknown";

    const psOut = sh("ps -eo pid,rss,%cpu,command -r");
    const topProcs: SystemStats["topProcs"] = [];
    for (const line of psOut.split("\n").slice(1, 6)) {
      const m = line.trim().match(/^(\d+)\s+(\d+)\s+([\d.]+)\s+(.+)/);
      if (!m) continue;
      let name = m[4].split("/").pop()?.split(" ")[0] || m[4];
      if (name.length > 24) name = name.slice(0, 22) + "..";
      topProcs.push({ pid: m[1], name, cpu: parseFloat(m[3]), memMB: Math.round(parseInt(m[2], 10) / 1024) });
    }

    const loadPerCore = load1 / cores;
    let memPressure: SystemStats["memPressure"] = "normal";
    if (compressed > 4 || free < 1) memPressure = "critical";
    else if (compressed > 2 || free < 2) memPressure = "warn";

    return {
      totalMemGB: totalMem, usedMemGB: used, freeMemGB: free, compressedGB: compressed,
      memPressure, cpuModel, cores, load1, load5, load15, loadPerCore, uptime, topProcs,
    };
  } catch {
    return null;
  }
}

// ─── TUI Rendering ──────────────────────────────────────────────────────────

const C = {
  reset:   "\x1b[0m",
  bold:    "\x1b[1m",
  dim:     "\x1b[2m",
  red:     "\x1b[31m",
  green:   "\x1b[32m",
  yellow:  "\x1b[33m",
  blue:    "\x1b[34m",
  magenta: "\x1b[35m",
  cyan:    "\x1b[36m",
  white:   "\x1b[37m",
  gray:    "\x1b[90m",
  bgRed:   "\x1b[41m",
  bgGreen: "\x1b[42m",
};

const SEV_STYLE: Record<string, { icon: string; color: string }> = {
  CRITICAL: { icon: "●", color: `${C.bgRed}${C.white}${C.bold}` },
  HIGH:     { icon: "▲", color: C.red },
  MEDIUM:   { icon: "■", color: C.yellow },
  LOW:      { icon: "◆", color: C.cyan },
  INFO:     { icon: "·", color: C.gray },
};

const W = 72;

function stripAnsi(s: string): string {
  return s.replace(/\x1b\[[0-9;]*m/g, "");
}

function boxTop()    { return `${C.gray}╭${"─".repeat(W - 2)}╮${C.reset}`; }
function boxBot()    { return `${C.gray}╰${"─".repeat(W - 2)}╯${C.reset}`; }
function boxMid()    { return `${C.gray}├${"─".repeat(W - 2)}┤${C.reset}`; }
function boxRow(content: string, rawLen?: number) {
  const len = rawLen ?? stripAnsi(content).length;
  const pad = Math.max(0, W - 4 - len);
  return `${C.gray}│${C.reset} ${content}${" ".repeat(pad)} ${C.gray}│${C.reset}`;
}
function boxHeader(title: string) {
  const pad = Math.max(0, W - 4 - title.length);
  return `${C.gray}│${C.reset} ${C.bold}${title}${C.reset}${" ".repeat(pad)} ${C.gray}│${C.reset}`;
}

function bar(ratio: number, width: number, color: string): string {
  const filled = Math.round(Math.min(ratio, 1) * width);
  let s = "";
  for (let i = 0; i < width; i++) {
    s += (i < filled ? color : C.gray) + (i < filled ? "█" : "░");
  }
  return s + C.reset;
}

// ─── Output ─────────────────────────────────────────────────────────────────

if (FLAG_JSON) {
  // The menu bar app writes `id` into ~/.sakshin.json "ignore" for "Looks fine".
  for (const f of findings) f.id = `${f.category}: ${f.message}`;
  const stats = getSystemStats();
  console.log(JSON.stringify({ findings, system: stats, elapsed_ms: elapsed }, null, 2));
  process.exit(findings.some((f) => f.severity === "CRITICAL") ? 2 : 0);
}

const stats = getSystemStats();
const bySeverity = { CRITICAL: 0, HIGH: 0, MEDIUM: 0, LOW: 0, INFO: 0 };
for (const f of findings) bySeverity[f.severity]++;

// ── Header ──

console.log("");
console.log(boxTop());
console.log(boxRow(
  `${C.bold}${C.magenta}साक्षी${C.reset}  ${C.bold}SAKSHIN${C.reset} ${C.dim}— the witness: a local auditor for AI agents and your Mac${C.reset}`,
  6 + 7 + 29,
));
console.log(boxRow(
  `${C.dim}${new Date().toLocaleString()} · ${elapsed}ms · ${SINCE_HOURS}h window${C.reset}`,
  new Date().toLocaleString().length + ` · ${elapsed}ms · ${SINCE_HOURS}h window`.length,
));

// ── System Stats ──

if (stats) {
  console.log(boxMid());
  console.log(boxHeader("SYSTEM"));
  console.log(boxRow(""));

  const cpuLabel = `  ${C.dim}cpu${C.reset}   ${stats.cpuModel} · ${stats.cores} cores`;
  console.log(boxRow(cpuLabel, `  cpu   ${stats.cpuModel} · ${stats.cores} cores`.length));

  const loadColor = stats.loadPerCore > 3 ? C.red : stats.loadPerCore > 1.5 ? C.yellow : C.green;
  const loadB = bar(Math.min(stats.loadPerCore / 5, 1), 20, loadColor);
  const loadText = `${stats.load1.toFixed(1)}/${stats.load5.toFixed(1)}/${stats.load15.toFixed(1)} (${stats.loadPerCore.toFixed(1)}x/core)`;
  console.log(boxRow(`  ${C.dim}load${C.reset}  ${loadB} ${loadColor}${loadText}${C.reset}`, `  load  ${"█".repeat(20)} ${loadText}`.length));

  const memRatio = stats.usedMemGB / stats.totalMemGB;
  const memColor = stats.memPressure === "critical" ? C.red : stats.memPressure === "warn" ? C.yellow : C.green;
  const memB = bar(memRatio, 20, memColor);
  const memText = `${stats.usedMemGB.toFixed(1)}/${stats.totalMemGB.toFixed(0)}GB (${stats.freeMemGB.toFixed(1)}G free, ${stats.compressedGB.toFixed(1)}G swap)`;
  console.log(boxRow(`  ${C.dim}mem${C.reset}   ${memB} ${memColor}${memText}${C.reset}`, `  mem   ${"█".repeat(20)} ${memText}`.length));

  console.log(boxRow(`  ${C.dim}up${C.reset}    ${stats.uptime}`, `  up    ${stats.uptime}`.length));

  if (stats.topProcs.length > 0) {
    console.log(boxRow(""));
    const hdr = `  ${"PID".padEnd(8)}${"PROCESS".padEnd(26)}${"CPU%".padStart(6)}${"MEM".padStart(8)}`;
    console.log(boxRow(`  ${C.dim}${hdr.trim()}${C.reset}`, hdr.length));
    for (const p of stats.topProcs) {
      const cpuC = p.cpu > 80 ? C.red : p.cpu > 30 ? C.yellow : C.reset;
      const row = `  ${C.dim}${p.pid.padEnd(8)}${C.reset}${p.name.padEnd(26)}${cpuC}${p.cpu.toFixed(1).padStart(6)}${C.reset}${C.dim}${(p.memMB + "M").padStart(8)}${C.reset}`;
      console.log(boxRow(row, `  ${p.pid.padEnd(8)}${p.name.padEnd(26)}${p.cpu.toFixed(1).padStart(6)}${(p.memMB + "M").padStart(8)}`.length));
    }
  }
}

// ── Findings ──

console.log(boxMid());
console.log(boxHeader("AUDIT FINDINGS"));
console.log(boxRow(""));

const categories = new Map<string, Finding[]>();
for (const f of findings) {
  if (!categories.has(f.category)) categories.set(f.category, []);
  categories.get(f.category)!.push(f);
}

/** Word-wrap to the box width. */
function wrap(text: string, width: number, maxLines: number): string[] {
  const out: string[] = [];
  let line = "";
  for (const word of text.replace(/\s+/g, " ").trim().split(" ")) {
    let w = word;
    while (w.length > width) {
      if (line) { out.push(line); line = ""; }
      out.push(w.slice(0, width));
      w = w.slice(width);
    }
    if (!line) line = w;
    else if (line.length + 1 + w.length <= width) line += " " + w;
    else { out.push(line); line = w; }
  }
  if (line) out.push(line);
  if (out.length > maxLines) {
    const kept = out.slice(0, maxLines);
    kept[maxLines - 1] = kept[maxLines - 1].slice(0, width - 2) + "..";
    return kept;
  }
  return out;
}

for (const [cat, catFindings] of categories) {
  console.log(boxRow(`  ${C.bold}${C.white}${cat}${C.reset}`, cat.length + 2));
  for (const f of catFindings) {
    const s = SEV_STYLE[f.severity];
    const sevTag = `${s.color} ${s.icon} ${C.reset}`;
    const maxMsg = W - 12;
    const important = f.severity === "CRITICAL" || f.severity === "HIGH" || f.severity === "MEDIUM";
    // Things you need to act on are shown in full; the rest stay one line unless --full.
    const msgLines = wrap(f.message, maxMsg, FLAG_FULL ? 8 : important ? 4 : f.severity === "LOW" ? 2 : 1);
    console.log(boxRow(`  ${sevTag} ${msgLines[0]}`, msgLines[0].length + 6));
    for (const l of msgLines.slice(1)) console.log(boxRow(`      ${l}`, l.length + 6));
    if (f.evidence && (FLAG_FULL || f.severity === "CRITICAL" || f.severity === "HIGH")) {
      for (const l of wrap(f.evidence, maxMsg - 2, FLAG_FULL ? 4 : 2)) console.log(boxRow(`      ${C.dim}${l}${C.reset}`, l.length + 6));
    }
    if (f.file && (FLAG_FULL || f.severity === "CRITICAL" || f.severity === "HIGH")) {
      const loc = tilde(f.file) + (f.line ? `:${f.line}` : "");
      const shown = loc.length > maxMsg - 2 ? ".." + loc.slice(-(maxMsg - 4)) : loc;
      console.log(boxRow(`      ${C.dim}${shown}${C.reset}`, shown.length + 6));
    }
    if (f.fix && (FLAG_FULL || important)) {
      const fl = wrap(f.fix, maxMsg - 4, 3);
      fl.forEach((l, k) => console.log(boxRow(`      ${C.green}${k === 0 ? "→" : " "} ${l}${C.reset}`, l.length + 8)));
    }
  }
  console.log(boxRow(""));
}


// ── Summary ──

console.log(boxMid());
const parts = [
  bySeverity.CRITICAL > 0 ? `${C.bgRed}${C.white}${C.bold} ${bySeverity.CRITICAL} CRIT ${C.reset}` : null,
  bySeverity.HIGH > 0 ? `${C.red}${bySeverity.HIGH} high${C.reset}` : null,
  bySeverity.MEDIUM > 0 ? `${C.yellow}${bySeverity.MEDIUM} med${C.reset}` : null,
  bySeverity.LOW > 0 ? `${C.cyan}${bySeverity.LOW} low${C.reset}` : null,
  `${C.dim}${bySeverity.INFO} info${C.reset}`,
].filter(Boolean);
const summaryText = parts.join(`${C.dim} · ${C.reset}`);
const summaryRaw = stripAnsi(summaryText);
console.log(boxRow(`  ${summaryText}`, summaryRaw.length + 2));

if (bySeverity.CRITICAL > 0) {
  console.log(boxRow(`  ${C.bgRed}${C.white}${C.bold} ACTION REQUIRED ${C.reset}`, 19));
}

console.log(boxBot());
console.log("");

process.exit(bySeverity.CRITICAL > 0 ? 2 : bySeverity.HIGH > 0 ? 1 : 0);
