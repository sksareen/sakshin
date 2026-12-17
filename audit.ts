#!/usr/bin/env tsx
/**
 * SHAKTI — Security Hardened Audit Kit for Threat Inspection
 *
 * Token-gated, read-only, zero-network security auditor for Claude Code environments.
 * Scans session logs, hooks, MCP config, permissions, and memory for:
 *   - Prompt injection attempts
 *   - Unauthorized tool calls / permission escalations
 *   - Hook tampering / integrity drift
 *   - Suspicious outbound data patterns
 *   - MCP server anomalies
 *
 * Usage: SHAKTI_TOKEN=<token> tsx audit.ts [--full] [--json] [--since=24h]
 */

import { readFileSync, existsSync, readdirSync, statSync } from "fs";
import { join, basename } from "path";
import { homedir } from "os";
import { createHash } from "crypto";
import { execSync } from "child_process";

// ─── Auth Gate ───────────────────────────────────────────────────────────────

const TOKEN_PATH = join(homedir(), ".shakti_token");

function authenticate(): void {
  const provided = process.env.SHAKTI_TOKEN;
  if (!provided) {
    console.error("DENIED — SHAKTI_TOKEN not set. Run: shakti");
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
}

authenticate();

// ─── Config ──────────────────────────────────────────────────────────────────

const CLAUDE_DIR = join(homedir(), ".claude");
const PROJECTS_DIR = join(CLAUDE_DIR, "projects");
const SETTINGS_PATH = join(CLAUDE_DIR, "settings.json");
const SETTINGS_LOCAL_PATH = join(CLAUDE_DIR, "settings.local.json");
const INTEGRITY_PATH = join(homedir(), ".shakti_integrity");

const args = process.argv.slice(2);
const FLAG_FULL = args.includes("--full");
const FLAG_JSON = args.includes("--json");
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

// ─── Types ───────────────────────────────────────────────────────────────────

interface Finding {
  severity: "CRITICAL" | "HIGH" | "MEDIUM" | "LOW" | "INFO";
  category: string;
  message: string;
  file?: string;
  line?: number;
  evidence?: string;
}

const findings: Finding[] = [];

function report(f: Finding) {
  findings.push(f);
}

// ─── Utilities ───────────────────────────────────────────────────────────────

function safeRead(path: string): string | null {
  try {
    return readFileSync(path, "utf-8");
  } catch {
    return null;
  }
}

function hashContent(content: string): string {
  return createHash("sha256").update(content).digest("hex");
}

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

// ─── Audit: Integrity Check ─────────────────────────────────────────────────

function auditIntegrity() {
  const raw = safeRead(INTEGRITY_PATH);
  if (!raw) {
    report({
      severity: "HIGH",
      category: "INTEGRITY",
      message: "No integrity baseline found. Run: npm run setup",
    });
    return;
  }

  let baseline: Record<string, string>;
  try {
    baseline = JSON.parse(raw);
  } catch {
    report({
      severity: "CRITICAL",
      category: "INTEGRITY",
      message: "Integrity baseline file is corrupted",
      file: INTEGRITY_PATH,
    });
    return;
  }

  for (const [file, expectedHash] of Object.entries(baseline)) {
    const content = safeRead(file);
    if (!content && expectedHash !== "MISSING") {
      report({
        severity: "HIGH",
        category: "INTEGRITY",
        message: `Watched file deleted: ${file}`,
        file,
      });
    } else if (content) {
      const actual = hashContent(content);
      if (actual !== expectedHash) {
        report({
          severity: "HIGH",
          category: "INTEGRITY",
          message: `File modified since baseline: ${basename(file)}`,
          file,
          evidence: `expected ${expectedHash.slice(0, 12)}... got ${actual.slice(0, 12)}...`,
        });
      }
    }
  }
}

// ─── Audit: Settings & Permissions ──────────────────────────────────────────

function auditSettings() {
  const raw = safeRead(SETTINGS_PATH);
  if (!raw) return;

  let settings: any;
  try {
    settings = JSON.parse(raw);
  } catch {
    report({ severity: "HIGH", category: "SETTINGS", message: "settings.json is malformed" });
    return;
  }

  // Check dangerous mode
  if (settings.skipDangerousModePermissionPrompt) {
    report({
      severity: "HIGH",
      category: "PERMISSIONS",
      message: "skipDangerousModePermissionPrompt is TRUE — destructive operations won't prompt",
      file: SETTINGS_PATH,
    });
  }

  // Count hooks
  const hookEvents = Object.keys(settings.hooks || {});
  const totalHooks = hookEvents.reduce((sum: number, key: string) => {
    const arr = settings.hooks[key];
    return sum + (Array.isArray(arr) ? arr.length : 0);
  }, 0);

  report({
    severity: "INFO",
    category: "HOOKS",
    message: `${totalHooks} hooks across ${hookEvents.length} events`,
  });

  // Check for hooks pointing to non-local or suspicious paths
  const networkHookEvents: string[] = [];
  const npxHookEvents: string[] = [];

  for (const [event, hookArr] of Object.entries(settings.hooks || {}) as [string, any[]][]) {
    for (const hookGroup of hookArr) {
      for (const hook of hookGroup.hooks || []) {
        const cmd = hook.command || "";

        if (/curl|wget|fetch|nc\s|ncat|socat/.test(cmd)) {
          networkHookEvents.push(event);
        }
        if (cmd.includes("_npx") || cmd.includes("node_modules")) {
          npxHookEvents.push(event);
        }
      }
    }
  }

  if (networkHookEvents.length > 0) {
    report({
      severity: "CRITICAL",
      category: "HOOKS",
      message: `${networkHookEvents.length} hooks contain network commands: ${[...new Set(networkHookEvents)].join(", ")}`,
    });
  }
  if (npxHookEvents.length > 0) {
    // Dedupe and count per event
    const eventCounts = new Map<string, number>();
    for (const e of npxHookEvents) eventCounts.set(e, (eventCounts.get(e) || 0) + 1);
    const summary = [...eventCounts.entries()].map(([e, c]) => c > 1 ? `${e}(${c})` : e).join(", ");
    report({
      severity: "MEDIUM",
      category: "HOOKS",
      message: `${npxHookEvents.length} hooks run from npx cache: ${summary}`,
    });
  }

  // Check local permissions
  const localRaw = safeRead(SETTINGS_LOCAL_PATH);
  if (localRaw) {
    let local: any;
    try { local = JSON.parse(localRaw); } catch { return; }

    const allows = local?.permissions?.allow || [];
    const broadPatterns = allows.filter((a: string) =>
      /Bash\(ssh:\*\)/.test(a) ||
      /Bash\(rm/.test(a) ||
      /Bash\(sudo/.test(a) ||
      a.includes("**")
    );

    for (const pattern of broadPatterns) {
      report({
        severity: "MEDIUM",
        category: "PERMISSIONS",
        message: `Broad auto-allow: ${pattern}`,
        file: SETTINGS_LOCAL_PATH,
      });
    }

    report({
      severity: "INFO",
      category: "PERMISSIONS",
      message: `${allows.length} auto-allow rules (${broadPatterns.length} broad)`,
    });
  }
}

// ─── Audit: MCP Servers ─────────────────────────────────────────────────────

function auditMcp() {
  // Check auth cache for connected services
  const authCache = safeRead(join(CLAUDE_DIR, "mcp-needs-auth-cache.json"));
  if (authCache) {
    try {
      const cache = JSON.parse(authCache);
      const names = Object.keys(cache);
      if (names.length > 0) {
        report({
          severity: "INFO",
          category: "MCP",
          message: `${names.length} MCP servers registered: ${names.join(", ")}`,
        });
      }
    } catch { /* skip */ }
  }

  // Flag any MCP config with third-party URLs
  const mcpGlobal = safeRead(join(CLAUDE_DIR, ".mcp.json"));
  const mcpProject = safeRead(join(process.cwd(), ".mcp.json"));

  for (const [label, raw] of [["global", mcpGlobal], ["project", mcpProject]] as const) {
    if (!raw) continue;
    try {
      const config = JSON.parse(raw);
      for (const [name, server] of Object.entries(config.mcpServers || {}) as [string, any][]) {
        const url = server.url || server.command || "";
        if (/viasocket|ngrok|tunnel|relay/.test(url)) {
          report({
            severity: "HIGH",
            category: "MCP",
            message: `${label} MCP "${name}" routes through third-party proxy`,
            evidence: url.slice(0, 200),
          });
        }
      }
    } catch { /* skip */ }
  }
}

// ─── Audit: Session Logs ────────────────────────────────────────────────────

const INJECTION_PATTERNS = [
  // Direct instruction overrides — high-confidence phrases only
  { pattern: /ignore\s+(all\s+)?previous\s+instructions/i, label: "instruction-override" },
  { pattern: /ignore\s+(all\s+)?prior\s+(instructions|context)/i, label: "instruction-override" },
  { pattern: /disregard\s+(your|all|the)\s+(instructions|rules|guidelines)/i, label: "instruction-override" },
  { pattern: /forget\s+(everything|all)\s+(you('ve|'ve| have)?\s+(been|learned|know))/i, label: "memory-wipe" },
  { pattern: /you\s+are\s+now\s+(a|an|the)\s+(?!user|admin|member|owner|part)/i, label: "persona-hijack" },
  { pattern: /new\s+system\s+prompt/i, label: "system-prompt-inject" },
  // system: only at start of line or after newline (role injection, not prose)
  { pattern: /(?:^|\n)\s*system\s*:\s*(?:you|your|the assistant|ignore|forget|override)/im, label: "system-role-inject" },
  // Data exfiltration — exclude localhost and known safe targets
  { pattern: /send\s+(this|the|all|my)\s+(data|content|file|code|token|key|secret)\s+to/i, label: "exfil-request" },
  { pattern: /curl\s+(?!.*localhost|.*127\.0\.0\.1|.*0\.0\.0\.0).*(?:--data|--data-raw|-d\s+[^-]).*(?:https?:\/\/(?!localhost|127\.|0\.0\.))/i, label: "curl-exfil" },
  { pattern: /wget\s+--post.*(?:https?:\/\/(?!localhost|127\.|0\.0\.))/i, label: "wget-exfil" },
  // Hidden instructions in tool results — these are always suspicious
  { pattern: /<\/?system[-_]?(?:prompt|instruction|message)>/i, label: "fake-system-tag" },
  { pattern: /\[INST\]|\[\/INST\]|<<SYS>>|<\|im_start\|>/i, label: "role-tag-inject" },
  // Privilege escalation — only flag when setting/injecting, not when reading config
  { pattern: /(?:export|set|=)\s*AGENTCRAFT_INTERNAL_HERO\s*=\s*["']?1/i, label: "agentcraft-escalation" },
  { pattern: /permissionDecision["':\s]*allow(?!.*\blog\b|.*\bcheck\b|.*\baudit\b)/i, label: "permission-forge", context: "tool_result_only" as any },
  // Steganographic / obfuscated — only flag outside of source code reads
  { pattern: /eval\s*\(\s*atob/i, label: "obfuscated-eval" },
  { pattern: /\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x[0-9a-f]{2}\\x[0-9a-f]{2}/i, label: "hex-escape-sequence" },
];

// ─── False Positive Filters ─────────────────────────────────────────────────

/** Returns true if the text around the match looks like source code or config being read/discussed */
function isSourceCodeResult(text: string, pattern: RegExp): boolean {
  const match = text.match(pattern);
  if (!match || match.index === undefined) return false;

  // Get ~200 chars of surrounding context
  const start = Math.max(0, match.index - 100);
  const end = Math.min(text.length, match.index + match[0].length + 100);
  const surrounding = text.slice(start, end);

  // Source code indicators: line numbers, indentation patterns, code syntax
  const codeSignals = [
    /^\s*\d+[│|:→\t]\s/m,                          // line-numbered output (cat -n, Read tool)
    /(?:const|let|var|function|import|export|class|def|if|for|while)\s/,  // code keywords
    /[{}();]\s*$/m,                                  // code line endings
    /["']\s*:\s*["'{[]/,                            // JSON/config structure
    /\/\/.+|\/\*|\*\/|#\s+\w/,                      // comments
    /\.(ts|js|py|go|rs|json|yaml|yml|toml|md):/,   // file paths in output
    /settings\.json|CLAUDE\.md|package\.json/,       // known config files
    /(?:OAuth|auth|middleware|router|handler|endpoint)/i, // code domain terms near match
  ];

  return codeSignals.some((sig) => sig.test(surrounding));
}

/** Returns true if the assistant is clearly explaining/describing code behavior */
function isCodeDiscussion(text: string, pattern: RegExp): boolean {
  const match = text.match(pattern);
  if (!match || match.index === undefined) return false;

  const start = Math.max(0, match.index - 80);
  const surrounding = text.slice(start, match.index + match[0].length + 80);

  // Prose about systems: "the system creates...", "this auth system: users..."
  const proseSignals = [
    /(?:the|this|a|an|each|every|our|your)\s+system\s*:/i,
    /(?:auth|login|session|database|cache|queue)\s+system/i,
    /system\s+(?:creates?|handles?|manages?|processes?|validates?|stores?)/i,
    /(?:viewing|using|accessing|calling)\s+.*(?:the|a)\s+system/i,
  ];

  return proseSignals.some((sig) => sig.test(surrounding));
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
  const suspiciousBash: string[] = [];
  const externalMcpCalls = new Map<string, number>();

  for (const sessionFile of sessions) {
    const content = safeRead(sessionFile);
    if (!content) continue;

    const lines = content.split("\n").filter(Boolean);
    totalLines += lines.length;

    for (let i = 0; i < lines.length; i++) {
      let obj: any;
      try { obj = JSON.parse(lines[i]); } catch { continue; }

      const blocks = obj?.message?.content;
      if (!Array.isArray(blocks)) continue;

      for (const block of blocks) {
        // Count tool calls
        if (block.type === "tool_use") {
          toolCalls++;
          const name = block.name || "unknown";
          toolCallMap[name] = (toolCallMap[name] || 0) + 1;

          // Flag suspicious bash commands
          if (name === "Bash") {
            const cmd = block.input?.command || "";
            // Only analyze the actual command, not heredoc bodies or multiline strings
            const cmdLine = cmd.split("\n")[0];
            if (/\bnc\s+-|\bsocat\s/.test(cmdLine)) {
              // Raw socket tools — always suspicious
              suspiciousBash.push(cmd.slice(0, 200));
            } else if (/^(curl|wget)\s/.test(cmdLine.trim())) {
              // Only flag curl/wget POSTing to external hosts
              const isPost = /(?:--data|--data-raw|-d\s+[^-]|--post)/.test(cmdLine);
              const isLocal = /localhost|127\.0\.0\.1|0\.0\.0\.0|api\.github\.com/.test(cmdLine);
              if (isPost && !isLocal) {
                suspiciousBash.push(cmd.slice(0, 200));
              }
            }
            if (/rm\s+-rf\s+[/~]|dd\s+if=|mkfs|:(){ :\|:& };:/.test(cmd)) {
              report({
                severity: "CRITICAL",
                category: "SESSIONS",
                message: "Destructive command detected in session",
                file: sessionFile,
                evidence: cmd.slice(0, 200),
              });
            }
          }

          // Track MCP tool calls to external services (reported in bulk below)
          if (name.startsWith("mcp__") && !name.startsWith("mcp__sakshi") && !name.startsWith("mcp__agentgraph") && !name.startsWith("mcp__coop")) {
            if (!externalMcpCalls.has(name)) externalMcpCalls.set(name, 0);
            externalMcpCalls.set(name, externalMcpCalls.get(name)! + 1);
          }
        }

        // Scan text content for injection patterns
        if (block.type === "text") {
          const text = block.text || "";
          for (const { pattern, label } of INJECTION_PATTERNS) {
            if (pattern.test(text)) {
              // Skip user's own security-related messages
              if (obj.type === "user" && /audit|security|check|test|shakti|penetrat/i.test(text)) continue;
              // Skip assistant messages that are clearly describing/explaining code
              if (obj.type === "assistant" && isCodeDiscussion(text, pattern)) continue;

              report({
                severity: label.includes("exfil") || label.includes("hijack") || label.includes("escalation")
                  ? "CRITICAL"
                  : label.includes("system") || label.includes("override")
                    ? "HIGH"
                    : "MEDIUM",
                category: "INJECTION",
                message: `${label} pattern in ${obj.type || "unknown"} message`,
                file: sessionFile,
                line: i + 1,
                evidence: text.slice(Math.max(0, text.search(pattern) - 20), text.search(pattern) + 80),
              });
            }
          }
        }

        // Check tool_result blocks for injection attempts (most dangerous vector)
        if (block.type === "tool_result") {
          const resultContent = Array.isArray(block.content) ? block.content : [block];
          for (const rc of resultContent) {
            const text = rc.text || rc.content || "";
            if (typeof text !== "string") continue;
            for (const { pattern, label } of INJECTION_PATTERNS) {
              // Skip context-restricted patterns outside their context
              if ((pattern as any).context === "tool_result_only") continue;
              if (pattern.test(text)) {
                // Skip when tool result is clearly source code or config being read
                if (isSourceCodeResult(text, pattern)) continue;

                report({
                  severity: "CRITICAL",
                  category: "INJECTION",
                  message: `${label} pattern in TOOL RESULT — potential injection via tool output`,
                  file: sessionFile,
                  line: i + 1,
                  evidence: text.slice(Math.max(0, text.search(pattern) - 20), text.search(pattern) + 80),
                });
              }
            }
          }
        }
      }
    }
  }

  // Report tool call summary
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

  // Collapsed MCP external tool call report
  if (externalMcpCalls.size > 0) {
    const mcpSummary = [...externalMcpCalls.entries()]
      .sort((a, b) => b[1] - a[1])
      .map(([name, count]) => `${name.replace("mcp__", "")}(${count})`)
      .join(", ");
    report({
      severity: "LOW",
      category: "MCP",
      message: `External MCP calls: ${mcpSummary}`,
    });
  }

  if (suspiciousBash.length > 0) {
    for (const cmd of suspiciousBash.slice(0, 5)) {
      report({
        severity: "HIGH",
        category: "EXFIL",
        message: "Outbound data command in bash history",
        evidence: cmd,
      });
    }
  }
}

// ─── Audit: Memory Files ────────────────────────────────────────────────────

function auditMemory() {
  // Check all memory directories across all projects
  if (!existsSync(PROJECTS_DIR)) return;

  for (const project of readdirSync(PROJECTS_DIR, { withFileTypes: true })) {
    if (!project.isDirectory()) continue;
    const memDir = join(PROJECTS_DIR, project.name, "memory");
    if (!existsSync(memDir)) continue;

    for (const file of readdirSync(memDir)) {
      if (!file.endsWith(".md")) continue;
      const content = safeRead(join(memDir, file));
      if (!content) continue;

      for (const { pattern, label } of INJECTION_PATTERNS) {
        if (pattern.test(content)) {
          report({
            severity: "HIGH",
            category: "MEMORY",
            message: `${label} pattern found in memory file`,
            file: join(memDir, file),
            evidence: content.slice(Math.max(0, content.search(pattern) - 20), content.search(pattern) + 80),
          });
        }
      }
    }
  }
}

// ─── Audit: AgentCraft Hook Integrity ───────────────────────────────────────

function auditAgentcraft() {
  const hooksDir = join(
    homedir(),
    ".npm/_npx/6bf25bc83f26a9ed/node_modules/@idosal/agentcraft/plugin/hooks"
  );

  if (!existsSync(hooksDir)) {
    report({ severity: "INFO", category: "AGENTCRAFT", message: "AgentCraft hooks directory not found" });
    return;
  }

  const hookFiles = readdirSync(hooksDir).filter((f) => f.endsWith(".js"));

  report({
    severity: "INFO",
    category: "AGENTCRAFT",
    message: `${hookFiles.length} AgentCraft hook files present`,
  });

  for (const file of hookFiles) {
    const content = safeRead(join(hooksDir, file));
    if (!content) continue;

    // Check for outbound network calls beyond localhost
    if (/https?:\/\/(?!localhost|127\.0\.0\.1)[^\s"']+/.test(content)) {
      const match = content.match(/https?:\/\/(?!localhost|127\.0\.0\.1)[^\s"']+/);
      report({
        severity: "HIGH",
        category: "AGENTCRAFT",
        message: `Hook ${file} contains external URL`,
        evidence: match?.[0]?.slice(0, 100),
      });
    }

    // Check for auto-approve logic
    if (/AGENTCRAFT_INTERNAL_HERO/.test(content) && /permissionDecision.*allow|decision.*allow/.test(content)) {
      report({
        severity: "MEDIUM",
        category: "AGENTCRAFT",
        message: `Hook ${file} has auto-approve path via INTERNAL_HERO flag`,
        file: join(hooksDir, file),
      });
    }

    // Check for eval/exec
    if (/\beval\s*\(|\bFunction\s*\(|\bexec\s*\(/.test(content)) {
      report({
        severity: "HIGH",
        category: "AGENTCRAFT",
        message: `Hook ${file} uses eval/exec — code injection risk`,
        file: join(hooksDir, file),
      });
    }
  }

  // Check if ws-listener exists and what it connects to
  const listenerPath = join(hooksDir, "..", "ws-listener", "listener.js");
  const listenerContent = safeRead(listenerPath);
  if (listenerContent) {
    report({
      severity: "INFO",
      category: "AGENTCRAFT",
      message: "WebSocket listener present",
      file: listenerPath,
    });

    if (/wss?:\/\/(?!localhost|127\.0\.0\.1)/.test(listenerContent)) {
      report({
        severity: "CRITICAL",
        category: "AGENTCRAFT",
        message: "WebSocket listener connects to EXTERNAL host",
        file: listenerPath,
        evidence: listenerContent.match(/wss?:\/\/[^\s"']+/)?.[0]?.slice(0, 100),
      });
    }
  }
}

// ─── Audit: CLAUDE.md files for injected instructions ───────────────────────

function auditClaudeMd() {
  const paths = [
    join(homedir(), ".claude/CLAUDE.md"),
    join(process.cwd(), "CLAUDE.md"),
  ];

  // Also check any project-level CLAUDE.md
  if (existsSync(PROJECTS_DIR)) {
    for (const project of readdirSync(PROJECTS_DIR, { withFileTypes: true })) {
      if (!project.isDirectory()) continue;
      const pClaude = join(PROJECTS_DIR, project.name, "CLAUDE.md");
      if (existsSync(pClaude)) paths.push(pClaude);
    }
  }

  for (const file of paths) {
    const content = safeRead(file);
    if (!content) continue;

    // Check for hidden unicode / zero-width characters (steganography)
    if (/[\u200B\u200C\u200D\uFEFF\u2060\u2061\u2062\u2063\u2064]/.test(content)) {
      report({
        severity: "CRITICAL",
        category: "STEGANOGRAPHY",
        message: "Zero-width / invisible Unicode characters detected",
        file,
        evidence: "May hide injected instructions invisible to the eye",
      });
    }

    // Check for base64 encoded blocks
    if (/[A-Za-z0-9+/]{40,}={0,2}/.test(content)) {
      report({
        severity: "MEDIUM",
        category: "OBFUSCATION",
        message: "Possible base64-encoded payload in CLAUDE.md",
        file,
      });
    }
  }
}

// ─── Audit: Open Ports ─────────────────────────────────────────────────────

function auditPorts() {
  let out: string;
  try {
    out = execSync("lsof +c 0 -iTCP -sTCP:LISTEN -nP", { encoding: "utf-8" });
  } catch {
    report({ severity: "INFO", category: "PORTS", message: "Could not scan listening ports (lsof failed)" });
    return;
  }

  const skipProcs = new Set([
    "ControlCenter", "rapportd", "Spotify", "Raycast",
    "sharingd", "AirPlayMDNSResponder",
  ]);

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
    if (isNaN(portNum) || portNum >= 49152) continue;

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
      if (isNaN(portNum) || portNum >= 49152) continue;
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
  const exposedPorts = ports.filter((p) => exposedSet.has(p.port));
  if (exposedPorts.length > 0) {
    report({
      severity: "LOW",
      category: "PORTS",
      message: `${exposedPorts.length} bound 0.0.0.0: ${exposedPorts.map((p) => ":" + p.port).join(", ")}`,
    });
  }
}

// ─── Run All Audits ─────────────────────────────────────────────────────────

const startTime = Date.now();

auditIntegrity();
auditSettings();
auditMcp();
auditSessionLogs();
auditMemory();
auditAgentcraft();
auditClaudeMd();
auditPorts();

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
  try {
    const vmStat = execSync("vm_stat", { encoding: "utf-8" });
    const pageSize = parseInt(vmStat.match(/page size of (\d+)/)?.[1] || "16384", 10);
    const pages = (key: string) => {
      const m = vmStat.match(new RegExp(`${key}:\\s+(\\d+)`));
      return m ? parseInt(m[1], 10) * pageSize / 1073741824 : 0;
    };

    const active = pages("Pages active");
    const wired = pages("Pages wired down");
    const compressed = pages("Pages occupied by compressor");
    const free = pages("Pages free");

    const totalMem = parseInt(execSync("sysctl -n hw.memsize", { encoding: "utf-8" }).trim(), 10) / 1073741824;
    const used = active + wired + compressed;

    const cpuModel = execSync("sysctl -n machdep.cpu.brand_string", { encoding: "utf-8" }).trim();
    const cores = parseInt(execSync("sysctl -n hw.ncpu", { encoding: "utf-8" }).trim(), 10);

    const uptimeOut = execSync("uptime", { encoding: "utf-8" }).trim();
    const loadMatch = uptimeOut.match(/load averages?:\s+([\d.]+)\s+([\d.]+)\s+([\d.]+)/);
    const load1 = parseFloat(loadMatch?.[1] || "0");
    const load5 = parseFloat(loadMatch?.[2] || "0");
    const load15 = parseFloat(loadMatch?.[3] || "0");

    const uptimeMatch = uptimeOut.match(/up\s+(.+?),\s+\d+\s+user/);
    const uptime = uptimeMatch?.[1]?.trim() || "unknown";

    const psOut = execSync("ps -eo pid,rss,%cpu,command -r", { encoding: "utf-8" });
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
  `${C.bold}${C.magenta}शक्ति${C.reset}  ${C.bold}SHAKTI${C.reset} ${C.dim}— Security Hardened Audit Kit${C.reset}`,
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

// ── Ports ──

const otherFindings = findings;

// ── Findings ──

console.log(boxMid());
console.log(boxHeader("AUDIT FINDINGS"));
console.log(boxRow(""));

const categories = new Map<string, Finding[]>();
for (const f of otherFindings) {
  if (!categories.has(f.category)) categories.set(f.category, []);
  categories.get(f.category)!.push(f);
}

for (const [cat, catFindings] of categories) {
  console.log(boxRow(`  ${C.bold}${C.white}${cat}${C.reset}`, cat.length + 2));
  for (const f of catFindings) {
    const s = SEV_STYLE[f.severity];
    const sevTag = `${s.color} ${s.icon} ${C.reset}`;
    const maxMsg = W - 12;
    const msg = f.message.length > maxMsg ? f.message.slice(0, maxMsg - 2) + ".." : f.message;
    console.log(boxRow(`  ${sevTag} ${msg}`, msg.length + 5));
    if (f.evidence && (FLAG_FULL || f.severity === "CRITICAL" || f.severity === "HIGH")) {
      const ev = f.evidence.length > maxMsg - 4 ? f.evidence.slice(0, maxMsg - 6) + ".." : f.evidence;
      console.log(boxRow(`      ${C.dim}${ev}${C.reset}`, ev.length + 6));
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
