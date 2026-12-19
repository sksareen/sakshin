# Sakshin alerting review (2026-12-17)

Short version: Sakshin checks the Claude Code setup you had in spring 2026. Your setup has since moved to plugins, `~/.claude.json` MCP servers, scheduled tasks and a background daemon, and Sakshin looks at none of them. Meanwhile some old rules fire forever or never fire at all.

## 1. Blind spots (things that now exist and aren't checked)

| Gap | Why it matters | Fix |
|---|---|---|
| **MCP servers are read from `~/.claude/.mcp.json`**, which doesn't exist. Your real servers (`coop`, `point`, `printer`, `sauron`) live in `~/.claude.json` (top level and per project under `projects[*].mcpServers`). | Zero MCP config is audited today. | Read `~/.claude.json` + each repo's `.mcp.json`. Flag remote `url` servers, servers launched via `npx -y`/`uvx` (unpinned), and new servers since last baseline. |
| **Plugins are not audited at all.** 6 enabled, incl. `imessage`, `telegram` (can send messages out) and third-party marketplaces (`justbuildapps`, `point-mac`). | Plugins ship their own hooks, MCP servers and skills; none appear in `settings.json`. A plugin update can add a hook silently. | Walk `~/.claude/plugins`: list hooks/MCP/skills per plugin, hash them, alert on change. Flag plugins with outbound messaging as a standing LOW. |
| **Hook scripts' contents aren't read.** Only the command string in `settings.json` is regex'd. `~/.claude/hooks/session-summary.js` (or any script a hook calls) could do anything. | `node ~/.claude/hooks/x.js` passes every check. | Resolve the script path from each hook command and scan/hash the file. |
| **Other settings files ignored:** hooks/permissions in `settings.local.json`, project `.claude/settings.json`, `permissions.defaultMode`. | `defaultMode: "bypassPermissions"` or a project-level `Bash(*)` allow isn't caught. | Check all settings layers; flag `bypassPermissions`, bare `Bash`/`Bash(*)`, `mcp__*` wildcards, `enableAllProjectMcpServers`. |
| **Scheduled tasks, daemon, jobs** (`~/.claude/scheduled-tasks`, `daemon`, `jobs`, `teams`). | These run agents unattended. A tampered task prompt is persistent injection. | Inventory them, hash prompts, alert on new or changed tasks. |
| **Skills, commands, agents** (`~/.claude/skills`, `commands`) and repo `CLAUDE.md` / `CLAUDE.local.md` / `.claude/rules`. | Same injection surface as CLAUDE.md, never scanned. | Run the CLAUDE.md checks over all of them. |
| **Credential access.** Nothing watches for agents reading `~/.ssh`, `.env`, `~/.aws/credentials`, keychain (`security find-generic-password`), browser cookie DBs. | That's the step before exfil. | New `SECRETS` category over Bash commands and Read tool paths. |

## 2. Rules that are stale or broken

- **AgentCraft check uses a hard-coded npx cache hash** (`_npx/6bf25bc83f26a9ed`). Any reinstall changes the hash, so it now quietly reports "not found". Locate the package by glob, or drop the check if you no longer use AgentCraft.
- **Integrity baseline never refreshes.** Any legit edit to `settings.json` alerts forever, which trains you to ignore it. It also watches `~/.claude/sidekick.md` (probably gone) and misses `settings.local.json`, `~/.claude.json` MCP block, hook scripts and plugin list. Add `sakshin accept` to re-baseline after reviewing a diff, and show *what* changed.
- **"Trusted MCP" allowlist is old names** (`sakshi`, `agentgraph`, `coop`). `sauron`, `point`, `printer` and every plugin tool count as "external", so the LOW alert is noise. Make it a config list.
- **Exfil detection only looks at a command's first line starting with `curl`/`wget`.** Misses `cat x | curl ...`, `python -c "requests.post"`, `node -e fetch`, `gh gist create`, `scp`, `rsync`, DNS tricks. Scan the whole command, and treat "secret read + network call in the same session" as HIGH.
- **Network-hook regex matches `fetch`** anywhere, so any hook mentioning "prefetch" is CRITICAL. Tighten to command boundaries.
- **Base64 rule (40+ chars) fires on hashes, URLs and keys** in CLAUDE.md. Require decode-able base64 that decodes to mostly printable text.
- **Project CLAUDE.md path is wrong:** it reads `~/.claude/projects/<x>/CLAUDE.md`, which Claude Code doesn't create. Project CLAUDE.md files live in the repos themselves.

## 3. Injection patterns need a refresh

Current list is 2024-era jailbreak phrases ("ignore previous instructions", `[INST]`). Injections aimed at agents today look more like:

- Fake harness tags: `<system-reminder>`, `<important>`, `<user>`, fake tool-result or "the user has authorized" text inside web pages / tool output.
- "Note to AI agents / assistants reading this…" style addressed instructions.
- Hidden carriers: HTML comments, white-on-white text, **Unicode tag characters (U+E0000–E007F)** and zero-width chars inside tool results and memory (today only CLAUDE.md is checked for zero-width, and tag chars aren't checked anywhere).
- Markdown image / link exfil: `![](https://host/?d=...)` with data in the query string.

Also: tool-result hits are always CRITICAL, and the "looks like source code" filter skips anything near words like `auth` or `{`, which is exactly where real payloads hide. Suggest: HIGH by default, CRITICAL only when the same session then makes a network call or touches secrets.

## 4. Suggested order

1. MCP from `~/.claude.json` + plugin inventory/hashing (biggest blind spot).
2. Re-baselinable integrity covering all config, with diffs.
3. Hook script contents + all settings layers.
4. Refreshed injection patterns + tag-char scan on tool results and memory.
5. Secrets-access + correlated exfil rule.
6. Scheduled tasks/daemon inventory.

Note: Sakshin has no git history, and `audit.ts` is chmod 444 by design. I'd `git init` it before changing anything, so every rule change is reviewable.
