# Sakshin

A local security auditor for a Claude Code setup on macOS. It is read-only, makes no network calls, and will not run without your token. Every finding above INFO comes with a one-line "what to do about it".

## What it checks

| Area | What is looked at | Examples of what gets flagged |
|---|---|---|
| **Integrity** | A baseline of settings (per key), MCP servers, plugins (every hook, MCP and skill file), hook scripts, scheduled tasks, CLAUDE.md, rules, skills, commands, agents | "New MCP server since baseline: added x", "modified hooks.Stop", a baseline edited without the token |
| **Settings** | `~/.claude/settings.json`, `settings.local.json`, and each project's `.claude/settings*.json` | `bypassPermissions`, bare `Bash` / `Bash(*)`, `mcp__*`, `enableAllProjectMcpServers`, a foreign `ANTHROPIC_BASE_URL` |
| **Hooks** | Hook commands from every settings layer and plugin, plus the script files they run | data sent to an external host, download piped into a shell, credential reads, unpinned `npx -y`, missing scripts |
| **MCP** | `~/.claude.json` (user and per project), repo `.mcp.json`, plugin servers | untrusted remote servers, plain http, tunnels and proxies, unpinned `npx -y` / `uvx` |
| **Plugins** | Enabled plugins under `~/.claude/plugins` | plugins that can send messages out, untrusted marketplaces, injected text in plugin skills |
| **Instructions** | CLAUDE.md (user and repo), `CLAUDE.local.md`, rules, skills, commands, agents, scheduled task prompts, memory | override / secrecy / exfil instructions, invisible Unicode tag text, zero-width runs, base64 that decodes to prose, image-URL exfil |
| **Sessions** | Tool calls and tool results in recent session logs | injection in web / MCP output (HIGH; CRITICAL if the session then makes a network call or touches credentials), credential access, outbound data, the two together, destructive commands |
| **Ports** | Listening TCP ports | dev servers bound to 0.0.0.0 |

Projects are the paths listed in `~/.claude.json` (plus `projectRoots` from the config).

## Setup

```bash
npm install
npm run setup     # writes ~/.sakshin_token and the first baseline, prints a shell alias
sakshin            # last 24h
sakshin --since=7d --full
sakshin --json     # { findings, system, elapsed_ms } for the menu bar app
```

Exit code: 2 if anything is critical, 1 if anything is high (terminal mode only), else 0.

## After you change your config: `--accept`

Integrity findings say what changed by name. When the change is yours:

```bash
sakshin --accept   # prints the diff it is accepting, then re-baselines
```

This is the only thing Sakshin ever writes (`~/.sakshin_integrity`). The baseline is signed with your token, so editing it by hand is reported as tampering. Routine churn does not need accepting: new sessions, task run state, and `permissions.allow` edits (reported as LOW; broad rules are flagged on their own).

## Config: `~/.sakshin.json` (optional)

Each list replaces its default. Unknown keys are reported.

```json
{
  "trustedMcpServers": ["sauron", "point", "coop"],
  "trustedPlugins": ["point@point-mac"],
  "trustedMarketplaces": ["claude-plugins-official"],
  "trustedHosts": ["api.github.com"],
  "ignorePorts": [3000],
  "ignoreProcesses": ["ControlCenter", "rapportd"],
  "watchPaths": ["~/bin/my-hook-helper.sh"],
  "projectRoots": ["~/coding/some-repo"],
  "ignore": ["PLUGINS: Plugins that can send messages out"]
}
```

`ignore` entries are substrings of `CATEGORY: message`. `watchPaths` adds files or folders to the baseline. The config file is itself baselined, so a change to it shows up under Integrity.

## Menu bar app

`./menubar/build.sh` builds a small macOS menu bar app that runs `audit.ts --json` on a schedule, notifies once per new high or critical finding, and shows each finding with its evidence and fix. See `menubar/README.md`.

## Tests

```bash
npm test          # runs the audit against fake HOME directories in tests/fixtures
npm run typecheck
```

`tests/fixtures/dirty` contains live injection and exfil samples on purpose. Hidden characters are generated at test time from `__TAGS[...]__` placeholders, so no file in the repo contains invisible text.
