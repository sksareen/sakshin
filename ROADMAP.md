# Sakshin roadmap

Sakshin watches the place where AI agents meet your Mac. v0.3 covers Claude Code config, session logs and basic Mac posture. This is what comes next, cheapest first.

## Shipped in v0.3 (2026-12-18)
- **Mac posture:** firewall and stealth mode, FileVault, SIP, Gatekeeper, automatic login, public Tailscale Funnel, credential files in Downloads/Desktop, disk almost full.
- **Persistence:** new or changed LaunchAgents/LaunchDaemons alert as "New login/background job". Older baselines adopt them silently.
- **Exposed databases:** Postgres, Redis, Mongo and similar listening on 0.0.0.0 are flagged MEDIUM.
- **Less noise:** using a `.env` key to call an API in the same command is now LOW, not CRITICAL. Sending SSH, AWS or keychain credentials stays CRITICAL.
- **Menu bar:** calmer panel; findings can be fixed in place.

## Shipped in v0.4 (2026-12-18): best-practice pass
Borrowed from the CIS Apple macOS Benchmark (Level 1) and NIST's macOS Security Compliance Project, limited to checks that run locally without admin:
- Screen locks with a password immediately (≤5 min) after sleep or screen saver
- Guest account off
- Automatic security updates: update checks, Security Responses and XProtect data files stay on; pending updates noted
- Sharing services (SSH, Screen Sharing, Remote Management, SMB/AFP) not open to the network
From OWASP's Top 10 for Agentic Applications, the existing checks already cover tool misuse, privilege abuse (broad auto-allows), supply chain (MCP, plugins), memory poisoning and goal hijack (injection). "Least agency" is the principle behind the permission findings.

## Shipped in v0.5 (2026-12-18): developer-machine pass
- **Claude Code secret guardrails:** warns when no `permissions.deny` rule keeps Claude out of `.env` files and `~/.ssh`, and suggests the Bash sandbox. Deny rules are enforced; CLAUDE.md instructions are only advisory.
- **SSH keys without a passphrase.**
- **npm install scripts** run automatically. `ignore-scripts=true` closes the route the Shai-Hulud worms used.
- **Editor tasks that auto-run on folder open** (`.vscode`/`.cursor` `tasks.json` with `runOn: folderOpen`). This is the newer worm persistence trick.
- **`.env` files committed to git** in projects Claude Code has worked in.

## Next (small, high value)
1. **One-click fixes for safe cases:** turn on firewall stealth mode, `tailscale funnel reset`, move credential files to a locked `~/Secrets` folder. Each shows the exact command and asks first.
2. **Agent cost/abuse guard:** flag apps that are publicly reachable and hold LLM keys (OpenRouter, Anthropic, OpenAI), e.g. Funnel or ngrok in front of a server that reads `OPENROUTER_API_KEY`.
3. **Secrets in git history:** high-entropy keys in tracked files and past commits (local `git grep`/`git log -p` only, no network).
3b. **Privacy permissions (TCC):** list apps with Full Disk Access, Accessibility, Screen Recording and Input Monitoring. Needs Full Disk Access for Sakshin itself.
3c. **Objective-See style checks:** keyloggers via event taps (like ReiKey), and unsigned login items (like KnockKnock).
4. **SSH hygiene:** unencrypted private keys, `PermitRootLogin`, old `authorized_keys` entries, keys without a passphrase.
5. **MCP pinning:** propose exact versions for `npx -y` / `uvx` servers from the local cache, then flag when they change.
6. **Weekly digest:** one notification summarising what changed (new MCP servers, plugins, login items, ports) instead of per-scan alerts.

## Later (bigger)
- **Live mode:** a PreToolUse hook that blocks credential reads followed by network calls in real time, instead of finding them afterwards in logs.
- **Network egress view:** which processes talked to which hosts today (via `nettop`/`lsof` snapshots), with "first time seen" highlighting.
- **Browser extension audit:** extensions with "read all sites" permission in Chrome, Brave and Arc.
- **App signatures:** flag running apps that are unsigned or ad-hoc signed and not built by you.
- **Codex, Cursor, Antigravity, T3 Code:** the same config and session checks for the other agents you use.
- **Signed release + Homebrew tap**, so Sakshin can update itself without `git pull`.

## Principles
Local only, read-only by default, every finding says what to do, and anything that changes the system asks first.
