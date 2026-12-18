# Shakti roadmap

Shakti watches the place where AI agents meet your Mac. v0.3 covers Claude Code config, session logs and basic Mac posture. This is what comes next, cheapest first.

## Shipped in v0.3 (2026-12-18)
- **Mac posture:** firewall and stealth mode, FileVault, SIP, Gatekeeper, automatic login, public Tailscale Funnel, credential files in Downloads/Desktop, disk almost full.
- **Persistence:** new or changed LaunchAgents/LaunchDaemons alert as "New login/background job". Older baselines adopt them silently.
- **Exposed databases:** Postgres, Redis, Mongo and similar listening on 0.0.0.0 are flagged MEDIUM.
- **Less noise:** using a `.env` key to call an API in the same command is now LOW, not CRITICAL. Sending SSH, AWS or keychain credentials stays CRITICAL.
- **Menu bar:** calmer panel; findings can be fixed in place.

## Next (small, high value)
1. **One-click fixes for safe cases:** turn on firewall stealth mode, `tailscale funnel reset`, move credential files to a locked `~/Secrets` folder. Each shows the exact command and asks first.
2. **Agent cost/abuse guard:** flag apps that are publicly reachable and hold LLM keys (OpenRouter, Anthropic, OpenAI), e.g. Funnel or ngrok in front of a server that reads `OPENROUTER_API_KEY`.
3. **Secrets in git:** scan `~/coding/*` for committed `.env` files and high-entropy keys in tracked files (local `git grep` only, no network).
4. **SSH hygiene:** unencrypted private keys, `PermitRootLogin`, old `authorized_keys` entries, keys without a passphrase.
5. **MCP pinning:** propose exact versions for `npx -y` / `uvx` servers from the local cache, then flag when they change.
6. **Weekly digest:** one notification summarising what changed (new MCP servers, plugins, login items, ports) instead of per-scan alerts.

## Later (bigger)
- **Live mode:** a PreToolUse hook that blocks credential reads followed by network calls in real time, instead of finding them afterwards in logs.
- **Network egress view:** which processes talked to which hosts today (via `nettop`/`lsof` snapshots), with "first time seen" highlighting.
- **Browser extension audit:** extensions with "read all sites" permission in Chrome, Brave and Arc.
- **App signatures:** flag running apps that are unsigned or ad-hoc signed and not built by you.
- **Codex, Cursor, Antigravity, T3 Code:** the same config and session checks for the other agents you use.
- **Signed release + Homebrew tap**, so Shakti can update itself without `git pull`.

## Principles
Local only, read-only by default, every finding says what to do, and anything that changes the system asks first.
