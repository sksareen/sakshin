# Changelog

All notable changes to Sakshin. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

### Changed
- Renamed from Shakti to Sakshin (साक्षी, "the witness"). Files and settings moved
  with it: `~/.sakshin.json`, `~/.sakshin_token`, `~/.sakshin_integrity`,
  `SAKSHIN_TOKEN`, `Sakshin.app` (`com.sakshin.menubar`) and
  `~/.attic/flags/sakshin.json`.

### Fixed
- `nc -U` and `UNIX-CONNECT` are local IPC, not raw network sockets.
- Free disk space counts what is really free, not purgeable space.

### Added
- After each scan, the menu bar app writes flagged agent chats to
  `~/.attic/flags/sakshin.json` for [Attic](https://github.com/sksareen/attic).

## [0.6.3] - 2026-12-18

### Added
- Menu bar values are multi-select: show any of CPU, memory and storage.
- The "This Mac" card is split into CPU, Memory, Storage and Network (0.6.1); a
  right-click menu picks what the menu bar shows (0.6.2).

## [0.6.0] - 2026-12-18

### Added
- CPU and fan tracker in the panel: busiest apps grouped by app, thermal state,
  Quit on hover, and free disk with *Free up space…*.

## [0.5.0] - 2026-12-18

### Added
- Developer-machine hygiene checks.

## [0.4.0] - 2026-12-18

### Added
- Best-practice pass from the CIS Apple macOS Benchmark (Level 1) and NIST mSCP:
  screen lock, guest account, automatic security updates, sharing services.

## [0.3.0] - 2026-12-18

### Added
- Mac posture: firewall, FileVault, SIP, Gatekeeper, automatic login, public
  Tailscale Funnel, credential files in Downloads and Desktop, disk almost full.
- Persistence baseline: new or changed LaunchAgents and LaunchDaemons.
- Exposed databases listening on 0.0.0.0.
- Triage in the menu bar: *Needs you* vs *Probably fine*, and per finding *Fix with
  Claude*, *Accept change* and *Looks fine*.

### Changed
- Less noise: using a `.env` key to call an API in the same command is LOW.

## [0.1.0] - 2026-12-17

First version: token-gated, read-only audit of a Claude Code setup (integrity
baseline, settings, hooks, MCP servers, plugins, instructions, session logs and
ports), a fixture-based test suite, and the menu bar app.

[Unreleased]: https://github.com/sksareen/sakshin/commits/main
