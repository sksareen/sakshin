# Sakshin menu bar

A small macOS menu bar app for Sakshin. It runs `audit.ts --json` on a schedule and shows the result behind a shield in the menu bar.

- **Menu bar:** ✓ shield when clear, ! or × shield with a count when there are high or critical findings.
- **Panel:** headline ("All clear" / "2 things to look at"), severity counts, findings you can expand (evidence, what to do about it, reveal file in Finder, copy), and a "This Mac" card (memory, CPU load, busiest process, listening ports).
- **Notifications:** once per new high or critical finding.
- **Settings (gear):** look-back window (1h / 24h / 7d), scan interval (5m / 15m / 1h / manual), show info findings, open at login.
- **Full report:** opens the colour TUI (`--full`) in Terminal.

Nothing leaves your Mac. The app reads `~/.sakshin_token` and passes it to the audit exactly like the `sakshin` shell alias does; `audit.ts` is not modified.

## Build

Needs macOS 13+, Xcode command line tools, and `npm install` + `npm run setup` already done in this folder.

```bash
cd ~/coding/sakshin
./menubar/build.sh        # builds ~/Applications/Sakshin.app and opens it
```

If Sakshin lives somewhere other than `~/coding/sakshin`: `defaults write com.sakshin.menubar sakshinDir /path/to/sakshin`.
