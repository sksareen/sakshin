# Contributing to Sakshin

Thanks for helping. By taking part you agree to the
[Code of Conduct](CODE_OF_CONDUCT.md). Report bypasses privately, as described in
[SECURITY.md](SECURITY.md).

## Develop

```bash
npm install
npm test             # the audit against fake HOME directories in tests/fixtures
npm run typecheck
cd menubar && swift build   # menu bar app, macOS only
```

CI runs the tests on Linux and macOS and builds the menu bar app on macOS for every
pull request.

## Ground rules

- **Read-only and offline.** No network calls, no writes outside the files listed
  in the README, nothing that needs admin rights.
- **Every finding says what to do.** Anything above INFO needs a one-line `fix`.
- **Every new check has a test**, with a fixture under `tests/fixtures/dirty` that
  fires it and nothing under `tests/fixtures/clean` that does. Machine probes are
  stubbed with `SAKSHIN_PROBES`, so tests never read the real Mac.
- **Noise is a bug.** If a check fires on normal use, lower its severity or make it
  smarter before adding it.
- Add a line to [CHANGELOG.md](CHANGELOG.md) under *Unreleased* for anything a
  user would notice.
