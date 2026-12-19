# Security policy

Sakshin is a security tool, so a bug that makes it miss something, or makes it
unsafe to run, is a security bug.

## Reporting a vulnerability

Please **do not open a public issue**. Use GitHub's
[private vulnerability reporting](https://github.com/sksareen/sakshin/security/advisories/new)
instead. You should get a first reply within a few days.

## What counts

- A way to change an agent's config, hooks, MCP servers or plugins that the
  integrity baseline does not report, or a way to edit the baseline without the
  token that is not reported as tampering.
- Prompt injection or credential exfil patterns that slip past the session checks.
- Sakshin itself making a network call, writing files other than those listed in
  the README, or showing a secret unmasked.
- The menu bar app running commands it shouldn't (*Fix with Claude* and *Free up
  space…* only open Terminal with a prepared prompt).

False positives and missed checks that are not bypasses are welcome as normal
issues.
