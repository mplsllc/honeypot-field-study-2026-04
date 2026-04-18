# Tools

Two categories of tools are documented here:

1. **[honeypot-architecture.md](honeypot-architecture.md)** — the sensor we built. How it's structured, what each module does, what we'd recommend if you want to build one like it.
2. **[attacker-tooling.md](attacker-tooling.md)** — the tools we recovered from attacker uploads. Enough detail to defend against them without republishing the malware.
3. **[canary-mysql-trap.md](canary-mysql-trap.md)** — standalone writeup of the single most productive trap in our deployment, with enough implementation detail to replicate it.

## Why publish tool details

For the sensor: someone else running a similar deployment should be able to copy the useful ideas without reverse-engineering them from scratch. We describe the architecture at a level that is replicable without giving anyone a pre-built offensive tool.

For attacker tooling: defenders need to know what the payload does in order to detect or block it. We describe behavior, IOCs, and file structure. We do not distribute the binaries themselves. Sample hashes are public for researchers who obtain copies through other means.

## Source code references

The sensor's Go source lives in the main MPLS LLC monorepo at `cmd/honeypot/`. It is not in this repository because:

- it is intertwined with the main application's routing and config,
- it contains internal paths and hostnames not suitable for publication,
- and extracting a clean standalone version is a future project rather than part of this study.

Module-level notes in [honeypot-architecture.md](honeypot-architecture.md) reference file names in that tree for internal researchers; external readers should treat those references as architecture landmarks, not as available source paths.
