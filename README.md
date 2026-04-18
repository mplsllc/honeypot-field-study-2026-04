# Honeypot Field Study

**Author:** MPLS LLC (`mp.ls`)
**Period covered:** 2026-03-29 — 2026-04-18 (21 days)
**Sensor:** single-host HTTP honeypot deployed behind a production web application
**Repo status:** public release of collected telemetry, actor dossiers, and methodology

---

## What this is

A twenty-one-day observational study of automated and semi-automated attacks against a small public web host. The host runs a legitimate service, serves real users, and is also instrumented with a Go-based trap layer that captures, profiles, and reports abuse activity.

This repository contains:

- **[EXECUTIVE_SUMMARY.md](EXECUTIVE_SUMMARY.md)** — topline numbers and headline findings
- **[METHODOLOGY.md](METHODOLOGY.md)** — what the honeypot does, what it collects, and what the limits are
- **[LESSONS.md](LESSONS.md)** — what ran well, what didn't, and what we'd change
- **[TIMELINE.md](TIMELINE.md)** — day-by-day log of notable events
- **[actors/](actors/)** — individual dossiers on the operators we identified
- **[iocs/](iocs/)** — machine-readable indicator feeds (CSV + plain-text one-per-line)
- **[data/](data/)** — raw CSV exports from the honeypot database
- **[tools/](tools/)** — architecture notes on the sensor we built and notes on the tooling we recovered from attacker uploads

## Scope and claims

Everything in this repository reflects what was **observed on one sensor** during the study period. Attribution is based on network telemetry, captured payloads, and open-source context; it is not confirmed by law enforcement or by the actors themselves. Where confidence is medium or low, it is marked as such.

We do **not** claim:

- that these actors only targeted this host — most of what was captured is opportunistic mass scanning,
- that the IP addresses recorded are the real physical location of any individual — proxies, VPNs, and mobile IPv6 allocations make that a separate question,
- that we have identified the full toolchain of any actor — only the portion that was uploaded to our trap endpoints.

Payload hashes are published; payload binaries are **not** included in this repository. Researchers who need a sample can contact us.

## License

- Text and analysis: CC-BY-4.0
- CSV data and IOC feeds: CC0 (public domain dedication — use freely in blocklists and detection rules)

## Contact

Security reports, sample requests, and corrections: `hello@mp.ls`
