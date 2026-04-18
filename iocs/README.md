# IOC Feeds

Machine-readable indicator feeds from the study. Two formats:

- **`iocs.csv`** — full IOC table with actor attribution, confidence, first/last seen, and context. Source of truth.
- **plain `.txt` files** — one indicator per line, no header, comments prefixed with `#`. Direct-ingest format for blocklist systems that can't parse CSV.

| file | type | count |
|---|---|---|
| [iocs.csv](iocs.csv) | full CSV with metadata | 14 rows |
| [hashes.txt](hashes.txt) | SHA-256 file hashes | 5 hashes |
| [domains.txt](domains.txt) | domains | 2 domains |
| [emails.txt](emails.txt) | attacker email addresses | 1 email |
| [c2-urls.txt](c2-urls.txt) | command-and-control URLs | 4 URLs |
| [ips.txt](ips.txt) | source IPs with context | varies |
| [ip-ranges.txt](ip-ranges.txt) | IPv6 ranges (CIDR) | 2 ranges |

## Confidence levels

Inherited from the source database:

- **high** — directly observed in our telemetry or captured payload; no ambiguity
- **medium** — corroborated by multiple observations but could have alternate explanations
- **low** — suggestive only; usually means shared infrastructure (Cloudflare WARP, VPN exit nodes) where the IOC is not genuinely the actor's own

When using these feeds for blocking, **do not block on `low`-confidence IOCs alone**. The Cloudflare WARP IPs in particular will produce false positives because they're shared by legitimate users.

## License

All files in this directory are released under **CC0** (public domain dedication). Use them in commercial blocklists, SIEM rules, vendor products — no attribution required.

## Updates

This is a point-in-time snapshot from the study window (2026-03-29 to 2026-04-18). It is not a continuously-updated feed. If you are using these IOCs in production detection, treat them as historical context, not current threat intelligence.
