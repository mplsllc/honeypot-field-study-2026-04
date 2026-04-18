# Raw data exports

Machine-readable CSV extracts from the honeypot PostgreSQL database. Generated 2026-04-18 at the close of the study window.

## License

All CSVs in this directory are released under **CC0** (public domain dedication).

## Files

| file | rows | description |
|---|---|---|
| [tracked-attackers.csv](tracked-attackers.csv) | 61 | per-IP summary of attackers exceeding the tracking threshold, with ASN / ISP / probe-banner data |
| [abuse-reports.csv](abuse-reports.csv) | 181 | abuse reports sent, per-report delivery status and hit count at report time |
| [uploads.csv](uploads.csv) | 8 | files uploaded to trap endpoints, with SHA-256 and per-file notes |
| [c2-infrastructure.csv](c2-infrastructure.csv) | 3 | polled C2 endpoints, latest status and total poll count |
| [credential-submissions.csv](credential-submissions.csv) | 22 | distinct username/password pairs submitted to login traps |
| [trap-statistics.csv](trap-statistics.csv) | 31 | per-trap hit counts and unique IP counts |
| [geographic-distribution.csv](geographic-distribution.csv) | 67 | per-country hit counts (from Cloudflare edge) |
| [daily-volume.csv](daily-volume.csv) | 21 | per-day totals: hits, unique IPs, trap types, cred submissions |

## Column notes

### `tracked-attackers.csv`

- `open_ports` is a Postgres array literal rendered as `{22,80,443}`. Empty is `{}`.
- `http_server`, `http_title`, `ssh_banner` are from active banner-grab probes. Last probe run was 2026-04-07; IPs added after that date do not have banner data.
- `login_attempts` is always `0` due to a known pipeline bug (see [../LESSONS.md](../LESSONS.md#enrichment-gaps)) — the actual credential data is in `credential-submissions.csv`.

### `abuse-reports.csv`

- `status` is `sent` for all rows. There is no `replied` status in our data because no replies were received or parsed.
- `body_oneline` is the report body with `\n` and `\r` collapsed to spaces for CSV safety. Original reports contained proper newlines.

### `uploads.csv`

- `c2_urls` is pipe-delimited (`|`) because commas appear inside URLs. Split on `|` if parsing.
- `actor` is `unlinked` when the row's `actor_id` was null in the source database. Five of eight uploads are unlinked due to a known auto-linking pipeline bug; their hashes match the linked rows and should be treated as attributable.

### `daily-volume.csv`

- `hits` column is dominated by git-scanner traffic from 2026-04-11 onwards. Subtract `trap_type='git*'` activity if studying non-git attack patterns.

## How to load

### Pandas (Python)

```python
import pandas as pd

attackers = pd.read_csv('data/tracked-attackers.csv')
reports = pd.read_csv('data/abuse-reports.csv', parse_dates=['sent_at','reply_received_at','created_at'])
uploads = pd.read_csv('data/uploads.csv', parse_dates=['created_at'])
```

### DuckDB (SQL on CSVs directly)

```sql
SELECT COUNT(*), AVG(hit_count_at_report)
FROM 'data/abuse-reports.csv'
WHERE abuse_email = 'abuse@microsoft.com';
```

### Postgres (COPY)

```sql
CREATE TEMP TABLE attackers (ip inet, country text, asn_number int, /* ... */);
\COPY attackers FROM 'data/tracked-attackers.csv' CSV HEADER;
```

## Known data quality issues

These are documented in [../LESSONS.md](../LESSONS.md) but re-stated here for researchers using the CSVs:

- `tracked-attackers.csv`: `abuseipdb_score` column is not present because every row was null. `login_attempts` is always 0 (pipeline bug). `probed_at` stops at 2026-04-07.
- `c2-infrastructure.csv`: only 3 rows because only 3 distinct C2 URLs were ever populated. Expand only after more actor profiles are written.
- `credential-submissions.csv`: 22 distinct pairs from 257 total submissions — most submissions are duplicates. The file shows distinct combinations; actual per-IP volume is higher.

## Reproducing these extracts

Queries used to generate each CSV are reproducible from the schema. If you have access to the source database, rerun with the same queries (see comments in the original extraction script — not published here due to containing credentials). For external researchers wanting to reproduce on their own sensor, the column set is documented; the queries are straightforward `SELECT … FROM honeypot.<table> GROUP BY …`.
