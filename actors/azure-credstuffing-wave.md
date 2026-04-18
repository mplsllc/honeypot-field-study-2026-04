# Azure cred-stuffing wave — `MICROSOFT-CORP-MSN-AS-BLOCK` (ASN 8075)

**Classification:** distributed scanning campaign using Azure egress IPs
**Confidence:** medium (pattern clearly visible; single-operator attribution not confirmed)
**First observed:** 2026-03-30
**Last observed:** 2026-04-18 (ongoing)
**Status:** active

## Pattern summary

Across the 21-day window, **68 distinct Microsoft Azure IPs** triggered enough activity to generate an auto-dispatched abuse report. All traced to `abuse@microsoft.com` under ASN 8075. This is the single largest provider-cluster in our dataset — triple the size of the next-largest (`nextgenwebs.es` and `digitalocean.com`, 18 IPs each).

No Azure IP in our data persisted for more than 1–2 days before rotating to a fresh one. This is the canonical shape of a distributed scanning campaign running out of cloud VMs: spin up, scan for ~24 hours, move on, spin up a fresh IP from the same ASN's pool.

## Evidence this is a single operator (or small group)

Circumstantial but consistent:

- **Consistent trap signature.** Most Azure IPs hit the same cluster of paths: `/wp-login.php`, `/xmlrpc.php`, `/wp-admin/`, `/wp-content/plugins/*`, several `/.env*` variants. Non-Azure scanners in our dataset have different path signatures.
- **Consistent hit-count range.** Reports against Azure IPs averaged **8 hits per IP** (range 3–26) before the IP rotated out. That's a narrow distribution consistent with a single tool's scan plan.
- **Rotation pace.** A fresh Azure IP per 6–12 hours suggests a script that cycles through rented VM instances on a schedule rather than independent operators.
- **Same source ASN.** All 68 IPs come from ASN 8075 (`MICROSOFT-CORP-MSN-AS-BLOCK`), the Azure public-cloud block. No overlap with Azure's residential or enterprise ranges.

What we **can't** confirm: whether one person/group controls all 68 VMs, or whether multiple customers of a shared scanning service are sharing an Azure subscription pool.

## Per-IP sample (last 20 reported)

| IP | hits at report time | reported |
|---|---|---|
| `20.111.61.194` | 9 | 2026-04-18 |
| `158.158.1.227` | 6 | 2026-04-18 |
| `4.232.146.182` | 11 | 2026-04-18 |
| `20.203.143.130` | 13 | 2026-04-18 |
| `68.221.134.82` | 10 | 2026-04-18 |
| `20.251.10.132` | 4 | 2026-04-17 |
| `4.235.87.26` | 8 | 2026-04-17 |
| `172.213.216.54` | 5 | 2026-04-17 |
| `172.213.226.43` | 5 | 2026-04-17 |
| `20.166.7.149` | 10 | 2026-04-17 |
| `4.213.99.137` | 4 | 2026-04-17 |
| `20.151.105.117` | 16 | 2026-04-17 |
| `132.196.61.110` | 13 | 2026-04-16 |
| `20.215.69.226` | 9 | 2026-04-16 |
| `4.211.248.24` | 7 | 2026-04-16 |
| `20.92.87.114` | 7 | 2026-04-16 |
| `20.203.186.201` | 10 | 2026-04-16 |
| `4.193.181.33` | 8 | 2026-04-16 |
| `4.219.0.8` | 8 | 2026-04-16 |
| `20.203.253.182` | 26 | 2026-04-15 |

Full list in [../data/abuse-reports.csv](../data/abuse-reports.csv) filtered on `abuse_email='abuse@microsoft.com'`.

## Abuse reporting outcome

All 68 reports went to `abuse@microsoft.com`. **Zero replies. Zero ticket references parsed.** Microsoft's abuse pipeline is the canonical example of abuse reporting as a write-only channel in our dataset.

We cannot determine from our end whether Microsoft acted. If they did, the pace of IP rotation should have slowed; we observe no such slowdown through April 18.

## IOCs

The IPs themselves rotate too fast to be useful as point IOCs. The actionable indicator is the pattern:

- **Source ASN:** 8075 (Microsoft Azure public cloud)
- **Path signature:** any two or more of `/wp-login.php`, `/xmlrpc.php`, `/wp-admin/`, `/.env`, `/.env.local`, `/.env.production`, `/.env.bak`, `/.env.backup`, `/vendor/phpunit/phpunit/src/Util/PHP/eval-stdin.php`
- **Cadence:** 3–26 hits in a single burst, then radio silence from the IP

## Detection suggestions

- If your infrastructure does not legitimately receive HTTPS traffic from Azure public-cloud ranges (`20.0.0.0/8` Azure, `4.208.0.0/12` Azure, `68.208.0.0/13` Azure, etc.), aggressive IP-range blocking at the CDN layer is reasonable.
- For those who need to accept Azure traffic, a rate limit + path-match rule catches this pattern cleanly: `>5 requests to /wp-* OR /.env* within 60s from a single IP → block 24h`.
- Logging the ASN as an early signal (per-ASN hit rate) surfaces this cluster before any individual IP reaches the report threshold.

## Open questions

- **Is this the same campaign as the non-Azure WP scanners?** Many non-Azure IPs in our dataset hit the same paths. Path signature is generic enough that it doesn't cluster cleanly.
- **What is the campaign's target?** If they get a hit (valid creds, successful RCE on `eval-stdin.php`, leaked `.env`), what happens next? We don't know because we don't let them succeed. That's the limit of a non-interactive honeypot.
- **Is any of this inside Microsoft's default TOS enforcement?** Azure TOS prohibits scanning; routinely-abused customer VMs should trigger their internal abuse handling. Unclear why 68 IPs rotated freely across 21 days without visible pushback.
