# Methodology

## Deployment

The sensor is a Go daemon (`honeypot`) running inside an LXC container on the same physical host as a live web application. Cloudflare fronts both, so we see `CF-Connecting-IP`, `CF-IPCountry`, and related headers on each request. The sensor binds to ports 80 and 3306 inside the container; an nginx instance on the host proxies selected paths to the container rather than to the real application.

Paths proxied to the honeypot include everything in `/wp-admin`, `/wp-content`, `/wp-includes`, `/wp-login.php`, `/xmlrpc.php`, `/.git/*`, `/.env*`, `/phpmyadmin/*`, `/vendor/*`, and several handfuls of canary filenames that exist nowhere on the real site. All other paths go to the real application. This means the honeypot only ever sees traffic that chose an attacker-associated path — it never sees legitimate user traffic, so the base rate is close to zero.

## What each request writes

Every inbound request generates one row in `honeypot.bot_intel` with the following fields relevant to this study:

- `ip`, `method`, `path`, `query_string`, `user_agent`, `headers` (jsonb of full header set)
- `cf_country`, `cf_city`, `cf_asn`, `cf_asn_org` — from the Cloudflare edge headers; null when traffic bypasses Cloudflare (direct-to-origin, e.g. git scanners using IP addresses instead of the domain)
- `cf_threat_score`, `tls_version`
- `trap_type` — categorical label assigned by the routing logic
- `submitted_username`, `submitted_password` — parsed from POST bodies on login traps
- `followed_redirect`, `executed_javascript`, `sent_cookies`, `respects_robots_txt` — behavioral flags set when a subsequent request matches a canary token planted in an earlier response
- `canary_token`, `canary_triggered_at` — when present, indicates a bot fetched a one-time token we planted
- `request_body` — raw body, truncated at a reasonable size
- `session_fingerprint` — hash of UA + Accept headers, used to cluster repeat visitors

Files uploaded via `POST` or `PUT` to trap endpoints (e.g. `/wp-admin/update.php`) are captured to `honeypot.honeypot_uploads` with SHA-256, size, content-type, and the raw bytes (`bytea`). The sensor does **not** execute or unpack anything; it only stores and labels. Unpacking is manual, post-hoc.

## Trap classes in use

| class | examples | purpose |
|---|---|---|
| `git*` | `/.git/config`, `/.git/HEAD`, `/.git/objects/**` | detect repo-leak scanners (very high volume) |
| `env` | `/.env`, `/.env.local`, `/.env.production`, `/.env.bak` | detect secrets-harvesting scans |
| `wp-*` | `/wp-login.php`, `/xmlrpc.php`, `/wp-content/plugins/*` | WordPress attack surface |
| `php-probe` | `/info.php`, `/index.php?...`, `/config.json`, `/vendor/phpunit/.../eval-stdin.php` | generic PHP RCE and probe payloads |
| `phpmyadmin` | `/phpmyadmin/*` | admin-tool probing |
| `admin-panel` | `/admin`, `/administrator`, `/controlpanel` | generic admin interface scans |
| `canary-mysql` | TCP 3306 speaking MySQL handshake | catches attackers who port-scanned and tried `mysql` |
| `gzip-bomb` | endpoints that serve a 50:1 compressed bomb | fingerprint bots that attempt decompression |
| `js-fingerprint` | endpoints that return an HTML page with a JS beacon | fingerprint bots that execute JS |
| `tracking-pixel-planted` | a 1×1 gif URL planted in HTML responses | fingerprint bots that follow resource refs |
| `recon` / `config` / `file-editor` / `file-upload` | miscellaneous honey paths | catch-all |

Trap labels come from route config; the same URL can produce different labels across time as we refine classification.

## Enrichment pipeline

Rows in `bot_intel` are periodically summarized into `honeypot.tracked_attackers`, one row per `ip`. The summary adds:

- **Network attribution** — `asn_number`, `asn_name`, `network_name`, `hosting_company` (RDAP or IPinfo lookup at probe time)
- **Abuse contact** — the `abuse_email` field from the RDAP record, or an overriding manual entry
- **Active probe** — we TCP-connect and pull banners for ports 22, 80, 443, 3306, 8080, 8443. If we get a handshake we record `ssh_banner`, `http_server`, `http_title`. `probed_at` is the last time this happened.
- **Third-party reputation** — `abuseipdb_score`, `abuseipdb_reports`, `abuseipdb_last_reported` from the AbuseIPDB API (when the enricher is run)
- **Behavioral aggregates** — `total_hits`, `traps_triggered`, `login_attempts`, `bombs_served`

The probe step was last run on **2026-04-07**; the AbuseIPDB scorer has not filled any rows during this study window despite the API key being present. Both are known gaps, documented in [LESSONS.md](LESSONS.md).

## Abuse reporting

Every tracked IP that meets a threshold (default: ≥3 hits across ≥2 trap types) triggers an auto-generated abuse report via SMTP to the `abuse_email` on its tracked record. Reports include the hit count, a sample of paths, the ASN and country, and a PGP-signed link back to the source records for verification. Delivery status, ticket references parsed from provider replies, and the reply body (when received) land in `honeypot.abuse_reports`.

## Actor linkage

`honeypot.actor_profiles` is a human-curated table. Each row is a narrative dossier on an operator or toolkit, with:
- `handle` — short identifier (e.g. `ubh-livewire31`)
- `aliases` — other names the actor goes by
- `description` — multi-paragraph prose summarizing what we know
- `tags` — categorical labels (e.g. `wordpress`, `supply-chain`, `chinese-language-tools`)
- `status` — `active`, `dormant`, or `needs_review`
- `published` — boolean, governs whether the profile is exposed on the public-facing intel site

`honeypot.actor_iocs` holds individual IOCs (IPs, ranges, hashes, domains, URLs, emails) tied to an actor by foreign key, each with a `confidence` level (`low`, `medium`, `high`) and free-text `context`.

`honeypot.honeypot_uploads.actor_id` and `honeypot.tracked_attackers.actor_id` are foreign keys that should be set once an operator is identified — this is where the current linkage is incomplete (see [LESSONS.md](LESSONS.md#enrichment-gaps)).

## Ethics and scope limits

- **No offensive operations.** The sensor does not probe source IPs unless they first scanned us, and then only passively (banner grab, no exploitation attempts).
- **No PII logging.** We drop cookies, session tokens, and anything that looks like a real user identifier before persisting. Submitted passwords are stored — those are intentionally not secret, they're brute-force candidates.
- **No public shaming of individual humans.** Where we identify a handle, alias, or email, we publish it only when it appears in a malware header, a C2 URL, or an attacker-uploaded payload — i.e. the actor chose to associate the identifier with the operation. We do not publish private identity claims we have not independently verified.
- **Cloudflare-proxy IPs are marked as such.** Many uploads arrived via Cloudflare WARP (`2a09:bac1::/32`, `104.28.0.0/15`, etc.). These IPs are **not** the attacker's source network — they are Cloudflare edges. Attributing the *IP* to an actor would be wrong; attributing the *request content* (hashes, paths, behavior) to the actor is fine.

## Limitations

- **Single sensor.** All statistics are n=1. Numbers reflect one host's visibility, not the internet's base rate.
- **Short window.** 21 days is long enough to see patterns but not long enough to measure campaign lifecycles. Sustained operators like `158.94.208.25` may simply have a campaign duration longer than our window.
- **Cloudflare bias.** Cloudflare's bot-management and IUAM pages absorb an unknown fraction of attacks before they reach us. The telemetry we have is the residue that got through Cloudflare's default ruleset.
- **Trap coverage bias.** We see git scanning, WordPress attacks, and PHP probes loudly. We see SSH brute-forcing **not at all** — the real SSH is firewalled off and the canary SSH on port 2222 is bound to localhost only. Readers should not conclude that SSH attacks are rare on the internet just because we didn't catch any.
- **Attribution confidence varies.** Every IOC in [iocs/iocs.csv](iocs/iocs.csv) has a `confidence` column. Treat `low` as suggestive, `medium` as corroborated, `high` as directly observed.
