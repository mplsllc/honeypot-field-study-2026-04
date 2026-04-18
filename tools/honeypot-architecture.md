# Sensor Architecture

A description of how the honeypot we deployed for this study is structured. This is **not a drop-in code release**; it is a design note sufficient for someone else to build an equivalent sensor from scratch.

## High-level shape

```
┌─────────────────┐       ┌──────────────────┐        ┌──────────────────┐
│   Cloudflare    │──────▶│    nginx (host)  │───────▶│  real web app    │
│   edge          │       │                  │        │  :8211           │
└─────────────────┘       │  honey-path      │
                          │  routes ──────┐  │        ┌──────────────────┐
                          │               │  │───────▶│  honeypot (LXC)  │
                          └───────────────┼──┘        │  :80 + :3306     │
                                          ▼           └────────┬─────────┘
                                   ~200 specific                │
                                   URL patterns                 ▼
                                                       ┌──────────────────┐
                                                       │ PostgreSQL       │
                                                       │ honeypot schema  │
                                                       └──────────────────┘
```

The public host only advertises one service. Cloudflare fronts it. nginx on the host terminates TLS and inspects the URL. Anything matching a honey-path pattern (a few dozen regex rules) is proxied to the LXC container running the Go honeypot binary; everything else goes to the real app. Attackers hitting honey paths never see the real application and never see their traffic getting special handling — to them it looks like the whole site is a vulnerable PHP/WordPress installation.

Running the honeypot in an LXC container rather than as a second systemd service on the host matters: if the honeypot is ever genuinely exploited by something we didn't anticipate, the blast radius stops at the container boundary. The container has no credentials, no shared filesystem, and a dedicated PostgreSQL user scoped to the `honeypot` schema only.

## Modules

Conceptual modules, each is a Go file in the source tree. File names in parentheses are the internal tree in our monorepo — referenced as landmarks, not as published source.

| module | purpose |
|---|---|
| `main.go` | HTTP router, DB connection pool, graceful shutdown |
| `wordpress.go` | WP-specific routes: `/wp-login.php`, `/xmlrpc.php`, plugin paths |
| `phpmyadmin.go` | phpMyAdmin routes and fake login page |
| `webmail.go` | fake Roundcube/webmail login page — cred capture |
| `canary_mysql.go` | TCP listener on 3306 speaking the MySQL handshake |
| `operator_tracking.go` | writes enriched `tracked_attackers` summary rows |
| `actors.go` | links rows to `actor_profiles` by SHA-256 and IP range |
| `c2_monitor.go` | scheduled poll of known C2 URLs, records status |
| `public_dashboard.go` / `public_dashboard_html.go` | the public-facing intel dashboard |
| `public_actors.go` | public actor-profile pages (only `published=true` profiles) |
| `public_ioc_feed.go` | plain-text IOC feed at `/bot-intel/feed` |
| `public_malware.go` | per-hash payload metadata (no binary download) |
| `public_methodology.go` | public methodology page |

## Request lifecycle

1. Request arrives at nginx via Cloudflare. nginx matches honey-path pattern, proxies to container (`proxy_pass http://10.100.0.2:80;`). Original headers including `CF-Connecting-IP`, `CF-IPCountry`, `CF-Ray` are forwarded.
2. Go router classifies the path to a `trap_type`. For login forms, parses body for `username`/`password` / `log`/`pwd` fields. For file uploads, reads multipart body into a `bytes.Buffer`.
3. Single INSERT into `honeypot.bot_intel`. This is the canonical telemetry record. No buffering, no batching — every request is its own row. At peak traffic (~700K/day during the git flood) this was fine; index maintenance is the bottleneck if you push past ~10M inserts/day.
4. If the request included an upload, hash the bytes and insert into `honeypot.honeypot_uploads` with the raw file_data as `bytea`. Compute `actor_id` by joining against known-hash IOCs and known-IP-range IOCs.
5. Response is a stock-looking fake: a WordPress login form, a PHPMyAdmin page, an nginx 404, or (for a fraction of endpoints) a planted canary — a response containing a tracking pixel, a redirect, a cookie, or a blob of JS that sets one of the behavioral flags if the bot follows it.

## Protocol canary (MySQL)

`canary_mysql.go` listens on TCP 3306 and speaks just enough of the MySQL protocol to keep a client session alive for a few seconds:

1. On accept, send a realistic server greeting (protocol version 10, server version `8.0.36-0ubuntu0.22.04.1`, capability flags, auth plugin `caching_sha2_password`, 20-byte challenge).
2. Read one handshake response from the client. Record any username/password attempted.
3. Respond with an access-denied error packet and close.

Total: ~80 LoC. Captured 37 unique IPs across the study window, one of which turned into an 8-day persistent operator (see [../actors/158.94.208.25-mysql-hammerer.md](../actors/158.94.208.25-mysql-hammerer.md)). Highest signal-to-effort ratio of any component.

## Public surface

The sensor hosts its own public-facing intel site (not linked to from the main application). Routes:

- `/bot-intel/` — dashboard with summary stats
- `/bot-intel/actors` — list of `published=true` actor profiles
- `/bot-intel/actors/:handle` — individual profile
- `/bot-intel/feed` — plain-text IOC feed for direct ingestion
- `/bot-intel/malware/:sha256` — per-upload metadata page
- `/bot-intel/methodology` — methodology page

We intentionally did not drive traffic to this surface during the study; readership metrics are unknown.

## Data storage

Schema: `honeypot.*`. Eight tables:

```
honeypot_sessions       (legacy, largely unused)
honeypot_uploads        (file_data bytea, sha256, actor_id)
bot_intel               (one row per request, 14M+ rows, indexed on ip/created_at/trap_type)
tracked_attackers       (one row per IP, rolled up from bot_intel)
actor_profiles          (human-written dossiers)
actor_iocs              (individual IOCs tied to actor_profiles)
abuse_reports           (outbound abuse emails with delivery status)
c2_checks               (polled C2 endpoints with http_status)
operator_sightings      (future/unused)
```

The core table is `bot_intel`. Everything else is either a rollup, a link, or a side-effect record.

## What we would change

All of these are captured in [../LESSONS.md](../LESSONS.md) with context, but the architectural ones:

- **Pre-compute `actor_id` on insert** via DB trigger, rather than batch reconciliation. We have an active bug where fresh uploads with a known hash aren't being linked.
- **Separate the `bot_intel` table into hot and cold partitions.** Git-scanner rows dominate storage and make queries slow. A `bot_intel_git` table for `trap_type LIKE 'git%'` and `bot_intel` for everything else would split the signal from the noise cleanly.
- **Add a `session_id` column** that groups requests from the same IP+UA within a 10-minute window. Single-request attacks look the same as multi-step attacks in the current schema.
- **Switch from SMTP abuse reporting to a reporting API** (AbuseIPDB API, Shadowserver). The SMTP approach gets bounced when our sender reputation is low, and providers ignore it anyway.

## If you want to build this yourself

Minimum viable equivalent:

1. A reverse-proxy rule (nginx, Caddy, Envoy) that routes honey paths away from your real app to a dedicated handler.
2. A Go HTTP server (or your language of choice) that logs one row per request with: IP, method, path, UA, cf_country, trap_type, and body for uploads.
3. A Postgres table with those columns plus an auto-generated `created_at`. Nothing fancy.
4. A `/canary-mysql` TCP listener if you have port 3306 available. Highest ROI of any component.
5. A daily rollup script that summarizes per-IP into a second table. Dashboards read from the rollup.
6. A human who reads the interesting rows weekly and writes actor profiles when patterns emerge.

Steps 1-4 are a weekend. Step 6 is where the value is.
