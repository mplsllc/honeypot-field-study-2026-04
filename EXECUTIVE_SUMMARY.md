# Executive Summary

**Study window:** 2026-03-29 → 2026-04-18 (21 days)
**Sensor:** single HTTP honeypot behind Cloudflare, running alongside a live web application
**Data location:** PostgreSQL `honeypot` schema — CSV extracts in [data/](data/)

## Top-line numbers

| metric | value |
|---|---|
| Total honeypot hits | **15,111,273** |
| Unique source IPs | **3,742** |
| Trap types triggered | 31 |
| Credential submissions | 257 |
| Files uploaded by attackers | 8 (5 unique SHA-256) |
| IPs tracked in detail | 61 |
| Abuse reports dispatched | 181 |
| Abuse reports with a reply | 0 |
| C2 endpoints polled | 2,547 poll events across 3 distinct URLs |

## What the traffic looked like

99.7% of all hits (**15.07M of 15.11M**) were a single trap: `/.git/*` enumeration. Six git scanner IPs together generated more than 12M requests, almost all within a 14-day burst starting April 11.

After removing the git flood, real composition of the residual **~40K hits**:

| trap | hits | unique IPs | note |
|---|---|---|---|
| `php-probe` | 11,411 | 464 | generic PHP vuln scanning |
| `wp-content/*` | 6,950 | 2,408 | WordPress plugin probing |
| `xmlrpc.php` | 5,893 | 210 | WP brute-force via xmlrpc |
| `canary-mysql` | 4,036 | 37 | **trap-specific** — see §Canary findings |
| `wp-setup` | 3,167 | 48 | fresh-install hijacks |
| `tracking-pixel-planted` | 2,255 | 255 | bots that followed seeded 1×1 gifs |
| `.env` family | 2,223 | 290 | secrets harvesting |
| `wp-admin-browse` | 1,420 | 206 | post-auth reconnaissance |
| `wp-login` | 995 | 339 | login form probes |
| `gzip-bomb` | 429 | 93 | bots that ingested a decompression bomb |
| `js-fingerprint` | 159 | 35 | bots that executed JavaScript |

## Headline findings

### 1. Two operators documented in detail

- **[ubh-livewire31](actors/ubh-livewire31.md)** — a Bangladeshi WordPress-compromise operation using trojanized "Protect Uploads" plugins and the backdoor email `livewire31@proton.me`. Self-identifies as "UBH" (United Bangladeshi Hackers) and "Prappo Prince." Two captured payloads, linkable to an active Contabo VPS and two IPv6 ranges on Robi/Axiata Bangladesh.

- **[mrgithub89](actors/mrgithub89.md)** — the toolsmith. Not the attacker; the author of the Chinese-language PHP loader hosted at `gitlab.com/mrgithub89-group/mrgithub89-projectaa` that UBH operators pull at runtime. The three C2 URLs we've polled nightly have all been taken down by GitLab (HTTP 403).

### 2. One persistent unattributed attacker

- **[158.94.208.25](actors/158.94.208.25-mysql-hammerer.md)** — Bulgarian host running `mysql-client` against our `/canary-mysql` trap endpoint every ~30–120 seconds for eight straight days. **3,401 hits, 11-day presence, still active at time of writing.** No credentials submitted, no lateral movement attempts — a pure scanner with an unusually narrow focus. Not yet profiled in any public threat-intel feed we checked.

### 3. A Microsoft Azure scanning wave

**68 distinct Azure IPs** (`MICROSOFT-CORP-MSN-AS-BLOCK`, ASN 8075) were reported for abuse during the window — the single largest provider cluster in our dataset. Each IP only stayed around for 1–2 days before rotating, hitting `/wp-login.php`, `/xmlrpc.php`, `/.env.*`, and WordPress plugin paths. Pattern analysis in [actors/azure-credstuffing-wave.md](actors/azure-credstuffing-wave.md).

### 4. Bot tooling is sloppier than expected

- Bots fell for `js-fingerprint` (159 executed JavaScript), `tracking-pixel-planted` (2,255 fetched the seeded gif), and `gzip-bomb` (429 bots ingested the decompression bomb).
- `axios/1.13.5` cred-stuffing bots mis-parsed their own JSON bodies — we captured the `Content-Type: application/json` header as if it were a username.
- Repeat offenders sent the same POST body to the same URL for minutes or hours without any adaptive behavior when they got nonsense responses.

### 5. Abuse reporting is a one-way channel

We sent 181 abuse reports, auto-generated from the tracked_attackers table, to 39 distinct upstream providers (top five: `abuse@microsoft.com`, `abuse@nextgenwebs.es`, `abuse@digitalocean.com`, `google-cloud-compliance@google.com`, `abuse@as210558.net`). **Zero replies, zero ticket references parsed.** Some providers (Gmail-hosted abuse mailboxes, specifically) bounced our reports entirely due to the sender IP's reputation. Abuse-email as a control loop is not working.

## The five captured payloads

| SHA-256 (first 16) | filename | size | attributed actor |
|---|---|---|---|
| `25026a2788a8b7e4` | `ubh.zip` | 267 KB | ubh-livewire31 |
| `021cc19f56bfc7de` | `wordpressunauthorized.zip` | 46 KB | ubh-livewire31 |
| `1ccf18cebfa4fbdf` | `zeddplugins.zip` | 7 KB | unlinked |
| `945cb29c1f700218` | `CDX2.php` | 464 B | unlinked |
| `457b43fe4102b2f1` | `temp.zip` | 293 KB | unlinked |

Full hashes and per-file notes in [data/uploads.csv](data/uploads.csv) and [iocs/hashes.txt](iocs/hashes.txt).

## What we'd call a good investment

The single highest-signal trap per dollar of engineering effort was **`canary-mysql`**: a TCP listener on port 3306 that accepts the MySQL handshake and logs the source. It surfaced an 8-day sustained operator (`158.94.208.25`) we would not have otherwise noticed.

The single lowest-signal trap was **WordPress login simulation**. We received 339 unique IPs probing it, but of those fewer than 10 tried more than two password guesses before moving on — these were opportunistic scanners, not targeted attackers, and the value of capturing them over just 403-ing was limited.

## How to read the rest of this repo

- For **specific operators**, start in [actors/](actors/).
- For **blocklist material**, start in [iocs/](iocs/) — the `.txt` files are plain one-IOC-per-line for direct ingestion.
- For **statistical work**, the CSVs in [data/](data/) are the source of truth.
- For **replicating the sensor**, see [tools/honeypot-architecture.md](tools/honeypot-architecture.md).
