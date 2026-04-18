# Lessons Learned

Short catalog of what worked, what didn't, and what we'd change if starting the honeypot over.

## What worked

### The single most valuable trap was the MySQL canary

Opening TCP 3306 and speaking enough of the MySQL handshake to keep a `mysql-client` session alive for a few seconds produced **4,036 hits from 37 IPs** — one of which (`158.94.208.25`) turned into an eight-day persistent operator we would never have seen through the HTTP stack alone. Cost to build: ~80 lines of Go. Cost to maintain: zero.

Generalizable lesson: protocol-level canaries on well-known ports beat HTTP endpoint canaries for surfacing targeted, low-noise attackers. The noise floor at port 3306 is several orders of magnitude lower than the noise floor at port 80.

### Behavioral flags caught automation

`executed_javascript`, `followed_redirect`, `sent_cookies`, `respects_robots_txt` — four booleans set when a request proves a bot did the follow-up. These are cheap to implement and cluster bots into tiers:

- **Tier 0** — no JS, no cookies, no redirect. Majority of scanners. Just URL-list traversal.
- **Tier 1** — follows redirects, sends cookies. A meaningful step up; can handle session state.
- **Tier 2** — executes JavaScript. Rare. In our 21-day window, only 159 hits from 35 IPs. Worth individual investigation.

### Captured uploads paid off

Eight uploads, five unique hashes, two led directly to fully-documented actor profiles. The ROI of allowing `POST` to `/wp-admin/update.php` and capturing the bytes was large — the `ubh.zip` alone contains a full post-exploitation toolkit that tied together eight IOCs.

Don't filter uploads by size or content-type too aggressively. The 464-byte `CDX2.php` was as instructive as the 267 KB `ubh.zip`.

### Human-written actor profiles beat automated clustering

We tried to cluster attackers automatically on UA + path patterns. The clusters were technically coherent but analytically useless — every scanner fell into the "hits WP and env" bucket. The two profiles that produced real intelligence (`ubh-livewire31`, `mrgithub89`) were written by hand after reading through payloads.

## What didn't work

### Abuse reporting is a write-only channel

**181 abuse reports sent. Zero replies. Zero parseable ticket references.** Most providers either don't respond at all (DigitalOcean, Microsoft, Google Cloud) or reject the email outright due to sender IP reputation (Gmail-hosted abuse mailboxes, when the sender IP has low reputation). The control loop we expected — report → provider acts → attacker IP goes dark — did not materialize at any statistically meaningful rate during the window.

If you build an abuse-reporting pipeline, build it expecting the report to be a unilateral record, not a feedback loop.

### Threshold tuning was too aggressive

113 of 181 reports (62%) went out on IPs with **fewer than 10 hits** on the honeypot. That's below the noise floor of opportunistic scanning — essentially every public-facing IPv4 host will have seen more probing than that in the same window. Providers reading our reports had no reason to treat them as urgent.

Better thresholds: ≥50 hits across ≥3 trap types, or ≥1 credential submission, or ≥1 successful upload. That would have reduced volume by ~70% and probably improved response rate.

### Enrichment gaps

These were discovered during the study but not fixed in time:

- **`abuseipdb_score` is null on every tracked_attacker.** The API key is present in the systemd environment, the column exists, but nothing writes to it. The enrichment job either is not scheduled, errors silently, or was never deployed — we didn't fully trace it.
- **`login_attempts` is always zero on tracked_attackers** despite `bot_intel.submitted_password` having 257 rows. The aggregation that should roll up per-IP cred-submit counts into the attacker summary is not running.
- **`probed_at` last filled on 2026-04-07.** Active banner grabs stopped 11 days before the end of the study. Fresh hardware fingerprints on the 40 Azure IPs and on `158.94.208.25` would have been useful.
- **SHA-256 → actor_id auto-linking is broken.** The `ubh.zip` uploaded on April 17 has the exact same hash as the sample already attributed to `ubh-livewire31` in March — but the foreign key is null. Five of eight uploads went unattributed despite the hash matches being present in the DB.

### Trap labeling drift

We changed the routing rules mid-study, so some hits are labeled `wp-admin` and some `wp-admin-browse` even though they're structurally identical. Normalizing `trap_type` across a longer window is annoying. Recommend: pick a taxonomy up front, version it explicitly in the DB schema, and only add to it — never rename.

### Public dashboard exposure

The sensor exposes a public intel dashboard at `/bot-intel/*` and an IOC feed at `/bot-intel/feed`. We did not aggressively market it during the study and have no read metrics. Unclear if it was used; unclear if exposing it matters.

## What we'd change

1. **Pre-compute actor linkage on write.** When an upload row is inserted, look up the SHA-256 against `actor_iocs.value WHERE ioc_type='hash'` and set `actor_id` immediately. Same for source IPs against known `ip_range` IOCs. This is a trigger, not a batch job.
2. **Raise the abuse-report threshold** to 50 hits or 1 credential submission. Fewer, stronger reports.
3. **Ingest Cloudflare bot-management logs** to get a count of what's being filtered upstream and what's reaching us. Right now we don't know the denominator.
4. **Store full request bodies for uploads and POSTs only.** Keeping `request_body` for all 15M git hits is wasteful.
5. **Add a "session" abstraction.** Currently every request is standalone. Clustering adjacent requests from the same IP+UA into a session would surface the multi-step attacks (upload then execute) much more naturally.
6. **Automate GitLab/GitHub abuse reports for hosted C2.** The takedown of `mrgithub89-group/mrgithub89-projectaa/*` (inferred from the 403s on every poll since April 2) happened; unclear whether our manual report contributed or whether GitLab caught it through their own channels. Automate that submission.
7. **Version-control the trap schema.** Track which URLs are classified as which `trap_type` in a file, not only in code. Makes data interpretation possible after route changes.

## Generalizable claims (with caveats)

Three claims from this study that are likely portable to other honeypot deployments, stated with confidence levels:

- **High confidence:** If you expose `/.git/config`, you will be hammered. It is the single loudest signal in the dataset and likely saturates any sensor that exposes it. Handling it separately (rate limit, don't log bodies) is mandatory.
- **Medium confidence:** WordPress-focused attackers are a distinct population from generic PHP scanners, and their toolkit re-use is high. If you capture one WordPress operator's payload, IOCs from it will appear in other operators' deployments within weeks. Prioritize storing and hash-matching uploads.
- **Low confidence:** Protocol-level canaries (MySQL, Redis, Postgres, SSH-banner-only) surface targeted attackers at rates disproportionate to HTTP traps. This is based on one observation (canary-mysql → `158.94.208.25`) and needs replication.
