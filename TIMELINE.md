# Timeline

Chronological log of notable events during the study window. Dates in ISO format. Daily totals are sourced from [data/daily-volume.csv](data/daily-volume.csv).

## 2026-03-29 — sensor goes live

- 152 hits, 11 IPs, 7 trap types — baseline opportunistic traffic
- First tracked attacker entries written

## 2026-03-30 — first distinct attackers identified

- 1,846 hits, 74 IPs, 20 trap types
- `185.177.72.30` (Bucklog SARL, FR) shows up with 372 hits focused on a single trap — first distinctive pattern
- First Microsoft Azure IPs appear: `23.101.8.77`, `20.91.240.203`, `20.63.96.180`, `20.78.145.252`

## 2026-03-31 — first UBH payload captured

- 234,368 hits (first major traffic day — most from early git scanning)
- **`wordpressunauthorized.zip`** uploaded at 02:34 UTC from `2404:1c40:3a2:6e96::/64` (Robi Bangladesh)
- SHA-256 `021cc19f...` enters our records; the trojanized plugin is reverse-engineered manually over the following 24 hours

## 2026-04-01 — UBH toolkit captured + actor profiles written

- 2,650 hits, 84 IPs
- **`ubh.zip`** uploaded at 00:39 UTC from `2a09:bac1:6540:8::3e6:27` (Cloudflare WARP, SG)
- **`wordpressunauthorized.zip`** re-uploaded at 02:15 UTC from `2404:1c40:3a3:9bc::/64` (different BD /64)
- Human-written actor profiles for [ubh-livewire31](actors/ubh-livewire31.md) and [mrgithub89](actors/mrgithub89.md) committed to DB at 17:10 UTC

## 2026-04-02 — GitLab takedown of `mrgithub89-group`

- 845,363 hits (git flood continues to dominate)
- `ubh.zip` re-uploaded (same SHA-256) from `104.28.166.114` (WARP)
- `zeddplugins.zip` and `CDX2.php` uploaded from Indonesian IPv6
- **First 403 on every `gitlab.com/mrgithub89-group/*` C2 poll** — GitLab appears to have taken the group down
- Polls continue every 30 minutes for the duration of the study; all return 403

## 2026-04-03 to 2026-04-06 — sustained git scanning begins

- 517K / 3.1M / 994K / 31K hits per day
- Six scanner IPs (`94.26.88.32`, `94.26.88.31`, `195.178.110.241`, `62.4.29.86`, `170.64.137.234`, `167.172.60.181`) start multi-day git enumeration bursts
- Combined, these IPs produce >5M hits in 4 days. Our Cloudflare-side traffic numbers reflect this as 18M requests on April 13, 16M on April 12, 9M on April 14

## 2026-04-07 — last active probe run

- 482K hits, 301 IPs — notable spike in unique IP count
- `158.94.208.25` (future MySQL hammerer) appears for the first time with 7 HTTP probe requests
- **Active probe / banner grab last runs against tracked_attackers**; after this date, new tracked IPs have no ASN/banner enrichment

## 2026-04-08 to 2026-04-10 — scanner campaign continues

- 875K / 1.02M / 932K hits per day
- Unique IP count peaks at 589, 421, 434 — unusual breadth as scanners diversify

## 2026-04-11 — git scanner peak day

- 1.05M hits, 386 IPs — roughly the peak of the sustained git campaign
- Cloudflare zone records ~4K requests (most of the traffic bypasses Cloudflare and goes direct to origin on IP address)

## 2026-04-12 to 2026-04-14 — Cloudflare-visible attack wave

- Cloudflare zone sees **18M / 16M / 9M** requests, almost entirely page views — the first time the attack surfaces through the CDN instead of bypassing it
- Honeypot captures ~898K / 862K / 640K hits per day (similar order of magnitude to prior days)
- Residential and mobile UAs rotated aggressively — distinct from the earlier "naked scanner" pattern

## 2026-04-15 — MySQL hammer begins

- 361K hits, 697 IPs
- **`158.94.208.25` shifts from HTTP recon to sustained MySQL probing.** 616 hits to `/canary-mysql` in one day.
- This pattern continues through end of study window: 1,064 hits on 2026-04-16, 959 on 2026-04-17, 735 and still climbing on 2026-04-18

## 2026-04-16 — late-window UBH re-upload

- 644K hits, 407 IPs
- `temp.zip` (probably a UBH variant) uploaded at 20:32 UTC from an Indonesian IPv6
- Not yet analyzed

## 2026-04-17 — second `ubh.zip` re-upload

- 694K hits, 96 IPs — unique-IP count drops sharply; traffic concentrates on sustained scanners
- `ubh.zip` re-uploaded from `104.28.160.163` — **same SHA-256 as March samples**, confirming continued operator activity
- 18 abuse reports dispatched (highest single-day count)

## 2026-04-18 — study window closes

- 926K hits, 103 IPs (through 23:00 UTC)
- `158.94.208.25` still hammering `/canary-mysql` every 30–120 seconds
- Abuse reports pace is steady (~15–20/day)
- Research package assembled and written; this is the cut-off point for data included in the published repository

## What continued past the window

- The git scanner campaign from `94.26.88.32` shows no sign of stopping.
- `158.94.208.25` shows no sign of stopping.
- Microsoft Azure IPs continue to rotate.
- No new actor profiles have been written because the sensor is continuing to collect data for a future study window.

Any continuation data beyond 2026-04-18 is not in this repository.
