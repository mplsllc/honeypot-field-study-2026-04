# `ubh-livewire31` — UBH / "Prappo Prince" WordPress compromise operation

**Classification:** WordPress-compromise operator
**Confidence:** high
**First observed (this sensor):** 2026-03-31
**Last observed (this sensor):** 2026-04-17 (recurring upload of identical payload)
**Status:** active

## Identity claims

All of the following are self-identification found inside the captured payloads (plugin headers, comments, or backdoor metadata), not externally corroborated beyond that:

| type | value | source |
|---|---|---|
| handle | `UBH` / `UBH CSU` | `ubh.php` plugin header comments |
| alias | `Prappo Prince` | `Author:` field in `ubh.php` plugin header |
| alias | `livewire31` | wp_insert_user backdoor email |
| email | `livewire31@proton.me` | hardcoded in `wp-assistanty.php`, `index.php`, `wp.php` |
| domain | `ubhteam.org` | `Plugin URI:` in `ubh.php` header |
| domain | `prappo-prince.me` | `Author URI:` in `ubh.php` header |
| team aliases | `Bksmile`, `RooTTN`, `N!nj@ X`, `TCA` | credited in individual toolkit components (`smtp.php`, `whm.php`) |

## What they do

Deploy trojanized WordPress plugins to compromised sites. The plugins inject a backdoor admin user (`root` / `AdolfHitler88.3123`, email `livewire31@proton.me`) via `wp_insert_user`, then phone home to a remote loader (see [mrgithub89](mrgithub89.md)) to fetch and execute additional payloads at runtime.

Two distinct payloads observed:

### 1. `wordpressunauthorized.zip` (46 KB)

**SHA-256:** `021cc19f56bfc7deaa14c4ce9081dcd393895342392339a4577297b1355cc7a5`
Observed uploads: 2026-03-31, 2026-04-01 (from Bangladeshi mobile IPv6)

A legitimate public WordPress plugin ("Protect Uploads," 2020 release) with four malicious files injected in September 2025:

- `wp.php`, `wp-assistanty.php`, `index.php` — Chinese-language PHP loaders that pull payloads from `gitlab.com/mrgithub89-group/mrgithub89-projectaa` and run them via `@eval()`. The loaders generate a fake PNG file header at the start of the HTTP response to evade content-type-based WAF checks.
- `wp-asin.php` — 24 KB web shell with an AJAX file browser. UI in English, comments in Bengali.

### 2. `ubh.zip` (267 KB)

**SHA-256:** `25026a2788a8b7e48f4e3a855500b5e3f35840cec53d4d40ad887006a55e7358`
Observed uploads: 2026-04-01, 2026-04-02, 2026-04-17 (same hash all three times)

Full post-exploitation toolkit. 14 files:

| file | function |
|---|---|
| `ubh.php` | WordPress plugin loader — defines the backdoor admin account |
| `con.php` | 361 KB web console — file manager, command runner, database browser |
| `up.php` | file uploader |
| `sym.php`, `symwp.php` | symlink exploits for shared-hosting environments |
| `smtp.php` | SMTP credential stealer (credited to "Bksmile / RooTTN") |
| `whm.php` | WHM/cPanel credential cracker (credited to "N!nj@ X / TCA") |
| `tp.php` | paste.se C2 loader — fetches from `https://5e507815ca3d02d5.paste.se/raw` |
| `g.php` | SMTP test utility |
| `if.php` | server fingerprint tool (phpinfo-style) |
| (others) | webshell plumbing |

This is a full shared-hosting compromise kit, not a targeted-operation artifact.

## Source IP attribution

| IP | network | confidence | note |
|---|---|---|---|
| `2404:1c40:3a2::/48` | Robi/Axiata Bangladesh mobile broadband | medium | multiple sessions uploading trojanized plugin |
| `2404:1c40:3a3::/48` | Robi/Axiata Bangladesh mobile broadband | medium | different /48 allocation, same ISP |
| `2a09:bac1:6540:8::/64` | Cloudflare WARP | low | WARP exit node, `en-BD` browser locale |
| `5.189.184.89` | Contabo VPS (vmi3067361) | medium | fr-FR Accept-Language, same `root/AdolfHitler88.3123` creds |
| `104.28.160.163`, `104.28.166.114` | Cloudflare WARP | low | re-uploaded `ubh.zip` in April, no country header set |

The `2404:1c40::/32` is a Robi/Axiata IPv6 allocation serving Bangladesh mobile subscribers. Multiple uploads came from different /64s within that allocation over multiple days — consistent with a single operator whose mobile IPv6 prefix changed. The Contabo VPS using `fr-FR` / `de-DE` language headers but the same backdoor credentials is more ambiguous: could be the same operator using a VPS through a European locale, or a distinct operator sharing the toolkit.

## Infrastructure used

- **Primary C2 host:** `gitlab.com/mrgithub89-group/mrgithub89-projectaa` (hit via `img_load.php` and `pngoptimazie.php`). See [mrgithub89](mrgithub89.md). GitLab has returned 403 on all polls since 2026-04-02 — the repo appears to have been taken down.
- **Secondary C2 host:** `https://5e507815ca3d02d5.paste.se/raw` — currently unreachable on our poller (connection timeout). Hardcoded in `tp.php`.

## Observed timeline on this sensor

| date | event |
|---|---|
| 2026-03-31 | First upload of `wordpressunauthorized.zip` from `2404:1c40:3a2:6e96::/64` (BD) |
| 2026-04-01 | Second upload of `wordpressunauthorized.zip` from `2404:1c40:3a3:9bc::/64` (BD); first upload of `ubh.zip` from `2a09:bac1:6540:8::3e6:27` (WARP, SG) |
| 2026-04-02 | `ubh.zip` re-uploaded from `104.28.166.114` (WARP) |
| 2026-04-17 | `ubh.zip` re-uploaded from `104.28.160.163` (WARP) — identical SHA-256 |

The April 17 re-upload is strong evidence the operator is still active; whether they are probing our host specifically or running a mass WordPress plugin-upload automation that happened to pick us twice is unresolvable from this telemetry.

## IOCs

See [../iocs/iocs.csv](../iocs/iocs.csv) for machine-readable form.

| type | value | confidence |
|---|---|---|
| email | `livewire31@proton.me` | high |
| domain | `ubhteam.org` | high |
| domain | `prappo-prince.me` | high |
| hash | `25026a2788a8b7e48f4e3a855500b5e3f35840cec53d4d40ad887006a55e7358` | high |
| hash | `021cc19f56bfc7deaa14c4ce9081dcd393895342392339a4577297b1355cc7a5` | high |
| url | `https://gitlab.com/mrgithub89-group/mrgithub89-projectaa` | high |
| url | `https://5e507815ca3d02d5.paste.se/raw` | high |
| ip_range | `2404:1c40:3a2::/48` | medium |
| ip_range | `2404:1c40:3a3::/48` | medium |
| ip | `5.189.184.89` | medium |
| ip | `2a09:bac1:6540:8::3e6:27` | low (WARP exit) |

## Detection suggestions

- Block any account creation where email = `livewire31@proton.me`.
- Block or alert on plugin uploads matching SHA-256 `25026a...` or `021cc1...`.
- Match outbound connections to `gitlab.com/mrgithub89-group/*` from web-server processes. Legitimate WordPress plugins do not have a reason to fetch from that group.
- Alert on `@eval(file_get_contents(...))` patterns where the target URL is an external raw-file host (`gitlab.com/.../raw`, `raw.githubusercontent.com`, `paste.se`).

## Open questions

- **Is the Contabo VPS a different operator?** The `fr-FR` / `de-DE` language headers on `5.189.184.89` conflict with the `en-BD` / Bangladesh pattern on the mobile IPs. Could be the same operator behind a VPN / European rental, could be a separate customer of the toolkit.
- **How widely is the backdoor deployed?** The `livewire31@proton.me` email has been seen on "dozens of compromised sites worldwide" per the actor-profile narrative, but we have no authoritative count. Searching public WordPress site scrapes for that email is a worthwhile next step we haven't done.
- **Is `Prappo Prince` a pseudonym, a persona, or a real name?** All we have is the plugin author field. Not investigated further.
