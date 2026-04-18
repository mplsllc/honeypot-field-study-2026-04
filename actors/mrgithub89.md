# `mrgithub89` — upstream toolsmith / supply chain

**Classification:** malware author / loader developer
**Confidence:** medium (all inference from captured payloads; not directly observed attacking our sensor)
**First observed (this sensor):** 2026-03-31 (via UBH payload containing links)
**Last observed (this sensor):** 2026-04-18 (C2 endpoints still being polled)
**Status:** active as an identity; their infrastructure has been taken down

## Identity claims

| type | value | source |
|---|---|---|
| handle | `mrgithub89` | GitLab username |
| group | `mrgithub89-group` | GitLab group hosting payloads |
| repo | `mrgithub89-group/mrgithub89-projectaa` | specific repository serving C2 content |

These identifiers come from URLs hardcoded inside the [UBH](ubh-livewire31.md) payloads. We have not observed `mrgithub89` directly attacking our sensor — the identity is inferred from the loader infrastructure that UBH relies on.

## Why this is a separate profile from UBH

The PHP loader code inside the trojanized plugins has these properties:

- **Comments are in Simplified Chinese** — e.g. `启动会话` (start session), `设置主地址` (set main address), `如果成功获取内容` (if content fetched successfully).
- **Variable names and function structure** are consistent across three separate loader files (`wp.php`, `wp-assistanty.php`, `index.php`, plus `img_load.php` and `pngoptimazie.php` on the GitLab side).
- **Error messages and hardcoded strings** differ in style from UBH's English/Bengali comments in `con.php` and `ubh.php`.

Meanwhile, UBH operators signing the toolkit components (`Prappo Prince`, `Bksmile`, `N!nj@ X`) write in English with Bengali idioms. The component comments and UI strings are unambiguously not the same author as the loader.

This is circumstantial. But the cleanest explanation is:

1. `mrgithub89` writes the loader,
2. UBH packages the loader into trojanized plugins, adds the backdoor and their own webshell collection,
3. UBH operators deploy the result.

That's a supply chain, not a single actor.

## Technical notes on the loader

All three loader files (`img_load.php`, `pngoptimazie.php`, and the embedded copies in UBH's trojanized plugin) do approximately the same thing:

1. Send a fake PNG header (`\x89PNG\r\n\x1a\n`) to evade content-type-based scanners that look at response prefixes.
2. Pull a payload from one of several hardcoded URLs, with fallbacks.
3. Decode (often trivial, base64 or bytewise) and execute via `@eval()`.

The fetch logic has **three fallback methods** — `SplFileObject`, `file_get_contents`, and `curl` — so the loader survives environments where some PHP wrappers are disabled. This is a minor but telling detail: whoever wrote it has enough PHP-environment experience to know those three methods cover almost all shared-hosting configurations.

The loader is **content-agnostic** — it runs whatever the C2 serves. So the loader author and the payload author are not necessarily the same party even on any given day. Compromised sites running the loader today could be running Chinese payloads; next week the same loader could run Bengali payloads. The loader is the persistent mechanism; the payload churns.

## Infrastructure

| URL | purpose | current status |
|---|---|---|
| `https://gitlab.com/mrgithub89-group/mrgithub89-projectaa` | repo landing | 403 (as of all polls since 2026-04-02) |
| `https://gitlab.com/mrgithub89-group/mrgithub89-projectaa/-/raw/main/img_load.php` | loader payload | 403 |
| `https://gitlab.com/mrgithub89-group/mrgithub89-projectaa/-/raw/main/pngoptimazie.php` | alternate loader | 403 |

We have polled these URLs every 30 minutes since April 2. **All three have returned HTTP 403 on every single poll in that period.** The most likely explanation is that GitLab took the group down or made it private following abuse reports — ours, theirs internally, or both. We haven't confirmed through GitLab which.

From 2026-03-31 to 2026-04-01 (roughly 24 hours we have sight of), the loader was serving real PHP content — visible by the `response_size` field being non-zero on the oldest poll records. Response sizes of ~6800 bytes in the current 403 responses suggest GitLab is serving their standard "this project is not available" error page.

## IOCs

| type | value | confidence |
|---|---|---|
| url | `https://gitlab.com/mrgithub89-group/mrgithub89-projectaa` | high |
| url | `https://gitlab.com/mrgithub89-group/mrgithub89-projectaa/-/raw/main/img_load.php` | high |
| url | `https://gitlab.com/mrgithub89-group/mrgithub89-projectaa/-/raw/main/pngoptimazie.php` | high |

No direct IP, no direct email — the actor's surface area here is the GitLab account, which we cannot query beyond HTTP status.

## Detection suggestions

Egress filtering is the right place:

- Alert on HTTP GET from a web-server process to `gitlab.com/*/raw/*.php`. Legitimate web applications almost never fetch PHP from arbitrary GitLab repos at runtime.
- Alert on response body starting with `\x89PNG` but having `Content-Length` inconsistent with an actual image header, on a request initiated by a web-server worker.

## Open questions

- **Is `mrgithub89` one person or a team?** The consistency of voice across files suggests one author, but the project name "mrgithub89-group" implies an organization. Unknown.
- **Are there other `mrgithub89-*` GitLab groups?** We only have one in our telemetry. Searching public GitLab for other groups with the same author style is a worthwhile follow-up.
- **Does `mrgithub89` sell the loader, or only use it?** UBH clearly uses it as if it's a shared tool. Whether UBH paid for access or just scraped the public GitLab repo is unknown.
- **What was served before GitLab took it down?** We captured the loader payload (embedded in UBH's plugin) but we did not pull and preserve the raw GitLab content during the window it was up. Regrettable; we should poll-and-store for new C2 URLs, not just poll-and-status.
