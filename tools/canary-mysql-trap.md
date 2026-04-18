# The `canary-mysql` trap

Standalone note on the single most productive trap in our deployment.

## What it is

A TCP listener on port 3306 that speaks just enough of the MySQL protocol to:

1. Look like a real MySQL server to scanners and clients,
2. Capture whatever handshake the client sends back,
3. Log the connection, then close with access-denied.

Total implementation: ~80 lines of Go. Captured 4,036 hits from 37 unique IPs in 21 days.

## Why it worked

Port 3306 on the public internet is much quieter than port 80 or 443. The base rate of opportunistic scanners hitting a random :3306 is a few per day per IP, versus thousands per day on :80. Signal-to-noise is dramatically better.

Attackers who find an open 3306 are disproportionately likely to be running targeted reconnaissance (because random opportunistic scanners mostly don't port-scan 3306), so the hits you get are more actionable than HTTP-endpoint hits.

## Protocol details

Just enough of the MySQL 4.1+ wire protocol to keep the client engaged:

### Server greeting (sent on accept)

```
byte 0-2:   packet length (little endian)
byte 3:     packet sequence number (0)
byte 4:     protocol version (10)
byte 5+:    server version C-string ("8.0.36-0ubuntu0.22.04.1\0")
byte N:     thread ID (4 bytes, little endian, any arbitrary value)
byte N+4:   auth plugin data part 1 (8 bytes random)
byte N+12:  filler (0x00)
byte N+13:  capability flags lower 2 bytes (0xffff)
byte N+15:  character set (0x21 = utf8)
byte N+16:  status flags (0x0002)
byte N+18:  capability flags upper 2 bytes (0xc0ff)
byte N+20:  auth plugin data length (21)
byte N+21:  reserved (10 bytes 0x00)
byte N+31:  auth plugin data part 2 (12 bytes random, trailing 0x00)
byte N+44:  auth plugin name C-string ("caching_sha2_password\0")
```

### Handshake response (read from client)

Read until the client sends a full MySQL packet. The structure includes:
- capability flags (4 bytes)
- max packet size (4 bytes)
- character set (1 byte)
- reserved (23 bytes)
- username (null-terminated)
- auth response length + auth response
- database name (optional, null-terminated)
- auth plugin name (optional, null-terminated)
- connection attributes (optional)

Parse the username. Do not attempt to verify the auth response — it's a SHA-256 of a challenge the attacker has to guess, and we don't care.

### Close

Send an access-denied error packet:

```
byte 0-2:   packet length
byte 3:     sequence number (client seq + 1)
byte 4:     0xff (error marker)
byte 5-6:   error code (1045 = ER_ACCESS_DENIED_ERROR, little endian)
byte 7:     SQL state marker (0x23)
byte 8-12:  SQL state ("28000")
byte 13+:   error message ("Access denied for user 'X'@'Y' (using password: YES)")
```

Then close the connection.

## What we capture

For every connection attempt:

- Source IP
- Timestamp
- MySQL client version string (if the client advertised one in connection attributes)
- Submitted username (if any)
- Auth plugin name the client requested (sometimes revealing about the tooling)

For repeat offenders (same IP hitting more than N times per hour), we upgrade them to a `tracked_attackers` row and pull the ASN / network info.

## What we learned from it

In 21 days, the MySQL canary produced:

- **37 unique IPs** total — compared to thousands for most HTTP traps
- **~108 hits per IP on average** — far higher intent density than HTTP
- **One multi-day persistent scanner** (`158.94.208.25`, 3,401 hits) — the kind of actor you specifically want to identify
- **Zero successful credential submissions** — every client failed to authenticate, consistent with legitimate scanners that are not yet at the exploitation stage

## Replication recipe

If you want to add a MySQL canary to your own deployment:

1. Pick a host with port 3306 not otherwise bound. (If your DB is on 3306, you need a separate IP or a separate machine.)
2. Write a listener that responds to the greeting/response cycle above. `net.Listen("tcp", ":3306")` + a goroutine per connection.
3. Log to the same table as your HTTP telemetry so the two data sources unify.
4. Do **not** ever accept a successful authentication. Always respond with `ER_ACCESS_DENIED_ERROR`. Do not let a bot believe it connected.
5. Rate-limit any single IP to ~1 connection per second to prevent a lazy scanner from filling your logs.

## Extensions worth trying

We did not implement these but they are likely high-ROI based on the MySQL result:

- **Redis canary (port 6379)** — plain-text protocol, trivial to fake. Even quieter than 3306.
- **Postgres canary (port 5432)** — more complex startup sequence than MySQL but well-documented.
- **Elasticsearch canary (port 9200)** — HTTP-based but on a distinctive port.
- **MongoDB canary (port 27017)** — binary protocol; more work, but MongoDB misconfigurations are famous.
- **SSH banner-only canary (port 22 or 2222)** — respond with just a fake OpenSSH banner, never accept auth. Will catch SSH scanners without being a credential honeypot.
