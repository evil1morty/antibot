# antibot

A self-hosted bot filter for your website. antibot is a reverse proxy written
in Go: it terminates TLS itself, fingerprints every connection (TLS, HTTP/2,
TCP), checks it against real browsers and reputation data, and sends anything
it isn't sure about through an invisible browser check. No third-party
service, one binary and one SQLite file.

It was built to replace Cloudflare's bot protection on a personal site, so it
is tuned for "never bother a real visitor" first and "stop scrapers, scanners
and AI crawlers" second.

## What it does

**Network fingerprints**, computed from the raw connection before any HTTP:

- JA4 and JA3 from the TLS ClientHello, plus a stable JA4 that survives session resumption
- HTTP/2 fingerprint (SETTINGS, WINDOW_UPDATE, PRIORITY, pseudo-header and header order)
- TCP SYN fingerprint (JA4T, p0f, Satori) and TCP-vs-TLS round-trip time, on Linux
- cross-checks: does the TLS stack match the browser the User-Agent claims,
  the HTTP/2 stack match the TLS stack, the operating system match the TCP stack?

**Ground truth.** The allowlist is seeded from recordings of real Chrome,
Firefox, Edge, Brave, Opera and Vivaldi releases (`tools/recorder`) and learns
new browser versions as real visitors pass the check. Impersonation libraries
(curl_cffi, tls-client, rnet and others) are recorded the same way, so
near-copies are recognised. Safari can't be recorded on Linux, so its
fingerprints come from public real-device captures, cross-checked across
sources (`seeds/published.jsonl`).

**Bots.** About 5,000 User-Agent patterns from public catalogues, with a policy
per category (search engine, AI crawler, SEO tool, link preview…). Search
engines and link-preview bots are verified by published IP ranges, ASN or
reverse DNS, so a fake "Googlebot" is caught. Bots that can't be verified share
a small global budget.

**IP intelligence.** About 130 public feeds (abuse lists, scanners, Tor, VPN
and proxy exits, datacenters, cloud ranges, optional CrowdSec), IP→ASN, ASN
reputation and IP→country: around 3.4 million ranges in memory.

**The browser check**, an invisible page that runs once per visitor (about a
second):

- proof-of-work in a Web Worker, harder for riskier requests
- a per-request probe program derived from a server secret, so a recorded
  answer can't be replayed
- about 70 checks scored on the server: automation (CDP, WebDriver,
  ChromeDriver, Playwright, injected code), patched browser APIs, and a
  User-Agent that lies about the browser, OS or hardware (JS engine, fonts,
  GPU, platform APIs, worker vs page, time zone)
- WebGL pixel hashing: software renderers draw a fixed scene identically
  everywhere, so a server browser claiming a real GPU is caught; real GPU
  hashes are learned from clean visits
- visitors who trip only weak signals get a "Continue" button, never a dead end

**After the check.** A clearance cookie bound to the client's TLS/HTTP-2 stack
and network. Static pages carry a small beacon, so a cookie copied into a
script is revoked after a few page views, and so is a client that reads faster
than a person can. Hidden honeypot links and trap paths (`/.env`,
`/wp-login.php`, SQL injection, path traversal…) ban scanners.

**Serving.** A reverse proxy with pooled upstream connections and a
conservative response cache, or a static directory with brotli/gzip, ETags and
security headers. Let's Encrypt, TLS session resumption across restarts,
per-client connection limits, and banned IPs dropped before the TLS handshake.

**Operations.** Every rule, weight, threshold and feed lives in SQLite and is
reloaded within five seconds. Observe mode logs what would happen without
blocking anything. An admin API shows decisions, explains any IP or
User-Agent, and exports a blocklist.

## How a request is decided

```
TLS handshake ── fingerprints (JA4, HTTP/2, TCP) ──┐
                                                    ▼
 gate        IP allow/deny, honeypot, traps, bans, rate limit, country rules
 identify    User-Agent rules, bot catalogue (verified bots are admitted)
 score       passive fingerprints, known clients, header order, UA consistency,
             TLS version history, proxy hints, IP/ASN reputation
 conclude    valid clearance  → admit
             score ≥ deny_at  → deny (soft signals alone never deny)
             otherwise        → browser check
```

## Quick start

```sh
go build -o antibot ./cmd/antibot
cp antibot.example.json antibot.json   # set upstream or static_dir, and TLS
./antibot -config antibot.json
```

The first start creates `data/antibot.db` (rules and defaults) and
`data/secret.key`. Download the feeds once (about two minutes); after that they
refresh in the background:

```sh
./antibot -config antibot.json feeds update
```

antibot starts in **observe** mode: it logs every decision and blocks nothing.
Watch the decisions for a while, then enforce:

```sh
curl '127.0.0.1:9090/events?limit=20'
curl -X PUT --data enforce 127.0.0.1:9090/settings/mode
```

## Configuration

`antibot.json` holds what is needed to start; everything else is in the database.

| Key | Meaning |
|---|---|
| `listen` | HTTPS address, default `:443` |
| `http_listen` | HTTP address for redirects and ACME, e.g. `:80` (empty = off) |
| `admin_listen` | admin API, e.g. `127.0.0.1:9090`; a non-loopback address requires `admin_token` |
| `admin_token` | bearer token for the admin API |
| `upstream` | backend URL to proxy to, **or** |
| `static_dir` | a directory to serve directly |
| `cache_mb` | upstream response cache, default 64, `-1` = off |
| `static_cache_mb` | memory for compressed static files, default 64 |
| `beacon` | `true` if your upstream pages include `<script src="/.antibot/b.js" defer></script>` (static mode injects it) |
| `data_dir` | database, secret and certificates, default `data` |
| `tls.autocert_hosts`, `tls.autocert_email` | Let's Encrypt (needs `http_listen: ":80"`) |
| `tls.cert_file`, `tls.key_file` | your own certificate |
| `tls.self_signed` | development only |

### Rules and settings

Edit `data/antibot.db` with any SQLite tool, or use the admin API. The tables
you are most likely to touch:

| Table | Purpose |
|---|---|
| `settings` | mode, thresholds, challenge difficulty, clearance lifetime, rate limits, robots.txt, honeypot path… (each row has a `note`) |
| `weights` | score per signal; `0` disables a check, `soft` marks signals that may challenge but never deny |
| `ip_rules` | manual allow/deny by IP or CIDR, plus bans antibot persisted |
| `bot_policy`, `bot_overrides` | what to do with each bot category, or with one specific bot |
| `exempt_paths`, `trap_paths` | paths that skip the check; paths that ban whoever requests them |
| `country_rules` | deny or score a country |
| `feeds` | every data source: URL, format, category, score, refresh interval |
| `allowlist` | real-browser fingerprints, recorded or learned |

The settings that matter most: `mode` (`observe` or `enforce`), `deny_at`
(100), `clearance_hours` (24), `challenge_difficulty` (16 bits), `rate_rps` and
`rate_burst` (10 and 60 per client), `admit_on_fingerprint` (0: everyone takes
the check once), `honeypot_path`, `robots_txt` and `site_name`.

### Admin API

Listens on `admin_listen`; send `Authorization: Bearer <admin_token>` if one is set.

| Endpoint | |
|---|---|
| `GET /stats` | counters and dataset sizes |
| `GET /events?limit=&action=` | recent decisions with reasons |
| `GET /lookup?ip=&ua=` | how an IP and User-Agent would be judged |
| `GET /settings`, `PUT /settings/{key}` | read and change settings |
| `POST /ip-rules`, `POST /ip-rules/remove` | add or remove an IP rule (`{"cidr":"…","action":"deny"}`) |
| `GET /allowlist`, `GET /unlisted`, `POST /allowlist/promote`, `POST /allowlist/remove` | browser fingerprints |
| `GET /feeds`, `POST /feeds/update` | feed status; refresh now |
| `GET /gpu` | learned GPU pixel hashes |
| `GET /export/blocklist.txt` | current bans, one CIDR per line |
| `POST /reload` | reload the rules now |

Your backend receives the verdict as request headers (`X-Antibot-Action`,
`-Score`, `-Reasons`, `-Ja4`, `-H2`, `-Asn`, `-Country` and more). Headers
with those names sent by the client are removed first.

## Deploying

- Run antibot **directly on the public interface**. Behind a load balancer or
  CDN it sees the balancer's TLS and IP, not the visitor's.
- Linux is recommended: TCP fingerprinting and zero-downtime upgrades
  (`SO_REUSEPORT`: start the new binary, then stop the old one) are Linux-only.
- Memory: about 200 MB with all feeds loaded. On a small VPS set
  `GOMEMLIMIT=256MiB`.

A minimal systemd unit:

```ini
[Unit]
Description=antibot
After=network-online.target

[Service]
WorkingDirectory=/opt/antibot
ExecStart=/opt/antibot/antibot -config /opt/antibot/antibot.json
Environment=GOMEMLIMIT=256MiB
AmbientCapabilities=CAP_NET_BIND_SERVICE
NoNewPrivileges=true
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

## Limits

- A real browser driven by well-hidden automation can still pass; rate limits,
  pacing checks and IP reputation are the backstop there.
- Exact TLS/HTTP-2 copies (curl_cffi and similar) pass the passive checks,
  which is why every visitor takes the browser check once by default.
- Corporate TLS-inspecting proxies replace the browser's fingerprint; those
  visitors take the check and pass it normally.
- Visitors with JavaScript disabled can't pass the check.

## Development

```sh
go test -race ./...                        # unit and end-to-end tests
go test -fuzz FuzzSniffer ./internal/fp    # also FuzzFromRaw, FuzzParseSYN, FuzzDecodeForms
```

The end-to-end tests run real TLS and HTTP/2 against the engine. The browser
checks are regression-tested with submissions captured from real Chrome and
Firefox, and the probe's JavaScript is executed with Node when it is
installed. `tools/recorder` records real browsers and client libraries against
a local capture server to refresh `seeds/recordings.jsonl`.

```
cmd/antibot         the server and the feeds command
cmd/fpcapture       capture server used by the recorder
internal/engine     request pipeline, challenge endpoints, admin API
internal/challenge  challenge page, tokens, clearance, browser checks
internal/fp         JA4/JA3 and the HTTP/2 sniffer
internal/netx       TLS-terminating listener that records fingerprints
internal/feeds      feed download and parsers
internal/store      SQLite schema, rules and settings
internal/...        ipset, iprep, asn, geo, bots, knownfp, allowlist, gpu,
                    tcpfp, ratelimit, cache, static, ua
```

## License

MIT, see [LICENSE](LICENSE). JA4T (TCP fingerprinting) is under the FoxIO
License, which permits non-commercial use; see
[THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). Feed data is downloaded from
its publishers under their own licenses.
