# antibot

A self-hosted Go replacement for Cloudflare's bot filtering. It terminates TLS
itself, fingerprints every connection, and then admits, challenges or declines
each request. All rules and data are stored in SQLite.

The original research brief is in [docs/BRIEF.md](docs/BRIEF.md).

## Layers

| Layer | What it checks | Where |
|---|---|---|
| TLS | JA4 (FoxIO spec) plus a "stable" JA4 that ignores PSK, early_data, padding and session_ticket, so resumed sessions match fresh ones (Firefox drops session_ticket when resuming; verified on Firefox 159 and Chrome 157) | `internal/fp/ja4.go` |
| HTTP/2 | Akamai fingerprint (SETTINGS, WINDOW_UPDATE, PRIORITY, pseudo-header order), the first request's header order, and its HEADERS priority (recorded, sent to the backend as `X-Antibot-H2-Prio`, not scored yet) | `internal/fp/sniff.go` |
| Cross-layer | allowlist match on (JA4, h2); the network engine family must agree with the User-Agent family | `internal/engine` |
| Headers | `Sec-CH-UA` version, mobile and platform vs the UA; `Sec-Fetch-*`; Accept-* | `internal/ua` |
| IP / ASN | about 3.4M merged ranges from about 130 feeds (abuse, scanners, malware, proxies, VPN servers of 30 providers, Tor, datacenter), the IP→ASN map (580k ranges), ASN reputation and org-name rules. Score is the highest per category, summed across categories; iCloud Private Relay subtracts. Manual allow/deny, rate limit, penalty box | `internal/iprep`, `internal/asn`, `internal/feeds` |
| Bots | about 4.8k UA patterns from 7 catalogues; each bot gets an action from `bot_policy` (by category) or `bot_overrides`. Search engines are verified by their published IP ranges or reverse DNS; link-preview bots whose network is known (Meta, X, LinkedIn, Telegram, Google, Pinterest, Skype) by ASN or reverse DNS (`bot_verify`), so a spoofed name scores `fake-goodbot`. Bots that can't be verified (Slack, Discord, feed readers) are admitted only for GET/HEAD from IPs without abuse, proxy or Tor reputation, and all of them together share `unverified_bot_rpm` (default 60/min), so a spoofed name can't be used to scrape in bulk. Patterns that match a real browser UA are disabled automatically | `internal/bots` |
| Fingerprints | known JA4s (pqcrypta, FoxIO, ja4db archive), JA3s (abuse.ch SSLBL, trisul), JA4Ts (Nmap/ZMap/masscan) and 52 real-browser JA4+h2 captures → `ja4-known-tool`/`-malware`, `ja3-known-*`, `known-browser-mismatch` | `internal/knownfp` |
| Recorded ground truth | `tools/recorder`: real Chrome 113–160, every Firefox major 78–161, Edge, Brave, Opera and Vivaldi are recorded against our own capture server. Their exact JA4 + HTTP/2 tuples seed the allowlist and their header orders feed `hdr-order-mismatch`. curl_cffi, rnet, tls-client, got-scraping and cloudscraper, plus ~25 plain libraries (Go, Node, Python, PHP, Java, Ruby), are recorded the same way. Tuples no real browser sends become `tuple-known-tool`. Profiles that claim a browser version we never recorded stay `unknown`, since they may be exact copies | `seeds/recordings.jsonl` |
| UA consistency | the same stack rotating browser/OS identities (`ua-rotation`, `ua-rotation-family`; version changes alone don't count, so users behind CGNAT aren't flagged); learned JA4 → browser-version ranges (`ua-version-mismatch`, `ua-version-stale-tls`, Chromium/Gecko only, learned passes only: seeds never trigger it) | `internal/engine`, `internal/allowlist` |
| CrowdSec (optional) | the `crowdsec` feed reads a local CrowdSec LAPI (bouncer API key in `CROWDSEC_LAPI_KEY`): active bans, including the community blocklist | `internal/feeds/crowdsec.go` |
| Geo | IP → country (ipverse geo-ip-blocks, ipdeny fallback; 255 countries, ~1M ranges). `country_rules` (empty by default) can deny a country or add score. The browser's time zone from the challenge is compared with the IP's country using IANA tz data (`js-tz-country-mismatch`, a proxy/VPN hint) | `internal/geo` |
| TCP SYN (Linux) | the kernel keeps each client's SYN (`TCP_SAVE_SYN`). We compute JA4T and match it against p0f and Satori. A UA claiming Windows from a Linux TCP stack scores `tcp-os-mismatch`; scanner SYNs score `tcp-tool`. The TLS handshake time is compared with the kernel's TCP RTT: a SOCKS/CONNECT proxy (residential proxy pools) ends TCP near us while TLS goes on to the real client (`rtt-proxy`, soft; `X-Antibot-Rtt`). It only works when antibot receives the TCP connection directly (no L4 proxy in front) | `internal/tcpfp`, `internal/netx` |
| Our own data | traps ban the IP: path prefixes, file suffixes (webshells, dumps, `.env`) and contains-patterns in URI/UA/Referer (path traversal, SQLi, XSS, log4j), seeded from CrowdSec sec-lists. Patterns are matched against the raw input and its decoded forms (percent-decoding up to three times, `%uXXXX`, `+`, HTML entities, fullwidth characters, NULs, SQL comments, whitespace), so encoding tricks don't slip past. A cross-site request for a trap (another page embedding `<img src=…/.env>`) is denied without a ban. Paths with `.`/`..` segments are denied (browsers never send them). Challenge failures and 4xx bursts from the backend ban the IP too; bursts count navigations and non-browser requests, not broken images. IPv6 clients are limited and banned per /64; mobile-carrier IPv4 (CGNAT, thousands of phones per IP; carriers tagged by `asn_name_rules` category `mobile`) gets short bans that are never persisted. A hidden honeypot link (`honeypot_path`, `display:none`, `aria-hidden`, `nofollow`, disallowed in robots.txt) on the challenge page and in static HTML bans link-harvesting crawlers; prefetches don't count. Bans are stored in `ip_rules` and exported at `/export/blocklist.txt` | `internal/engine` |
| Headers | `header_rules` table (e.g. `CF-Worker`, headless client hints, proxy headers) | `internal/store` |
| Challenge | server-issued token bound to IP prefix + JA4 + h2 + UA; SHA-256 proof-of-work in a Web Worker, harder for riskier requests (`challenge_bits_per`, capped, half on phones); a per-token probe program (derived from the token with the server key, two DOM-dependent steps) whose result must match, so canned submissions fail (`js-probe`); everything scored **on the server**; replay-proof. Checks, each verified against real Chrome 157/158 and Firefox 159 (a real Chrome 157 submission is a regression test that must score 0, and the same Chrome claiming Windows must be caught): **automation** (CDP via `Error.prepareStackTrace` in a fresh iframe: tested on Chrome 158 with a live CDP client, where it fires and the `error.stack` getter and object-serialisation traps don't (those are kept as extra ORs); a Safari Web Inspector probe; ChromeDriver `cdc_` globals; deleted or patched `webdriver`; stealth iframes; errors from injected code; user activation without input); **lies** (fresh-iframe `toString` plus probes adapted from CreepJS: native name, descriptor shape, illegal invocation, wrapper stack frames, Proxy cycle; catches Proxy-wrapped getters that print `[native code]`); **a UA that lies about the browser** (JS engine from an error message, missing Chromium 110+ APIs, fake `NavigatorUAData`, JS brands vs `Sec-CH-UA`, H.264 missing under "Google Chrome", Firefox `buildID`/`oscpu`); **about the OS** (`navigator.platform`, GPU renderer impossible on that OS, OS fonts measured on a canvas, desktop-only or Android-only Chrome APIs, touch and scrollbars on "mobile"); **about the machine** (page vs Web Worker: platform, memory, time zone, GPU, pixels; time zone offsets on Jan/Jul vs the IANA zone; UTC; impossible `deviceMemory`; genuine `PluginArray`/`Plugin` objects without the pre-2021 list; a `performance.now()` finer than any browser allows (JS engines, jsdom); an Electron `process` global; WebGPU fallback adapter; Intl locale vs languages; text-metric, canvas and page/worker pixel noise, judged on Chromium only because Firefox resistFingerprinting, Brave and Safari add noise on purpose; the RFP signature also excuses its fixed time zone); **pixel truth** (a fixed WebGL scene is hashed: software rasterisers draw it identically everywhere, so a SwiftShader/llvmpipe hash under a renderer string naming a real GPU is a spoofed GPU, `render_hashes`) | `internal/challenge` |
| Clearance | HMAC cookie bound to the client stack (JA4, h2, UA) plus one IPv4 and one IPv6 prefix slot. A dual-stack browser fills the empty slot once, within 10 minutes of solving, instead of being challenged again; a cookie replayed from another stack or network fails. Each cookie also gets its own rate-limit bucket, so users behind one NAT don't share it. Passes that raised any signal get a short clearance (`clearance_borderline_minutes`). After the challenge: static HTML carries a beacon (`/.antibot/b.js`) that pings on every page view; more than `beacon_miss_max` HTML views without a ping means the cookie was copied into an HTTP client, and faster than `pageviews_per_minute_max` means a crawler, so the clearance is revoked (the invisible challenge runs again). A failure on soft signals only, scoring below `continue_max_score`, gets a "Continue" button (click or Enter) instead of a dead end | `internal/challenge`, `internal/engine` |
| Learning | when clients from N distinct IP prefixes pass the challenge with the same tuple, that tuple is added to the allowlist automatically, so new browser releases keep being admitted. Tuples already known as tools, libraries or malware are never learned | `internal/allowlist` |

Decision order: manual/persisted IP rules → trap paths → penalty box → rate limit
→ UA deny rules → bot catalogue (override > deny > verified > allow) → exempt
path → score. A valid clearance cookie admits the request (only the hard
denies above come first). A score at or above `deny_at` declines it, unless
reaching it needs `soft` weights (`weights.soft`: signals about a shared
network, such as `ua-rotation` and `tcp-os-mismatch`); those only challenge. With `admit_on_fingerprint=1`, an
allowlisted tuple scoring below `admit_below` is admitted too (default `0`:
everyone solves the challenge once per `clearance_hours`). Everything else gets
the challenge.

## Run

```sh
go build -o antibot ./cmd/antibot
cp antibot.example.json antibot.json   # set upstream or static_dir, and the TLS options
./antibot -config antibot.json
```

TLS options in `antibot.json`:
- `autocert_hosts`: Let's Encrypt, which needs `http_listen: ":80"`
- `cert_file` / `key_file`
- `self_signed`: for development only

The first start creates `data/antibot.db` with the default rules, and
`data/secret.key`.

The proxy starts in **observe** mode: it logs every decision but blocks
nothing, and bans nothing (traps, bursts and challenge failures only log
"would ban"). Watch the decision log, then switch modes:

```sh
curl -X PUT --data enforce 127.0.0.1:9090/settings/mode
```

### Serving and performance

- `static_dir`: no directory listings. Every file gets an ETag, so revisits
  get 304s. Text assets (HTML, CSS, JS, SVG, JSON…) are compressed once per
  file version with brotli and gzip and kept in memory (`static_cache_mb`,
  default 64). Security headers are added: nosniff, Referrer-Policy,
  X-Frame-Options, Permissions-Policy, and HSTS except with `self_signed`.
- `upstream`:
  - Pooled connections (64 idle per host) and timeouts (5 s dial, 60 s
    response headers).
  - A conservative shared cache (`cache_mb`, default 64, `-1` = off). It
    stores only what the origin marks cacheable (`s-maxage`, `max-age`,
    `Expires`), never `private`, `no-store`, `Set-Cookie`, `Authorization`
    or `Vary: *`. Requests carrying cookies only get `public` entries.
  - Concurrent misses become one origin fetch. `stale-while-revalidate` and
    `stale-if-error` are honoured. Responses carry `X-Cache: HIT`, `STALE`,
    `MISS` or `BYPASS`.
  - Our clearance cookie is removed before forwarding.
- Before any TLS work, connections from banned IPs (deny rules, penalty box)
  and clients over `max_conns_per_client` (default 256 per IPv4 address /
  IPv6 /64) are closed. At most 1024 handshakes run at once; the rest are
  shed. Observe mode closes nothing.
- TLS session-ticket keys are derived from `data/secret.key` and rotate
  daily, so returning visitors resume their sessions even after a restart.
- Zero-downtime upgrade (Linux): the listener uses `SO_REUSEPORT`. Start the
  new binary, wait for `antibot started`, then stop the old one, which
  finishes its open requests. On a small VPS set `GOMEMLIMIT` (see Feeds).
Our own recordings (`seeds/*.jsonl`) are embedded in the binary
(`embed://recordings.jsonl`), so the working directory doesn't matter. A feed
update that parses less than a tenth of the previous record count is refused
(a truncated download must not wipe good data); `feeds update -force` accepts
it.

HTTP/3 is not offered, and `Alt-Svc` is stripped from upstream responses, so
clients stay on TCP where they can be fingerprinted.

## Rules live in SQLite

Edit `data/antibot.db` with any SQLite tool. Changes are picked up within 5
seconds, or immediately with `POST /reload`. The schema and defaults are in
`internal/store/migrations/`.

| Table | Purpose |
|---|---|
| `settings` | mode, thresholds, PoW difficulty, TTLs, IP binding, learning, rate limits, robots.txt |
| `weights` | risk weight per reason code (0 disables a check); `soft` = may challenge, never deny on its own |
| `feeds` | every external source: kind, format, URL, category, score, refresh interval, status |
| `ip_ranges`, `asn_ranges`, `asn_scores`, `asn_name_rules` | IP/ASN data filled by feeds, plus rules |
| `bots`, `bot_patterns`, `bot_policy`, `bot_overrides` | bot catalogue, action per category, per-bot overrides |
| `bot_verify` | name substring → ASNs / reverse-DNS suffixes that prove a bot is real |
| `render_hashes` | WebGL pixel hashes of known software rasterisers (SwiftShader `b1c420fb` across Chrome 114–157, llvmpipe `7ad9b471`) |
| `known_fingerprints`, `ua_canaries` | known JA4/h2 signatures; real browser UAs that protect against over-broad patterns |
| `ua_rules` | manual `deny` / `automation` / `crawler` / `suspicious` patterns |
| `header_rules` | header present/absent/contains/regex → weight code |
| `trap_paths` | prefixes that ban the requester (remove any your site really serves) |
| `ip_rules` | allow/deny per IP, CIDR or range, with optional expiry; source `manual` / `trap` / `penalty` / `behavior` |
| `h2_families` | HTTP/2 pseudo-header order → engine family |
| `exempt_paths` | path prefixes that skip the challenge |
| `allowlist` | genuine (JA4, h2, family) tuples, added manually or learned |
| `observed`, `observed_passes` | unlisted tuples, with traffic counts and challenge passes |
| `events` | decision log, kept for `event_retention_days` |

Example: deny a range for one day.

```sql
INSERT INTO ip_rules (cidr, action, note, expires)
VALUES ('203.0.113.0/24', 'deny', 'scraper', '2026-12-31T00:00:00Z');
```

## Admin API (loopback; optional bearer token)

```
GET  /stats                          GET  /events?action=deny&ip=&limit=
GET  /settings                       PUT  /settings/{key}   (body = value)
GET  /allowlist                      GET  /unlisted         (tuples to review)
POST /allowlist/promote {"ja4","h2","label"}
POST /allowlist/remove  {"ja4","h2"}
POST /reload
GET  /feeds                          POST /feeds/update?name=&force=1
GET  /lookup?ip=&ua=                 explain the IP/ASN/bot classification
POST /ip-rules {"cidr","action","note","hours"}   POST /ip-rules/remove {"cidr"}
GET  /export/blocklist.txt           our own deny list
```

## Feeds

```sh
./antibot feeds update            # download everything that is due
./antibot feeds update -force aws # one feed, ignoring ETag / refresh interval
./antibot feeds list
```

The proxy also refreshes due feeds in the background (`feeds_enabled`). A first
full download is about 2 minutes and about 340 MB of SQLite. Startup loads the
indexes in about 10 s; the process idles at about 180 MB and settles near
310 MB under load (Go GC headroom). On a small VPS set `GOMEMLIMIT=256MiB` to
make the GC work harder instead. IPv4 ranges are stored as 8-byte pairs. Lookups cost about 20 µs for an
uncached UA against about 4.8k patterns, and about 7 µs for IP plus ASN.

To add a source: `INSERT INTO feeds (name, kind, format, url, category, score)`.
Formats: `auto` (any JSON with CIDRs, or text with an IP/CIDR/range/`ip:port`
first token), `ipsum`, `ip2asn`, `asn-csv`, `asn-json`, `arcjet`, `matomo`,
`ai-robots`, `crawler-user-agents`, `regex-lines`, `literal-lines`,
`foxio-ja4`, `pqcrypta`, `curl-impersonate`.

Attribution: the pqcrypta JA4 data is CC BY 4.0 (pqcrypta.com). Each other
source's licence is in `feeds.license`.

Your backend receives `X-Antibot-Action`, `-Score`, `-Reasons`, `-Ja4`,
`-H2`, `-H2-Prio`, `-Asn`, `-Country`, `-Ja4t` and `-Tcp-Os`. Any client-sent `X-Antibot-*`, `X-Ja4*` or `X-Http2*` headers are
stripped first, so a client can't spoof them.

## Limits

- An exact TLS + HTTP/2 copy (curl-impersonate, curl_cffi, utls) passes the
  passive layers: in a live test curl_cffi `chrome136`, `chrome124` and
  `firefox135` matched real browsers byte for byte. That is why
  `admit_on_fingerprint` defaults to `0` and everyone gets the challenge (one
  invisible proof-of-work, about a second, then a cookie). Set it to `1` to
  skip it for allowlisted tuples and accept that such copies pass too.
- Put antibot directly on the internet. Behind a proxy or load balancer it sees
  the balancer's IP, TLS and TCP, not the client's (it logs a warning once when
  requests arrive from private addresses, and skips IP reputation for them).
- Upstream sites must add `<script src="/.antibot/b.js" defer></script>` themselves and set `"beacon": true` to get beacon revocation (static_dir injects it).
- Real browsers driven by stealth automation can pass the JS signals
  (`navigator.webdriver` is caught; patched builds hide it). So can a client
  that executes the challenge page in a JS engine with a DOM (jsdom, a
  headless browser): the probe and proof-of-work only make it run our code.
  Learning ignores known tool tuples, but anything that passes gets a cookie.
- Unverifiable "allow" bots (Slack, Discord, feed readers) can be spoofed;
  the shared `unverified_bot_rpm` budget bounds how much a spoofer gets. The rate
  limit, penalty box and IP reputation are the backstop.
- TCP/OS fingerprinting needs Linux and a direct TCP connection; behind a load balancer the SYN is the balancer's.
- Behind a TLS-inspecting corporate proxy, users get the challenge (their
  ClientHello is the proxy's) and pass it normally.

## Tests

```sh
go test -race ./...
```

The tests cover JA4 against the FoxIO spec example and the HTTP/2 sniffer, plus
an end-to-end run over real TLS and h2. That run checks deny, the challenge,
proof-of-work, replay, bad signals, cookie binding (including the dual-stack
slots), learning, observe mode (no bans), live DB rule edits, header
stripping, spoofed and budgeted bots, cross-site traps and soft signals. The
probe's generated JavaScript is run in Node (when installed) and must match
Go for 300 tokens. Fuzz targets cover the HTTP/2 sniffer, raw JA4, the h2
normaliser and the SYN parser (`go test -fuzz FuzzSniffer ./internal/fp`). The
IP set and range flattening are checked against brute force, and the rate
limiter against map growth.
