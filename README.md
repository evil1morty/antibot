<p align="center">
  <img src="docs/banner.svg" alt="antibot: self-hosted bot protection for your website" width="100%">
</p>

<p align="center">
  <a href="https://github.com/evil1morty/antibot/actions/workflows/ci.yml"><img src="https://github.com/evil1morty/antibot/actions/workflows/ci.yml/badge.svg" alt="ci"></a>
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?logo=go&logoColor=white" alt="Go 1.26">
  <img src="https://img.shields.io/badge/rules-SQLite-003B57?logo=sqlite&logoColor=white" alt="SQLite">
  <img src="https://img.shields.io/badge/single-binary-6E56CF" alt="single binary">
  <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-22c55e" alt="MIT"></a>
</p>

<p align="center">
  <b>Keep scrapers, scanners and AI crawlers off your site without sending your visitors to a third party.</b><br>
  antibot sits in front of your website, fingerprints every connection, knows what real browsers look like,<br>
  and quietly checks everyone else. Real visitors pass once and never notice.
</p>

<p align="center">
  <a href="#-quick-start">Quick start</a> ·
  <a href="#-what-it-looks-at">What it looks at</a> ·
  <a href="#-configuration">Configuration</a> ·
  <a href="#-deploying">Deploying</a>
</p>

---

## ✨ Why antibot

Most bot protection lives in a CDN you don't control. antibot is the same idea as one
Go binary you run yourself. Because it terminates TLS on its own, it sees everything a
CDN sees: the TLS handshake, the HTTP/2 framing and, on Linux, the TCP SYN. It checks
all of that against recordings of real browsers and millions of reputation records,
then sends anything it isn't sure about through a one-second invisible check.

It was built to replace Cloudflare's bot protection on a personal site, so the defaults
favour **never bothering a real visitor** over blocking everything.

<p align="center">
  <img src="docs/challenge.png" alt="The check visitors see for about a second" width="640"><br>
  <sub>What a visitor sees, for about a second, once a day.</sub>
</p>

## 📊 At a glance

<table>
  <tr>
    <td align="center" width="25%"><h2>3.45 M</h2>IP ranges from 173 lists</td>
    <td align="center" width="25%"><h2>1.1 M</h2>country ranges</td>
    <td align="center" width="25%"><h2>580 K</h2>ASN ranges</td>
    <td align="center" width="25%"><h2>7,178</h2>known bots</td>
  </tr>
  <tr>
    <td align="center"><h2>13,271</h2>known TLS and TCP fingerprints</td>
    <td align="center"><h2>130</h2>scored signals</td>
    <td align="center"><h2>76</h2>in-browser checks</td>
    <td align="center"><h2>778</h2>trap paths</td>
  </tr>
  <tr>
    <td align="center"><h2>5.1 M</h2>database rows in 33 tables</td>
    <td align="center"><h2>217</h2>feed sources</td>
    <td align="center"><h2>185 MB</h2>memory, everything loaded</td>
    <td align="center"><h2>103</h2>tests, plus 5 fuzzers</td>
  </tr>
</table>

<sub>Measured on a fresh install after one <code>feeds update</code>. Every rule and number above lives in SQLite and can be edited.</sub>

## 🧭 How a request is decided

```mermaid
flowchart LR
    A([visitor]) --> B[TLS, HTTP/2, TCP<br/>fingerprints]
    B --> C{gate}
    C -- "ban, trap, honeypot" --> X[deny]
    C -- "allowlisted IP" --> OK[admit]
    C --> D{identify}
    D -- "verified bot" --> OK
    D -- "denied bot" --> X
    D --> E[score<br/>fingerprints, consistency,<br/>reputation]
    E -- "valid clearance" --> OK
    E -- "score over deny_at" --> X
    E --> F[invisible check]
    F -- pass --> OK
    F -- "weak signals only" --> G[Continue button] --> OK
    F -- fail --> X
```

## 🔍 What it looks at

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>🔐 Network fingerprints</h3>
      JA4 and JA3 from the TLS handshake, the HTTP/2 fingerprint (settings, window, priority,
      header order) and the TCP SYN (JA4T, p0f, Satori). A client claiming to be Chrome has to
      look like Chrome on every layer at once.
    </td>
    <td width="50%" valign="top">
      <h3>🧪 Real-browser ground truth</h3>
      Chrome 113 to 160, every Firefox from 78 to 161, Edge, Brave, Opera and Vivaldi, recorded
      against our own capture server. Safari from public real-device captures. New versions are
      learned automatically as real visitors pass.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <h3>🤖 Bots, good and bad</h3>
      About 7,000 catalogued bots with a policy per category. Googlebot, Bingbot and link
      previews are verified by IP range, ASN or reverse DNS, so a fake "Googlebot" gets caught.
      AI crawlers and SEO tools are denied by default.
    </td>
    <td valign="top">
      <h3>🌍 IP intelligence</h3>
      Abuse lists, scanners, Tor, VPN and proxy exits, datacenters and clouds, ASN reputation,
      country rules and optional CrowdSec. Mobile carriers get short bans so one bot can't lock
      out a whole carrier NAT.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <h3>🧩 The invisible check</h3>
      Proof-of-work in a Web Worker, a per-request probe the server can verify, and 76 checks
      scored on the server: automation (CDP, WebDriver, Playwright), patched browser APIs, and a
      User-Agent that lies about its engine, OS, fonts, hardware or CPU.
    </td>
    <td valign="top">
      <h3>🎨 Pixel truth</h3>
      A fixed WebGL scene is hashed. Software renderers draw it the same everywhere, so a server
      browser claiming a real GPU is caught, and real GPU hashes are learned from clean visits.
    </td>
  </tr>
  <tr>
    <td valign="top">
      <h3>🍪 After the check</h3>
      A clearance cookie bound to the browser's TLS stack and network. A beacon on every page
      revokes cookies copied into scripts, reading-pace limits stop crawlers, and honeypot links,
      trap paths and a CrowdSec-style probe bucket ban scanners. Repeat offenders get longer bans.
    </td>
    <td valign="top">
      <h3>⚡ Serving</h3>
      Reverse proxy with pooled connections and a careful cache, or a static folder with brotli,
      ETags and security headers. Let's Encrypt, session resumption across restarts, and banned
      IPs dropped before the TLS handshake.
    </td>
  </tr>
</table>

## 📈 Dashboard

The admin port serves a live dashboard: decisions per hour, top reasons, clients, networks,
paths and fingerprints, and the latest blocks with one-click "allow IP" and "allow browser".

<p align="center">
  <img src="docs/dashboard.png" alt="antibot dashboard" width="900">
</p>

Every block page and failed check shows a reference. When a real visitor sends you one,
`POST /events/{ref}/allow` (or the button above) lets them in and lifts their ban.
Set `alert_webhook` to get a Slack or Discord message when checks start failing in bulk,
which usually means a browser update tripped a check.

## 🚀 Quick start

```sh
go build -o antibot ./cmd/antibot
cp antibot.example.json antibot.json         # point it at your upstream or a static folder
./antibot -config antibot.json feeds update  # first download, about two minutes
./antibot -config antibot.json
```

antibot starts in **observe** mode: it logs every decision and blocks nothing. Watch it
for a day, then switch it on:

```sh
curl '127.0.0.1:9090/events?limit=20'                    # what would have happened
curl -X PUT --data enforce 127.0.0.1:9090/settings/mode  # enforce
```

## ⚙️ Configuration

`antibot.json` holds only what is needed to start. Everything else lives in
`data/antibot.db` and is reloaded within five seconds of a change.

<details>
<summary><b>antibot.json</b></summary>
<br>

| Key | Meaning |
|---|---|
| `listen` | HTTPS address, default `:443` |
| `http_listen` | HTTP address for redirects and Let's Encrypt, e.g. `:80` |
| `admin_listen` | admin API, e.g. `127.0.0.1:9090` (a public address needs `admin_token`) |
| `admin_token` | bearer token for the admin API |
| `upstream` or `static_dir` | proxy to a backend, or serve a folder |
| `cache_mb` | upstream response cache, default 64, `-1` turns it off |
| `static_cache_mb` | memory for compressed static files, default 64 |
| `beacon` | `true` if your upstream pages include `<script src="/.antibot/b.js" defer></script>` |
| `data_dir` | database, secret and certificates, default `data` |
| `tls.autocert_hosts` | domains for Let's Encrypt (needs `http_listen: ":80"`) |
| `tls.cert_file`, `tls.key_file` | your own certificate |

</details>

<details>
<summary><b>Rules and settings</b></summary>
<br>

| Table | What it holds |
|---|---|
| `settings` | 54 settings: mode, thresholds, difficulty, clearance, rate limits, bans, alerts, robots.txt, honeypot. Each has a note. |
| `weights` | 130 signals. `0` turns one off; `soft` means it can challenge but never deny. |
| `ip_rules` | manual allow and deny by IP or CIDR, plus bans antibot saved |
| `bot_policy`, `bot_overrides` | what to do per bot category (40 of them) or per bot |
| `exempt_paths`, `trap_paths` | paths that skip the check, paths that ban |
| `country_rules` | deny or score a country |
| `feeds` | every data source with its URL, format, category, score and refresh interval |
| `allowlist` | real-browser fingerprints, recorded or learned |

The ones you will touch first: `mode`, `deny_at` (100), `clearance_hours` (24),
`challenge_difficulty` (16), `rate_rps` and `rate_burst` (10 and 60), `honeypot_path`,
`robots_txt`, `site_name`, `deny_contact` (shown on block pages) and `alert_webhook`.

</details>

<details>
<summary><b>Admin API</b></summary>
<br>

Send `Authorization: Bearer <admin_token>` when a token is set. Browsers get a login prompt
(any user name, the token as password). Requests from other sites are refused.

| Endpoint | |
|---|---|
| `GET /` | the dashboard (`?hours=168` for a week) |
| `GET /stats` | counters and dataset sizes |
| `GET /events?limit=&action=&ip=&ref=` | recent decisions and their reasons |
| `POST /events/{ref}/allow` | `{"what":"ip"}` or `{"what":"fingerprint"}`: let a blocked visitor in |
| `POST /bans/clear` | lift automatic bans, all or `{"source":"behavior"}` |
| `GET /lookup?ip=&ua=` | how an IP and User-Agent would be judged |
| `GET /settings`, `PUT /settings/{key}` | read and change settings |
| `POST /ip-rules`, `POST /ip-rules/remove` | `{"cidr":"203.0.113.0/24","action":"deny"}` |
| `GET /allowlist`, `GET /unlisted` | browser fingerprints, known and unknown |
| `POST /allowlist/promote`, `POST /allowlist/remove` | edit the allowlist |
| `GET /feeds`, `POST /feeds/update` | feed status, refresh now |
| `GET /gpu` | learned GPU pixel hashes |
| `GET /export/blocklist.txt` | current bans, one per line |
| `POST /reload` | reload rules now |

Your backend receives the verdict as request headers: `X-Antibot-Action`, `-Score`,
`-Reasons`, `-Ja4`, `-H2`, `-Asn`, `-Country` and more. Copies sent by the client are removed.

</details>

## 🛰️ Deploying

- Put antibot **directly on the public interface**. Behind a CDN or load balancer it
  would see their TLS and IP instead of your visitors'.
- Linux is the best fit: TCP fingerprinting and zero-downtime upgrades (`SO_REUSEPORT`)
  need it.
- On a small VPS, set `GOMEMLIMIT=256MiB`.

<details>
<summary><b>systemd unit</b></summary>
<br>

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

</details>

## 🧱 Limits

- A real browser driven by carefully hidden automation can still get through. Rate
  limits, reading-pace checks and IP reputation are the backstop.
- Exact TLS and HTTP/2 copies (curl_cffi and friends) pass the passive layers, which is
  why everyone takes the invisible check once by default.
- Visitors with JavaScript turned off can't pass the check.

## 🛠️ Development

```sh
go test -race ./...                       # 103 tests, including end-to-end TLS and HTTP/2
go test -fuzz FuzzSniffer ./internal/fp   # one of 5 fuzz targets
```

Browser checks are regression-tested with submissions captured from real Chrome and
Firefox, and the challenge JavaScript runs under Node in the tests. The User-Agent
parser is checked against 385 labeled user agents from Matomo's device-detector
(`go run ./tools/uacorpus` rebuilds them).

```
cmd/antibot          server and feeds command
cmd/fpcapture        capture server for tools/recorder
internal/engine      request pipeline, challenge endpoints, admin API
internal/challenge   challenge page, tokens, clearance, browser checks
internal/fp          JA4, JA3 and the HTTP/2 sniffer
internal/netx        TLS-terminating listener
internal/feeds       feed download and parsers
internal/store       schema, rules and settings
internal/...         ipset, iprep, asn, geo, bots, knownfp, allowlist, gpu,
                     tcpfp, ratelimit, cache, static, ua
```

## 📄 License

MIT, see [LICENSE](LICENSE). JA4T (TCP fingerprinting) falls under the FoxIO License,
which allows non-commercial use; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
Feed data comes from its publishers under their own licenses.
