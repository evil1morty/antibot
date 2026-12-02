# Request-Authenticity Layer — Research & Build Brief

A build brief for adding a server-side layer that confirms incoming traffic comes from
genuine web browsers, and declines (or challenges) automated HTTP clients. This is a
**defensive** feature for a website/API I operate — the goal is to reduce unwanted
automated traffic and protect my own endpoints, the same way modern CDN/edge providers do.

> Scope note for the implementer: everything here is for protecting a service the owner
> controls. All "reference clients" mentioned in the testing section are used only to
> confirm the detector correctly admits real browsers and declines non-browser clients —
> i.e. standard QA of a detection system against its own traffic.

---

## 1. Goal

Add a layer in front of my site that:

- **Admits** connections whose network fingerprint matches a **known, genuine browser**.
- **Declines or challenges** everything else — plain HTTP clients (curl, scripts) *and*
  HTTP client libraries that present a browser-*like* fingerprint but are not an exact
  match to a real browser.
- Flags **cross-layer mismatches** (e.g. a request whose User-Agent claims one browser
  but whose TLS/HTTP-2 fingerprint does not match that browser).

Design choice: an **allowlist**, not a denylist. Admit only what matches a real browser;
decline the rest. A denylist (listing known-bad clients) misses anything new; an allowlist
catches every client that isn't a precise match to a genuine browser.

---

## 2. Why layered fingerprinting works (the principle)

A genuine browser produces a **self-consistent** signature across several layers. The
check is both "is each layer a known-real value?" and "do all layers agree with the same
real browser?":

| Layer | Fingerprint | What it captures |
|-------|-------------|------------------|
| TCP | p0f / JA4T | SYN options, window size |
| TLS | JA3 → **JA4** | cipher list, extensions (incl. version-specific ones), GREASE, key shares |
| HTTP/2 | Akamai h2 / JA4H | SETTINGS frame, window update, priority, pseudo-header & header order |
| HTTP headers | header order & set | order and presence of standard headers |
| (active) | client-side signals | headless/automation signals, environment consistency |

Two failure modes we want to catch:
1. The fingerprint is **not in the known-real set** (unknown or a known automated-client value).
2. The layers **contradict each other** or the stated User-Agent (a strong signal the client is not what it claims).

Use **JA4**, not JA3: browsers randomize GREASE and shuffle TLS extensions per connection,
so JA3 changes every request; JA4 normalizes that and is stable/matchable. (JA3 was
deprecated in 2025 for this reason.)

Important limit: the TLS/HTTP-2 layer alone cannot distinguish a *real* browser engine
running under automation (e.g. a genuine headless browser) — its fingerprint is real. That
case needs the **client-side signal layer** (section 4.4) on top.

---

## 3. Architecture

```
            ┌─────────────────────────────────────────────┐
  client ─▶ │ TLS-terminating reverse proxy               │
            │  • computes JA4 (TLS), JA4H/Akamai (HTTP2)   │
            │  • forwards request + fingerprint headers    │
            └──────────────────┬──────────────────────────┘
                               ▼
            ┌─────────────────────────────────────────────┐
            │ Decision layer (rules / scoring)             │
            │  • JA4 ∈ allowlist (known real browser)?     │
            │  • JA4H/Akamai == same browser's entry?      │
            │  • User-Agent family consistent?             │
            │  • (optional) IP reputation, rate            │
            └──────────────────┬──────────────────────────┘
                 admit ◀───────┼───────▶ challenge / decline
                               ▼
            ┌─────────────────────────────────────────────┐
            │ (optional) client-side signal check on page  │
            │  • headless/automation + environment checks  │
            └─────────────────────────────────────────────┘
```

**Decision rule (strict allowlist):**
```
admit ONLY IF
    JA4 ∈ allowlist                                  # exact TLS match to a real browser
    AND JA4H/Akamai == the SAME browser's reference  # cross-layer consistency
    AND User-Agent family == that browser            # UA consistency
ELSE
    challenge   (recommended default)   # e.g. an interactive verification step
    OR decline  (for machine-only endpoints where collateral is acceptable)
```

---

## 4. Resources

### 4.1 Fingerprinting reverse proxies (do the measurement)
- **Finch** — `https://github.com/0x4D31/finch` — most complete. Extracts JA3, JA4, JA4H,
  Akamai HTTP/2; evaluates against hot-reloadable rules (admit / decline / reroute /
  rate-limit). Best starting point if you want the decision engine built in.
- **fingerproxy** — `https://github.com/wi1dcard/fingerproxy` — HTTPS reverse proxy that
  computes JA3/JA4/Akamai and forwards them to the backend as request headers; you write
  the scoring in your app. (Reviewers have flagged bugs in its JA3/JA4 math — validate.)
- **ja4-guard** — `https://github.com/North-web-dev/ja4-guard` — Go middleware + proxy that
  applies allow/deny by JA4 and specifically flags TLS-fingerprint-vs-User-Agent mismatch.
- **JA4proxy** — `https://github.com/seanpor/JA4proxy` — simplest self-host; reads the
  plaintext pre-handshake metadata, starts in **observe-only** mode by default.

### 4.2 Spec & algorithms (reference)
- **FoxIO JA4+** — `https://github.com/FoxIO-LLC/ja4` — canonical spec (JA4 TLS, JA4H HTTP,
  JA4T TCP, JA4S server-side), BSD-3. Treat this as the source of truth.
- **Cloudflare — "JA4 Signals"** — `https://blog.cloudflare.com/ja4-signals/` — how an edge
  provider actually uses these signals for scoring.
- **Curated index** — `https://github.com/North-web-dev/awesome-tls-fingerprinting`.
- Go building block: `refraction-networking/utls` has a `fingerprint` package that parses a
  raw ClientHello server-side.

Per-language fingerprint implementations (if you compute scores yourself instead of using a
ready proxy):
- **ja4plus** (Python) — `https://pypi.org/project/ja4plus/` — JA4+ for TLS, TCP, HTTP, SSH, X.509.
- **huginn-net-http** (Rust) — `https://docs.rs/crate/huginn-net-http/` — extracts the
  Akamai HTTP/2 fingerprint from SETTINGS / WINDOW_UPDATE / PRIORITY frames.
- **synapse-waf** (Rust) — `https://docs.rs/crate/synapse-waf/` — generates JA4H directly
  from an HTTP request, no external dependency.

### 4.3 Maintained fingerprint databases (seed & validate the allowlist)
Downloadable datasets (load straight into the allowlist):
- **North-web-dev/fingerprint-db** — `https://github.com/North-web-dev/fingerprint-db` —
  measured TLS (JA3/JA4) **+ HTTP/2 Akamai** fingerprints as JSON, with Go + Python loaders;
  Chrome/Edge/Firefox/Safari/iOS. Recorded via Playwright-bundled browsers, so it can be
  **re-run to refresh** when browsers update. **Primary seed source.**
- **lexiforest/curl-impersonate `tests/signatures`** — `https://github.com/lexiforest/curl-impersonate`
  — YAML of the exact browser signatures that client libraries target. Useful to know what
  "real" looks like and to recognize near-matches.
- **North-web-dev/impersonate-http** — `https://pkg.go.dev/github.com/North-web-dev/impersonate-http`
  — ships a `fingerprint-db` of measured JA3/JA4/Akamai values for Chrome/Firefox/Safari
  (same measured data as fingerprint-db, from a Go package).

Live lookup services (answer "what client produces this JA4?"):
- **ja4db.com** — `https://ja4db.com` — JA4 → application/version lookup.
- **Foil** — `https://usefoil.com/ja4` — matches JA4 / JA4_raw / JA3 against browsers, HTTP
  clients, and automation tooling.
- **Scrapfly JA4 DB** — `https://scrapfly.io/web-scraping-tools/ja4-fingerprint`;
  **ja4checker.com** — `https://ja4checker.com/`; **pqcrypta.com/ja4** — `https://pqcrypta.com/ja4/`.
- **Scrappey TLS fingerprint checker** — `https://scrappey.com/tools/tls-fingerprint-checker`
  — reports JA3/JA4 + HTTP/2 for a submitted client.

> For production: **mirror a dataset locally** and refresh on a schedule. Don't call an
> external lookup per request (latency + dependency).

### 4.4 Client-side signal layer (the "active" half, optional but important)
- **BotD (FingerprintJS)** — `https://github.com/fingerprintjs/BotD` — open-source
  browser-side detection of headless/automation.
- **FPScanner** — `https://github.com/antoinevastel/fpscanner` — browser fingerprint +
  automation detection in one lib (by the same author, research-grade).

This layer catches the case TLS can't: a genuine browser engine driven by automation.

### 4.5 Fingerprint inspection / echo (capture current values)
- **tls.peet.ws** — `https://tls.peet.ws/api/all` — reports the connecting client's
  JA3/JA4/Akamai + raw ClientHello. Use it to capture current browser values.
- **browserleaks.com/tls**.

---

## 5. Build phases

1. **Measure** — stand up Finch (or fingerproxy) in front of a staging copy; confirm it
   emits JA4 + JA4H/Akamai per request. Verify the values against tls.peet.ws for the same
   browser.
2. **Seed the allowlist** — load `fingerprint-db` for the browsers/versions I want to admit.
3. **Decision layer** — implement the strict rule (section 3). Start in **observe-only**:
   log the decision, don't enforce.
4. **Measure false-positives** — run real traffic in observe mode; count how many genuine
   visitors would be declined. Tune the allowlist until that is near zero.
5. **Enforce** — switch non-matches to **challenge** (recommended) or decline (machine-only
   routes). Keep observe-mode logging on.
6. **Refresh job** — schedule a weekly re-record (Playwright recorder from fingerprint-db,
   or capture from tls.peet.ws with current browsers) so new browser releases stay admitted.

---

## 6. How to test while building

Run every check in **observe-only mode first** (log the decision, don't act), then flip to
enforce once false-positives are near zero.

### 6.1 Positive tests — genuine browsers MUST be admitted
For each target browser, open the staging site and confirm the decision = *admit*:
- Desktop Chrome, Firefox, Safari, Edge (current + previous stable).
- Mobile Safari (iOS), Chrome Android.
- A browser behind a corporate network (see caveat 7.1 — these often look non-genuine).

Capture each browser's live JA4/JA4H at **tls.peet.ws** and confirm it matches the
allowlist entry the proxy used. If a current browser is *declined*, the allowlist is stale →
re-record.

### 6.2 Negative tests — non-browser clients MUST be declined
Reference clients to send at the staging endpoint and confirm decision = *decline/challenge*:
- Plain clients: `curl`, `wget`, Python `requests`/`httpx`, Node `fetch`/`undici`, Go `net/http`.
- Browser-like client libraries (these present a close-but-not-exact browser fingerprint —
  they are the important stress fixtures; the layer should decline them because they are not
  a precise match): the curl-impersonate family, and similar TLS-fingerprint client libs.

A good suite asserts: *every* client in this list is declined, across a few of its versions.

### 6.3 Consistency tests — mismatches MUST be declined
- Send a request whose **User-Agent says Chrome** but whose TLS fingerprint is a plain
  client's → expect *decline* (UA vs fingerprint mismatch).
- Send a JA4 that matches Chrome but an HTTP/2 Akamai fingerprint that matches a different
  client → expect *decline* (cross-layer mismatch).

### 6.4 Freshness tests
- When a browser auto-updates, re-run positive tests. If the new version is declined, the
  refresh job (phase 6) needs to run / the allowlist needs the new entry.

### 6.5 Metrics to watch
- **False-positive rate**: % of genuine-browser sessions marked non-genuine (target ≈ 0).
- **Coverage**: % of negative-test clients correctly declined (target 100%).
- **Allowlist freshness**: age of newest recorded Chrome/Firefox/Safari entry.

---

## 7. Caveats & operational notes

1. **A hard decline will catch some genuine users.** Networks that inspect TLS (common on
   corporate/enterprise connections) rewrite the ClientHello, so employees behind them look
   non-genuine. Old browsers, brand-new versions not yet recorded, privacy browsers, and
   some in-app webviews also don't match. **Recommendation:** non-match → an interactive
   **challenge**, not an outright decline, except on routes that serve machines only.
2. **Maintenance is the real cost.** Browsers ship a new fingerprint roughly every 4 weeks.
   Without the refresh job you will start declining genuine, up-to-date browsers. The
   continuously-updated corpus is what makes commercial providers hard to match — a
   maintained lookup (ja4db/Foil) plus the Playwright recorder offloads most of it.
3. **Validate third-party data.** Cross-check any hash from a lookup site against FoxIO's
   official repo before trusting it; mirror datasets locally for production.
4. **TLS alone can't flag a genuine browser engine under automation** — add the client-side
   signal layer (4.4) for that.
5. **Don't call external lookups per request** — mirror locally, refresh on a schedule.

---

## 8. Suggested first deliverable for the implementer

A minimal, testable slice:
- Finch (or fingerproxy) in front of a staging endpoint, emitting JA4 + Akamai.
- A loader that reads `fingerprint-db` into an in-memory allowlist.
- The strict decision rule in **observe-only** mode, logging `admit / decline` + reason.
- A test script that replays the section-6 positive and negative clients and asserts the
  expected decision for each.

Once false-positives are ~0 in observe mode, switch non-matches to a challenge and keep
logging.
