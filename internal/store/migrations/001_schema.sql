-- Schema. Rules and settings live in these tables; feeds fill the data tables.

CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    note  TEXT NOT NULL DEFAULT ''
);

CREATE TABLE weights (
    code   TEXT PRIMARY KEY,
    weight INTEGER NOT NULL,
    note   TEXT NOT NULL DEFAULT '',
    soft INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE ip_rules (
    cidr    TEXT PRIMARY KEY,
    action  TEXT NOT NULL CHECK (action IN ('allow','deny')),
    note    TEXT NOT NULL DEFAULT '',
    expires TEXT,                       -- RFC3339, NULL = never
    source TEXT NOT NULL DEFAULT 'manual'
);

CREATE TABLE h2_families (
    pseudo_order TEXT PRIMARY KEY,
    family       TEXT NOT NULL CHECK (family IN ('chromium','gecko','webkit'))
);

CREATE TABLE exempt_paths (
    prefix TEXT PRIMARY KEY,
    note   TEXT NOT NULL DEFAULT ''
);

CREATE TABLE allowlist (
    ja4    TEXT NOT NULL,                -- stable JA4
    h2     TEXT NOT NULL DEFAULT '',     -- Akamai fingerprint, '' = HTTP/1.1
    family TEXT NOT NULL,
    label  TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'manual',  -- manual | learned
    added  TEXT NOT NULL,
    PRIMARY KEY (ja4, h2)
);

CREATE TABLE observed (
    ja4        TEXT NOT NULL,
    h2         TEXT NOT NULL,
    ua_family  TEXT NOT NULL DEFAULT '',
    label      TEXT NOT NULL DEFAULT '',
    count      INTEGER NOT NULL DEFAULT 0,
    passes     INTEGER NOT NULL DEFAULT 0,  -- challenge passes
    prefixes   INTEGER NOT NULL DEFAULT 0,  -- distinct passing IP prefixes
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    PRIMARY KEY (ja4, h2)
);

CREATE TABLE observed_passes (
    ja4    TEXT NOT NULL,
    h2     TEXT NOT NULL,
    prefix TEXT NOT NULL,
    at     TEXT NOT NULL,
    PRIMARY KEY (ja4, h2, prefix)
);

CREATE TABLE events (
    id      INTEGER PRIMARY KEY,
    ts      TEXT NOT NULL,
    ip      TEXT NOT NULL,
    method  TEXT NOT NULL,
    host    TEXT NOT NULL,
    path    TEXT NOT NULL,
    action  TEXT NOT NULL,
    score   INTEGER NOT NULL,
    reasons TEXT NOT NULL,
    ja4     TEXT NOT NULL,
    h2      TEXT NOT NULL,
    ua      TEXT NOT NULL,
    observe INTEGER NOT NULL,
    asn INTEGER NOT NULL DEFAULT 0, org TEXT NOT NULL DEFAULT '', cc TEXT NOT NULL DEFAULT ''
);

CREATE TABLE ip_ranges (
    feed TEXT NOT NULL,
    lo   BLOB NOT NULL,   -- 16-byte big-endian (IPv4 as ::ffff:a.b.c.d)
    hi   BLOB NOT NULL
);

CREATE TABLE asn_ranges (
    feed TEXT NOT NULL,
    lo   BLOB NOT NULL,
    hi   BLOB NOT NULL,
    asn  INTEGER NOT NULL,
    cc   TEXT NOT NULL DEFAULT '',
    org  TEXT NOT NULL DEFAULT ''
);

CREATE TABLE asn_scores (
    asn      INTEGER NOT NULL,
    feed     TEXT NOT NULL,          -- feed name or 'manual'
    category TEXT NOT NULL,
    score    INTEGER NOT NULL,
    note     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (asn, feed)
);

CREATE TABLE asn_name_rules (
    pattern  TEXT PRIMARY KEY,
    category TEXT NOT NULL,
    score    INTEGER NOT NULL,
    note     TEXT NOT NULL DEFAULT ''
);

CREATE TABLE bots (
    id           INTEGER PRIMARY KEY,
    feed         TEXT NOT NULL,           -- feed name or 'manual'
    ext_id       TEXT NOT NULL,
    name         TEXT NOT NULL,
    categories   TEXT NOT NULL DEFAULT '', -- comma-separated, normalised (lower-case, hyphens)
    verify_feeds TEXT NOT NULL DEFAULT '', -- comma-separated bot_ip feed names
    verify_dns   TEXT NOT NULL DEFAULT '', -- comma-separated reverse-DNS suffixes
    url          TEXT NOT NULL DEFAULT '',
    enabled      INTEGER NOT NULL DEFAULT 1,
    UNIQUE (feed, ext_id)
);

CREATE TABLE bot_patterns (
    bot_id  INTEGER NOT NULL REFERENCES bots (id) ON DELETE CASCADE,
    pattern TEXT NOT NULL,
    negate  INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE bot_policy (
    category TEXT PRIMARY KEY,
    action   TEXT NOT NULL CHECK (action IN ('allow_verified','allow','deny','score')),
    note     TEXT NOT NULL DEFAULT '',
    code TEXT NOT NULL DEFAULT 'ua-crawler'
);

CREATE TABLE known_fingerprints (
    ja4        TEXT NOT NULL,
    ja4_stable TEXT NOT NULL DEFAULT '',
    h2         TEXT NOT NULL DEFAULT '',
    client     TEXT NOT NULL,
    family     TEXT NOT NULL DEFAULT '',   -- chromium | gecko | webkit | ''
    kind       TEXT NOT NULL CHECK (kind IN ('browser','library','tool','malware','unknown')),
    user_agent TEXT NOT NULL DEFAULT '',
    feed       TEXT NOT NULL,
    note       TEXT NOT NULL DEFAULT '',
    ja3 TEXT NOT NULL DEFAULT '', ja4t TEXT NOT NULL DEFAULT '', header_order TEXT NOT NULL DEFAULT ''
);

CREATE TABLE ua_canaries (
    ua   TEXT PRIMARY KEY,
    note TEXT NOT NULL DEFAULT ''
);

CREATE TABLE trap_paths (
    prefix TEXT PRIMARY KEY,
    note   TEXT NOT NULL DEFAULT '',
    match TEXT NOT NULL DEFAULT 'prefix', feed TEXT NOT NULL DEFAULT 'manual'
);

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE bot_overrides (
    feed   TEXT NOT NULL,
    ext_id TEXT NOT NULL,
    action TEXT NOT NULL CHECK (action IN ('allow_verified','allow','deny','score')),
    note   TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (feed, ext_id)
);

CREATE TABLE ua_rules (
    id      INTEGER PRIMARY KEY,
    kind    TEXT NOT NULL CHECK (kind IN ('deny','automation','crawler','suspicious')),
    match   TEXT NOT NULL CHECK (match IN ('contains','regex')),
    pattern TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    note    TEXT NOT NULL DEFAULT '',
    source  TEXT NOT NULL DEFAULT 'manual',
    UNIQUE (kind, match, pattern)
);

CREATE TABLE header_rules (
    id      INTEGER PRIMARY KEY,
    header  TEXT NOT NULL,
    match   TEXT NOT NULL CHECK (match IN ('present','absent','contains','regex')),
    pattern TEXT NOT NULL DEFAULT '',
    code    TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    note    TEXT NOT NULL DEFAULT ''
);

CREATE TABLE tcp_signatures (
    feed     TEXT NOT NULL,
    engine   TEXT NOT NULL CHECK (engine IN ('p0f','satori')),
    sig      TEXT NOT NULL,
    label    TEXT NOT NULL,
    os       TEXT NOT NULL DEFAULT '',   -- windows | linux | apple | bsd | other | ''
    tool     INTEGER NOT NULL DEFAULT 0, -- p0f "!" class (scanners)
    specific INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE ja4_ua_versions (
    ja4       TEXT NOT NULL,
    browser   TEXT NOT NULL,          -- chrome | edge | firefox | safari | opera | samsung ...
    family    TEXT NOT NULL,
    min_major INTEGER NOT NULL,
    max_major INTEGER NOT NULL,
    passes    INTEGER NOT NULL DEFAULT 0,
    updated   TEXT NOT NULL,
    PRIMARY KEY (ja4, browser)
);

CREATE TABLE feeds (
    name          TEXT PRIMARY KEY,
    kind          TEXT NOT NULL CHECK (kind IN ('ip','bot_ip','asn_db','asn_list','bots','fingerprints','tcp','traps','geo','tz')),
    format        TEXT NOT NULL,
    url           TEXT NOT NULL,
    enabled       INTEGER NOT NULL DEFAULT 1,
    refresh_hours INTEGER NOT NULL DEFAULT 24,
    category      TEXT NOT NULL DEFAULT '',
    score         INTEGER NOT NULL DEFAULT 0,
    param         TEXT NOT NULL DEFAULT '',
    license       TEXT NOT NULL DEFAULT '',
    note          TEXT NOT NULL DEFAULT '',
    origin        TEXT NOT NULL DEFAULT 'seed',
    last_attempt  TEXT,
    last_success  TEXT,
    last_count    INTEGER NOT NULL DEFAULT 0,
    last_error    TEXT NOT NULL DEFAULT '',
    etag          TEXT NOT NULL DEFAULT '',
    last_modified TEXT NOT NULL DEFAULT ''
);

CREATE TABLE country_ranges (
    feed TEXT NOT NULL,
    lo   BLOB NOT NULL,
    hi   BLOB NOT NULL,
    cc   TEXT NOT NULL
);

CREATE TABLE country_rules (
    cc     TEXT PRIMARY KEY,     -- ISO 3166-1 alpha-2, upper case
    action TEXT NOT NULL CHECK (action IN ('deny','score')),
    score  INTEGER NOT NULL DEFAULT 0,
    note   TEXT NOT NULL DEFAULT ''
);

CREATE TABLE tz_countries (
    feed TEXT NOT NULL,
    tz   TEXT NOT NULL,
    cc   TEXT NOT NULL
);

CREATE TABLE bot_verify (
    pattern TEXT PRIMARY KEY,           -- lower-case substring of name/ext_id
    asns    TEXT NOT NULL DEFAULT '',   -- comma-separated ASNs
    dns     TEXT NOT NULL DEFAULT '',   -- comma-separated reverse-DNS suffixes
    note    TEXT NOT NULL DEFAULT ''
);

CREATE TABLE render_hashes (
    hash   TEXT PRIMARY KEY,           -- lower-case hex
    kind   TEXT NOT NULL,              -- software | (future: gpu classes)
    label  TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'recorded',
    added  TEXT NOT NULL DEFAULT (strftime('%Y-%m-%dT%H:%M:%SZ','now'))
);

CREATE TABLE gpu_hashes (
    hash       TEXT NOT NULL,
    vendor     TEXT NOT NULL,
    os         TEXT NOT NULL,
    sources    INTEGER NOT NULL DEFAULT 0, -- distinct network prefixes
    passes     INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    PRIMARY KEY (hash, vendor, os)
);

CREATE TABLE gpu_sources (
    hash   TEXT NOT NULL,
    vendor TEXT NOT NULL,
    os     TEXT NOT NULL,
    prefix TEXT NOT NULL,
    seen   TEXT NOT NULL,
    PRIMARY KEY (hash, vendor, os, prefix)
);

CREATE INDEX events_ts ON events (ts);

CREATE INDEX events_ip ON events (ip);

CREATE INDEX events_action ON events (action, ts);

CREATE INDEX ip_ranges_feed ON ip_ranges (feed);

CREATE INDEX asn_ranges_feed ON asn_ranges (feed);

CREATE INDEX bot_patterns_bot ON bot_patterns (bot_id);

CREATE INDEX known_fp_ja4 ON known_fingerprints (ja4);

CREATE INDEX known_fp_feed ON known_fingerprints (feed);

CREATE INDEX known_fp_ja3 ON known_fingerprints (ja3);

CREATE INDEX tcp_signatures_feed ON tcp_signatures (feed);

CREATE INDEX known_fp_ja4t ON known_fingerprints (ja4t);

CREATE INDEX country_ranges_feed ON country_ranges (feed);

CREATE INDEX tz_countries_tz ON tz_countries (tz);
