-- Rules and data for the antibot proxy. Edit rows with any SQLite tool;
-- the proxy reloads rule tables every few seconds (or POST /reload on admin).

-- Key/value policy settings (typed and validated on load).
CREATE TABLE settings (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL,
    note  TEXT NOT NULL DEFAULT ''
);

-- Risk weight per reason code. 0 disables a check.
CREATE TABLE weights (
    code   TEXT PRIMARY KEY,
    weight INTEGER NOT NULL,
    note   TEXT NOT NULL DEFAULT ''
);

-- User-Agent rules.
--   kind:  deny        -> request is declined outright (unwanted crawlers)
--          automation  -> tooling/library UA, scored as ua-automation
--          crawler     -> generic crawler detector, scored as ua-crawler
--   match: contains (case-insensitive) | regex (RE2)
CREATE TABLE ua_rules (
    id      INTEGER PRIMARY KEY,
    kind    TEXT NOT NULL CHECK (kind IN ('deny','automation','crawler')),
    match   TEXT NOT NULL CHECK (match IN ('contains','regex')),
    pattern TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    note    TEXT NOT NULL DEFAULT '',
    UNIQUE (kind, match, pattern)
);

-- Search engines verified by forward-confirmed reverse DNS.
CREATE TABLE good_bots (
    name     TEXT PRIMARY KEY,
    ua_token TEXT NOT NULL,
    suffixes TEXT NOT NULL,          -- comma-separated PTR suffixes
    enabled  INTEGER NOT NULL DEFAULT 1
);

-- Remote/local CIDR lists that add risk.
CREATE TABLE ip_sources (
    name    TEXT PRIMARY KEY,
    url     TEXT NOT NULL DEFAULT '',
    file    TEXT NOT NULL DEFAULT '',
    format  TEXT NOT NULL CHECK (format IN ('lines','csv','aws','gcp')),
    score   INTEGER NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1
);

-- Manual per-CIDR overrides.
CREATE TABLE ip_rules (
    cidr    TEXT PRIMARY KEY,
    action  TEXT NOT NULL CHECK (action IN ('allow','deny')),
    note    TEXT NOT NULL DEFAULT '',
    expires TEXT                       -- RFC3339, NULL = never
);

-- HTTP/2 pseudo-header order -> engine family.
CREATE TABLE h2_families (
    pseudo_order TEXT PRIMARY KEY,
    family       TEXT NOT NULL CHECK (family IN ('chromium','gecko','webkit'))
);

-- Path prefixes that bypass the challenge (still rate limited).
CREATE TABLE exempt_paths (
    prefix TEXT PRIMARY KEY,
    note   TEXT NOT NULL DEFAULT ''
);

-- Known-genuine browser network signatures.
CREATE TABLE allowlist (
    ja4    TEXT NOT NULL,                -- stable JA4
    h2     TEXT NOT NULL DEFAULT '',     -- Akamai fingerprint, '' = HTTP/1.1
    family TEXT NOT NULL,
    label  TEXT NOT NULL DEFAULT '',
    source TEXT NOT NULL DEFAULT 'manual',  -- manual | learned
    added  TEXT NOT NULL,
    PRIMARY KEY (ja4, h2)
);

-- Tuples seen on unlisted traffic (review / promote).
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

-- Distinct IP prefixes that passed the challenge per tuple (learning).
CREATE TABLE observed_passes (
    ja4    TEXT NOT NULL,
    h2     TEXT NOT NULL,
    prefix TEXT NOT NULL,
    at     TEXT NOT NULL,
    PRIMARY KEY (ja4, h2, prefix)
);

-- Decision log.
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
    observe INTEGER NOT NULL
);
CREATE INDEX events_ts ON events (ts);
CREATE INDEX events_ip ON events (ip);
CREATE INDEX events_action ON events (action, ts);
