-- 021: IP -> country (ipverse geo-ip-blocks, ipdeny), per-country rules,
-- IANA time zone -> country (browser time zone vs IP country).

CREATE TABLE feeds_new (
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
INSERT INTO feeds_new SELECT name, kind, format, url, enabled, refresh_hours, category, score, param, license, note, origin,
    last_attempt, last_success, last_count, last_error, etag, last_modified FROM feeds;
DROP TABLE feeds;
ALTER TABLE feeds_new RENAME TO feeds;

CREATE TABLE country_ranges (
    feed TEXT NOT NULL,
    lo   BLOB NOT NULL,
    hi   BLOB NOT NULL,
    cc   TEXT NOT NULL
);
CREATE INDEX country_ranges_feed ON country_ranges (feed);

-- Your geo policy. Empty by default (no geo-blocking).
--   action deny  -> decline requests from that country
--   action score -> add `score` to the risk score (reason geo:CC)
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
CREATE INDEX tz_countries_tz ON tz_countries (tz);

ALTER TABLE events ADD COLUMN cc TEXT NOT NULL DEFAULT '';

INSERT INTO weights (code, weight, note) VALUES
 ('js-tz-country-mismatch', 20, 'browser time zone belongs to other countries than the IP (proxy / VPN)');

-- feeds.score is the lookup priority for geo feeds (higher wins).
INSERT INTO feeds (name, kind, format, url, score, refresh_hours, param, license, note) VALUES
 ('ipverse-geo',  'geo', 'geo-tar', 'https://codeload.github.com/ipverse/geo-ip-blocks/tar.gz/refs/heads/master', 10, 24, 'ipverse', 'CC0-1.0', 'operational geolocation by country'),
 ('ipdeny-geo-v4','geo', 'geo-tar', 'https://www.ipdeny.com/ipblocks/data/countries/all-zones.tar.gz', 5, 24, 'ipdeny', 'ipdeny.com (free use, see their copyright notice)', 'RIR delegations, fallback'),
 ('ipdeny-geo-v6','geo', 'geo-tar', 'https://www.ipdeny.com/ipv6/ipaddresses/blocks/ipv6-all-zones.tar.gz', 5, 24, 'ipdeny', 'ipdeny.com (free use, see their copyright notice)', 'fallback'),
 ('tz-zone1970',  'tz',  'zonetab',  'https://raw.githubusercontent.com/eggert/tz/main/zone1970.tab', 0, 720, '', 'public domain (IANA tz)', 'zone -> countries'),
 ('tz-backward',  'tz',  'tz-backward', 'https://raw.githubusercontent.com/eggert/tz/main/backward', 0, 720, '', 'public domain (IANA tz)', 'legacy names (e.g. Asia/Calcutta)');
