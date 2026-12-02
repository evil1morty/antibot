-- 010: TCP SYN fingerprinting (p0f, Satori, JA4T) and Satori device UAs.

-- feeds.kind gains 'tcp' (SQLite can't alter a CHECK: rebuild the table).
CREATE TABLE feeds_new (
    name          TEXT PRIMARY KEY,
    kind          TEXT NOT NULL CHECK (kind IN ('ip','bot_ip','asn_db','asn_list','bots','fingerprints','tcp')),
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
INSERT INTO feeds_new (name, kind, format, url, enabled, refresh_hours, category, score, param, license, note, origin,
                       last_attempt, last_success, last_count, last_error, etag, last_modified)
    SELECT name, kind, format, url, enabled, refresh_hours, category, score, param, license, note, origin,
           last_attempt, last_success, last_count, last_error, etag, last_modified FROM feeds;
DROP TABLE feeds;
ALTER TABLE feeds_new RENAME TO feeds;

CREATE TABLE tcp_signatures (
    feed     TEXT NOT NULL,
    engine   TEXT NOT NULL CHECK (engine IN ('p0f','satori')),
    sig      TEXT NOT NULL,
    label    TEXT NOT NULL,
    os       TEXT NOT NULL DEFAULT '',   -- windows | linux | apple | bsd | other | ''
    tool     INTEGER NOT NULL DEFAULT 0, -- p0f "!" class (scanners)
    specific INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX tcp_signatures_feed ON tcp_signatures (feed);

ALTER TABLE known_fingerprints ADD COLUMN ja4t TEXT NOT NULL DEFAULT '';
CREATE INDEX known_fp_ja4t ON known_fingerprints (ja4t);

-- bot_policy 'score' actions can name their own weight code.
ALTER TABLE bot_policy ADD COLUMN code TEXT NOT NULL DEFAULT 'ua-crawler';
INSERT INTO bot_policy (category, action, note, code) VALUES
 ('iot-device', 'score', 'smart TVs, speakers, consoles, watches (Satori)', 'ua-iot-device');

INSERT INTO weights (code, weight, note) VALUES
 ('tcp-os-mismatch', 40, 'TCP SYN OS differs from the User-Agent OS (also VPN/corporate proxies: challenge, not deny)'),
 ('tcp-tool',        80, 'SYN matches a p0f scanner signature (Nmap etc.)'),
 ('ja4t-known-tool', 60, 'JA4T of a known tool'),
 ('ua-iot-device',   10, 'UA of an IoT / media device');

INSERT INTO settings (key, value, note) VALUES
 ('tcp_fingerprinting', '1', 'use the client TCP SYN (Linux only)');

INSERT INTO feeds (name, kind, format, url, refresh_hours, category, license, note) VALUES
 ('p0f',        'tcp',  'p0f',        'https://raw.githubusercontent.com/p0f/p0f/master/p0f.fp', 720, '', 'LGPL-2.1 (p0f)', '[tcp:request] signatures'),
 ('satori-tcp', 'tcp',  'satori-tcp', 'https://raw.githubusercontent.com/Ringmast4r/Huginn-Muninn/main/Satori_Fingerprints/json/tcp.json', 720, '', 'GPL-2.0 (Satori)', 'SYN signatures'),
 ('satori-ua',  'bots', 'satori-ua',  'https://raw.githubusercontent.com/Ringmast4r/Huginn-Muninn/main/Satori_Fingerprints/json/webuseragent.json', 720, '', 'GPL-2.0 (Satori)', 'IoT/media device and scanner UAs');

-- Re-import fingerprint feeds so their JA4T values land in the new column.
UPDATE feeds SET last_success = NULL, etag = '', last_modified = '' WHERE name IN ('foxio-ja4-mapping', 'ja4db-archive-2025-12');
