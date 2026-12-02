-- 020: ipverse bot-ip-blocks (crawler + monitor IPs, UA patterns, purposes),
-- ipverse as-metadata (hosting ASNs), CrowdSec sec-lists probe patterns as
-- traps (prefix / suffix / contains).

-- feeds.kind gains 'traps'.
CREATE TABLE feeds_new (
    name          TEXT PRIMARY KEY,
    kind          TEXT NOT NULL CHECK (kind IN ('ip','bot_ip','asn_db','asn_list','bots','fingerprints','tcp','traps')),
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

-- trap_paths: "prefix" column now holds any pattern; match says how.
ALTER TABLE trap_paths ADD COLUMN match TEXT NOT NULL DEFAULT 'prefix';
ALTER TABLE trap_paths ADD COLUMN feed TEXT NOT NULL DEFAULT 'manual';

INSERT INTO bot_policy (category, action, note) VALUES
 ('seo',         'deny', 'SEO crawlers (ipverse purpose)'),
 ('ai-training', 'deny', 'AI training crawlers (ipverse purpose)')
ON CONFLICT DO NOTHING;

INSERT INTO feeds (name, kind, format, url, category, score, refresh_hours, enabled, param, license, note) VALUES
 ('ipverse-crawlers',   'bots', 'ipverse-bots', 'https://raw.githubusercontent.com/ipverse/bot-ip-blocks/master/crawlers.json', '', 0, 24, 1, '', 'CC0-1.0', 'crawler UA patterns + official IP lists'),
 ('ipverse-monitoring', 'bots', 'ipverse-bots', 'https://raw.githubusercontent.com/ipverse/bot-ip-blocks/master/monitoring.json', '', 0, 24, 1, '', 'CC0-1.0', 'uptime monitors (policy monitor; set allow_verified if you use one)'),
 ('ipverse-as-hosting', 'asn_list', 'ipverse-asmeta', 'https://raw.githubusercontent.com/ipverse/as-metadata/master/as.json', 'datacenter', 25, 168, 1, 'hosting', 'CC0-1.0', '~70 MB; ASNs with category hosting'),
 ('crowdsec-backdoors',  'traps', 'trap-lines', 'https://raw.githubusercontent.com/crowdsecurity/sec-lists/master/web/backdoors.txt', '', 0, 168, 1, 'file', 'MIT', 'webshell file names'),
 ('crowdsec-sensitive',  'traps', 'trap-lines', 'https://raw.githubusercontent.com/crowdsecurity/sec-lists/master/web/sensitive_data.txt', '', 0, 168, 1, 'suffix', 'MIT', 'dumps, env files, backups'),
 ('crowdsec-traversal',  'traps', 'trap-lines', 'https://raw.githubusercontent.com/crowdsecurity/sec-lists/master/web/path_traversal.txt', '', 0, 168, 1, 'contains', 'MIT', ''),
 ('crowdsec-sqli',       'traps', 'trap-lines', 'https://raw.githubusercontent.com/crowdsecurity/sec-lists/master/web/sqli_probe_patterns.txt', '', 0, 168, 1, 'contains', 'MIT', ''),
 ('crowdsec-xss',        'traps', 'trap-lines', 'https://raw.githubusercontent.com/crowdsecurity/sec-lists/master/web/xss_probe_patterns.txt', '', 0, 168, 1, 'contains', 'MIT', 'patterns < 5 chars skipped'),
 ('crowdsec-log4j',      'traps', 'trap-lines', 'https://raw.githubusercontent.com/crowdsecurity/sec-lists/master/web/log4j2_cve_2021_44228.txt', '', 0, 168, 1, 'contains', 'MIT', 'also checked in User-Agent / Referer'),
 ('crowdsec-trendy-cves','traps', 'trap-lines', 'https://raw.githubusercontent.com/crowdsecurity/sec-lists/master/web/trendy_cves.txt', '', 0, 168, 1, 'prefix', 'MIT', 'exploited CVE endpoints'),
 ('crowdsec-admin',      'traps', 'trap-lines', 'https://raw.githubusercontent.com/crowdsecurity/sec-lists/master/web/admin_interfaces.txt', '', 0, 168, 0, 'prefix', 'MIT',
  'off: /admin, /manager prefixes can collide with real pages; enable only if your site has none');
