-- 003: external data feeds and the large datasets they fill.
--
-- feeds.kind:
--   ip           CIDR/IP reputation list   -> ip_ranges   (score per category, max per category)
--   bot_ip       IP ranges a bot crawls from (verification) -> ip_ranges
--   asn_db       IP -> ASN/org database     -> asn_ranges
--   asn_list     ASN reputation list        -> asn_scores
--   bots         crawler/bot UA catalogue   -> bots, bot_patterns
--   fingerprints known TLS/HTTP2 fingerprints -> known_fingerprints
-- feeds.format: auto (JSON/NDJSON: every CIDR-looking string; text: first
--   token per line), ipsum, ip2asn, asn-csv, arcjet, matomo, ai-robots,
--   crawler-user-agents, regex-lines, foxio-ja4, curl-impersonate
-- feeds.param: format-specific (ipsum: minimum list count; bot_ip: unused).

CREATE TABLE feeds (
    name          TEXT PRIMARY KEY,
    kind          TEXT NOT NULL CHECK (kind IN ('ip','bot_ip','asn_db','asn_list','bots','fingerprints')),
    format        TEXT NOT NULL,
    url           TEXT NOT NULL,
    enabled       INTEGER NOT NULL DEFAULT 1,
    refresh_hours INTEGER NOT NULL DEFAULT 24,
    category      TEXT NOT NULL DEFAULT '',
    score         INTEGER NOT NULL DEFAULT 0,
    param         TEXT NOT NULL DEFAULT '',
    license       TEXT NOT NULL DEFAULT '',
    note          TEXT NOT NULL DEFAULT '',
    origin        TEXT NOT NULL DEFAULT 'seed',   -- seed | manual | arcjet (auto-created)
    last_attempt  TEXT,
    last_success  TEXT,
    last_count    INTEGER NOT NULL DEFAULT 0,
    last_error    TEXT NOT NULL DEFAULT '',
    etag          TEXT NOT NULL DEFAULT '',
    last_modified TEXT NOT NULL DEFAULT ''
);

CREATE TABLE ip_ranges (
    feed TEXT NOT NULL,
    lo   BLOB NOT NULL,   -- 16-byte big-endian (IPv4 as ::ffff:a.b.c.d)
    hi   BLOB NOT NULL
);
CREATE INDEX ip_ranges_feed ON ip_ranges (feed);

CREATE TABLE asn_ranges (
    feed TEXT NOT NULL,
    lo   BLOB NOT NULL,
    hi   BLOB NOT NULL,
    asn  INTEGER NOT NULL,
    cc   TEXT NOT NULL DEFAULT '',
    org  TEXT NOT NULL DEFAULT ''
);
CREATE INDEX asn_ranges_feed ON asn_ranges (feed);

CREATE TABLE asn_scores (
    asn      INTEGER NOT NULL,
    feed     TEXT NOT NULL,          -- feed name or 'manual'
    category TEXT NOT NULL,
    score    INTEGER NOT NULL,
    note     TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (asn, feed)
);

-- Regex on the ASN organisation name (case-insensitive).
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

-- RE2 regexes matched case-insensitively. negate=1 rows exclude a match.
CREATE TABLE bot_patterns (
    bot_id  INTEGER NOT NULL REFERENCES bots (id) ON DELETE CASCADE,
    pattern TEXT NOT NULL,
    negate  INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX bot_patterns_bot ON bot_patterns (bot_id);

-- What to do with a bot, by category. A bot with several categories takes
-- the strongest action: deny > allow_verified > allow > score.
--   allow_verified: admit only if IP/rDNS verification passes, else fake-goodbot
--   allow:          admit (link previews, feed readers)
--   deny:           decline
--   score:          add the ua-crawler weight and continue
CREATE TABLE bot_policy (
    category TEXT PRIMARY KEY,
    action   TEXT NOT NULL CHECK (action IN ('allow_verified','allow','deny','score')),
    note     TEXT NOT NULL DEFAULT ''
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
    note       TEXT NOT NULL DEFAULT ''
);
CREATE INDEX known_fp_ja4 ON known_fingerprints (ja4);
CREATE INDEX known_fp_feed ON known_fingerprints (feed);

-- Real browser UAs. Any bot pattern matching one of these is ignored
-- (protects against over-broad patterns in third-party lists).
CREATE TABLE ua_canaries (
    ua   TEXT PRIMARY KEY,
    note TEXT NOT NULL DEFAULT ''
);

-- Paths no legitimate visitor of this site requests. A hit bans the IP
-- (ip_rules, source 'trap') for trap_ban_hours. Case-insensitive prefix.
CREATE TABLE trap_paths (
    prefix TEXT PRIMARY KEY,
    note   TEXT NOT NULL DEFAULT ''
);

CREATE TABLE meta (
    key   TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
INSERT INTO meta (key, value) VALUES ('data_version', '0');

ALTER TABLE ip_rules ADD COLUMN source TEXT NOT NULL DEFAULT 'manual';
ALTER TABLE events ADD COLUMN asn INTEGER NOT NULL DEFAULT 0;
ALTER TABLE events ADD COLUMN org TEXT NOT NULL DEFAULT '';

-- Move 002's good_bots into bots (reverse-DNS verified, manual).
INSERT INTO bots (feed, ext_id, name, categories, verify_dns)
    SELECT 'manual', name, name, 'search-engine', suffixes FROM good_bots WHERE enabled = 1;
INSERT INTO bot_patterns (bot_id, pattern)
    SELECT b.id, g.ua_token FROM good_bots g JOIN bots b ON b.feed = 'manual' AND b.ext_id = g.name;
DROP TABLE good_bots;
DELETE FROM settings WHERE key = 'goodbots_enabled';

-- Move 002's ip_sources into feeds.
INSERT INTO feeds (name, kind, format, url, score, category, enabled, refresh_hours)
    SELECT name, 'ip', 'auto', url, score,
           CASE WHEN name LIKE 'tor%' THEN 'tor' ELSE 'datacenter' END, enabled, 24
    FROM ip_sources WHERE url <> '';
DROP TABLE ip_sources;
DELETE FROM settings WHERE key = 'iprep_refresh_hours';

INSERT INTO settings (key, value, note) VALUES
 ('feeds_enabled',        '1',   'download and refresh feeds in the background'),
 ('trust_known_browsers', '0',   '1 = exact match to a known browser fingerprint (feeds) counts like an allowlist match'),
 ('traps_enabled',        '1',   'ban IPs that request trap_paths'),
 ('trap_ban_hours',       '168', ''),
 ('persist_bans',         '1',   'write penalty-box bans to ip_rules (source penalty)'),
 ('bot_cache_size',       '20000', 'User-Agent classification cache entries'),
 ('bot_verify_exclude',   'ip-ranges.amazonaws.com,cloudflare.com/ips,facebook.com/peering,api.github.com/meta',
                          'verification URLs too broad to prove a bot (anyone can rent IPs there)');

INSERT INTO weights (code, weight, note) VALUES
 ('trap',                   100, 'requested a trap path'),
 ('ja4-known-tool',          60, 'JA4 known to belong to a library/tool/malware and to no browser'),
 ('known-browser-mismatch',  80, 'JA4 known for browsers of another engine than the UA claims'),
 ('ua-bot-deny',            100, 'bot category policy = deny');

-- ---------------------------------------------------------------- feeds
INSERT INTO feeds (name, kind, format, url, category, score, refresh_hours, param, license, note) VALUES
 -- never-route / known bad
 ('spamhaus-drop-v4', 'ip', 'auto', 'https://www.spamhaus.org/drop/drop_v4.json', 'drop', 100, 12, '', 'Spamhaus DROP terms', 'hijacked / criminal netblocks'),
 ('spamhaus-drop-v6', 'ip', 'auto', 'https://www.spamhaus.org/drop/drop_v6.json', 'drop', 100, 12, '', 'Spamhaus DROP terms', ''),
 ('feodo-c2',         'ip', 'auto', 'https://feodotracker.abuse.ch/downloads/ipblocklist.txt', 'malware', 100, 6, '', 'CC0', 'botnet C2'),
 ('et-compromised',   'ip', 'auto', 'https://rules.emergingthreats.net/blockrules/compromised-ips.txt', 'abuse', 60, 12, '', 'ET open', ''),
 -- aggregated abuse
 ('firehol-level1',   'ip', 'auto', 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level1.netset', 'abuse', 60, 12, '', 'per-source', 'bogons, DROP, dshield, feodo...'),
 ('firehol-level2',   'ip', 'auto', 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level2.netset', 'abuse', 40, 12, '', 'per-source', 'attacks in last 48h'),
 ('firehol-level3',   'ip', 'auto', 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level3.netset', 'abuse', 30, 12, '', 'per-source', 'attacks in last 30d'),
 ('firehol-level4',   'ip', 'auto', 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_level4.netset', 'abuse', 20, 24, '', 'per-source', 'broad, more false positives'),
 ('firehol-abusers-30d','ip','auto', 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_abusers_30d.netset', 'abuse', 30, 24, '', 'per-source', ''),
 ('firehol-webclient','ip', 'auto', 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_webclient.netset', 'abuse', 40, 24, '', 'per-source', ''),
 ('blocklist-de',     'ip', 'auto', 'https://lists.blocklist.de/lists/all.txt', 'abuse', 40, 12, '', 'free use', 'fail2ban reports'),
 ('cins-army',        'ip', 'auto', 'https://cinsscore.com/list/ci-badguys.txt', 'abuse', 40, 12, '', 'free use', ''),
 ('ipsum-3',          'ip', 'ipsum','https://raw.githubusercontent.com/stamparm/ipsum/master/ipsum.txt', 'abuse', 40, 12, '3', 'Unlicense', 'IPs on >= 3 blocklists'),
 ('nginx-bad-ips',    'ip', 'auto', 'https://raw.githubusercontent.com/mitchellkrogza/nginx-ultimate-bad-bot-blocker/master/_generator_lists/bad-ip-addresses.list', 'abuse', 30, 24, '', 'MIT', ''),
 -- anonymisers
 ('tor-exits-dan',    'ip', 'auto', 'https://www.dan.me.uk/torlist/?exit', 'tor', 30, 6, '', '', 'rate limited: max 1 fetch / 30 min'),
 ('proxies-thespeedx-http',  'ip', 'auto', 'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/http.txt', 'proxy', 40, 6, '', 'MIT', 'open proxies'),
 ('proxies-thespeedx-socks4','ip', 'auto', 'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks4.txt', 'proxy', 40, 6, '', 'MIT', ''),
 ('proxies-thespeedx-socks5','ip', 'auto', 'https://raw.githubusercontent.com/TheSpeedX/PROXY-List/master/socks5.txt', 'proxy', 40, 6, '', 'MIT', ''),
 ('proxies-monosans',        'ip', 'auto', 'https://raw.githubusercontent.com/monosans/proxy-list/main/proxies/all.txt', 'proxy', 40, 6, '', 'MIT', ''),
 ('firehol-proxies',  'ip', 'auto', 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_proxies.netset', 'proxy', 40, 24, '', 'per-source', '~40 MB, millions of entries'),
 ('x4b-vpn-v4',       'ip', 'auto', 'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/vpn/ipv4.txt', 'vpn', 25, 24, '', 'MIT', ''),
 -- hosting / cloud
 ('x4b-datacenter-v4','ip', 'auto', 'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv4.txt', 'datacenter', 25, 24, '', 'MIT', ''),
 ('x4b-datacenter-v6','ip', 'auto', 'https://raw.githubusercontent.com/X4BNet/lists_vpn/main/output/datacenter/ipv6.txt', 'datacenter', 25, 24, '', 'MIT', ''),
 ('jhassine-datacenters','ip','auto','https://raw.githubusercontent.com/jhassine/server-ip-addresses/master/data/datacenters.txt', 'datacenter', 25, 24, '', 'MIT', ''),
 ('lordalfred-cloud', 'ip', 'auto', 'https://raw.githubusercontent.com/lord-alfred/ipranges/main/all/ipv4_merged.txt', 'datacenter', 25, 24, '', 'MIT', 'merged cloud provider ranges'),
 ('oracle-cloud',     'ip', 'auto', 'https://docs.oracle.com/en-us/iaas/tools/public_ip_ranges.json', 'datacenter', 25, 24, '', '', ''),
 ('fastly',           'ip', 'auto', 'https://api.fastly.com/public-ip-list', 'datacenter', 10, 168, '', '', 'CDN (also iCloud Private Relay egress)'),
 -- IP -> ASN
 ('iptoasn-v4',       'asn_db', 'ip2asn', 'https://iptoasn.com/data/ip2asn-v4.tsv.gz', '', 0, 168, '', 'PDDL', ''),
 ('iptoasn-v6',       'asn_db', 'ip2asn', 'https://iptoasn.com/data/ip2asn-v6.tsv.gz', '', 0, 168, '', 'PDDL', ''),
 ('bad-asn-list',     'asn_list', 'asn-csv', 'https://raw.githubusercontent.com/brianhama/bad-asn-list/master/bad-asn-list.csv', 'datacenter', 25, 168, '', 'MIT', 'hosting/VPN ASNs'),
 -- bot catalogues
 ('arcjet-bots',      'bots', 'arcjet', 'https://raw.githubusercontent.com/arcjet/well-known-bots/main/well-known-bots.json', '', 0, 24, '', 'MIT', 'also creates bot_ip verification feeds'),
 ('matomo-bots',      'bots', 'matomo', 'https://raw.githubusercontent.com/matomo-org/device-detector/master/regexes/bots.yml', '', 0, 168, '', 'LGPL-3.0', ''),
 ('ai-robots',        'bots', 'ai-robots', 'https://raw.githubusercontent.com/ai-robots-txt/ai.robots.txt/main/robots.json', 'ai', 0, 24, '', 'MIT', ''),
 ('crawler-user-agents','bots','crawler-user-agents', 'https://raw.githubusercontent.com/monperrus/crawler-user-agents/master/crawler-user-agents.json', 'crawler', 0, 168, '', 'MIT', ''),
 ('nginx-bad-bots',   'bots', 'regex-lines', 'https://raw.githubusercontent.com/mitchellkrogza/nginx-ultimate-bad-bot-blocker/master/_generator_lists/bad-user-agents.list', 'bad-bot', 0, 168, '', 'MIT', ''),
 -- fingerprints
 ('foxio-ja4-mapping','fingerprints', 'foxio-ja4', 'https://raw.githubusercontent.com/FoxIO-LLC/ja4/main/ja4plus-mapping.csv', '', 0, 168, '', 'BSD-3 (JA4)', ''),
 ('curl-impersonate-signatures','fingerprints','curl-impersonate', 'https://api.github.com/repos/lexiforest/curl-impersonate/contents/tests/signatures', '', 0, 168, '', 'MIT', 'real-browser captures (TLS + HTTP/2)');

-- Search engines that publish crawler IPs (arcjet adds dozens more).
INSERT INTO feeds (name, kind, format, url, refresh_hours, note) VALUES
 ('ips-googlebot',    'bot_ip', 'auto', 'https://developers.google.com/static/crawling/ipranges/common-crawlers.json', 24, ''),
 ('ips-bingbot',      'bot_ip', 'auto', 'https://www.bing.com/toolbox/bingbot.json', 24, ''),
 ('ips-applebot',     'bot_ip', 'auto', 'https://search.developer.apple.com/applebot.json', 24, ''),
 ('ips-duckduckbot',  'bot_ip', 'auto', 'https://duckduckgo.com/duckduckbot.json', 24, '');
UPDATE bots SET verify_feeds = 'ips-googlebot'   WHERE feed = 'manual' AND ext_id = 'googlebot';
UPDATE bots SET verify_feeds = 'ips-bingbot'     WHERE feed = 'manual' AND ext_id = 'bingbot';
UPDATE bots SET verify_feeds = 'ips-applebot'    WHERE feed = 'manual' AND ext_id = 'applebot';
UPDATE bots SET verify_feeds = 'ips-duckduckbot' WHERE feed = 'manual' AND ext_id = 'duckduckbot';

-- ---------------------------------------------------------------- ASN org names
INSERT INTO asn_name_rules (pattern, category, score, note) VALUES
 ('\b(hosting|hoster|webhost)\b', 'datacenter', 20, ''),
 ('\b(vps|vds|dedicated server|dedi)\b', 'datacenter', 20, ''),
 ('\b(data ?cent(er|re)|datacent(er|re)|colo(cation)?)\b', 'datacenter', 20, ''),
 ('\b(cloud|server|servers)\b', 'datacenter', 15, 'broad'),
 ('\b(vpn|proxy|proxies)\b', 'vpn', 25, '');

-- ---------------------------------------------------------------- bot policy
INSERT INTO bot_policy (category, action, note) VALUES
 -- arcjet
 ('search-engine',  'allow_verified', ''),
 ('ai',             'deny', 'AI crawlers / scrapers'),
 ('ai-agent',       'deny', 'AI agents browsing on behalf of users'),
 ('optimizer',      'deny', 'SEO tools'),
 ('botnet',         'deny', ''),
 ('preview',        'allow', 'link previews (Slack, Discord, X, LinkedIn...)'),
 ('social',         'allow', ''),
 ('feedfetcher',    'allow', 'RSS readers'),
 ('webhook',        'allow', ''),
 ('monitor',        'score', 'uptime monitors: switch to allow if you use one'),
 ('archive',        'score', ''),
 ('academic',       'score', ''),
 ('advertising',    'score', ''),
 ('programmatic',   'score', ''),
 ('tool',           'score', ''),
 ('unknown',        'score', ''),
 -- matomo
 ('search-bot',          'allow_verified', ''),
 ('crawler',             'score', ''),
 ('site-monitor',        'score', ''),
 ('service-agent',       'score', ''),
 ('security-checker',    'deny', 'vulnerability scanners'),
 ('security-search-bot', 'deny', ''),
 ('ai-data-scraper',     'deny', ''),
 ('ai-assistant',        'deny', ''),
 ('ai-search-crawler',   'deny', ''),
 ('feed-fetcher',        'allow', ''),
 ('feed-reader',         'allow', ''),
 ('feed-parser',         'allow', ''),
 ('social-media-agent',  'allow', ''),
 ('read-it-later-service','allow', ''),
 ('validator',           'score', ''),
 ('service-bot',         'score', ''),
 ('benchmark',           'score', ''),
 ('network-monitor',     'score', ''),
 ('search-tools',        'score', ''),
 -- other feeds
 ('bad-bot',             'deny', 'nginx-ultimate-bad-bot-blocker'),
 ('scanner',             'deny', '');

-- ---------------------------------------------------------------- canaries
INSERT INTO ua_canaries (ua, note) VALUES
 ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36', 'Chrome Windows'),
 ('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36', 'Chrome macOS'),
 ('Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36', 'Chrome Linux'),
 ('Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Mobile Safari/537.36', 'Chrome Android'),
 ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 Edg/158.0.0.0', 'Edge'),
 ('Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36 OPR/120.0.0.0', 'Opera'),
 ('Mozilla/5.0 (Linux; Android 14; SM-S918B) AppleWebKit/537.36 (KHTML, like Gecko) SamsungBrowser/28.0 Chrome/130.0.0.0 Mobile Safari/537.36', 'Samsung'),
 ('Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:150.0) Gecko/20100101 Firefox/150.0', 'Firefox Windows'),
 ('Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:150.0) Gecko/20100101 Firefox/150.0', 'Firefox macOS'),
 ('Mozilla/5.0 (X11; Linux x86_64; rv:150.0) Gecko/20100101 Firefox/150.0', 'Firefox Linux'),
 ('Mozilla/5.0 (Android 14; Mobile; rv:150.0) Gecko/150.0 Firefox/150.0', 'Firefox Android'),
 ('Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Safari/605.1.15', 'Safari macOS'),
 ('Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1', 'Safari iOS'),
 ('Mozilla/5.0 (iPad; CPU OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.0 Mobile/15E148 Safari/604.1', 'Safari iPad'),
 ('Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/158.0.0.0 Mobile/15E148 Safari/604.1', 'Chrome iOS'),
 ('Mozilla/5.0 (iPhone; CPU iPhone OS 18_6 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) FxiOS/150.0 Mobile/15E148 Safari/605.1.15', 'Firefox iOS'),
 ('Mozilla/5.0 (X11; CrOS x86_64 14541.0.0) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36', 'ChromeOS');

-- ---------------------------------------------------------------- traps
-- Remove entries your site legitimately serves (e.g. WordPress paths).
INSERT INTO trap_paths (prefix, note) VALUES
 ('/wp-login.php',''), ('/wp-admin',''), ('/xmlrpc.php',''), ('/wp-content/plugins/',''), ('/wp-includes/',''),
 ('/wp-config',''), ('/wordpress/',''), ('/wp/wp-admin',''),
 ('/.env',''), ('/.git/',''), ('/.git/config',''), ('/.svn/',''), ('/.hg/',''), ('/.ds_store',''),
 ('/.aws/',''), ('/.ssh/',''), ('/.vscode/',''), ('/.idea/',''), ('/.htpasswd',''), ('/.htaccess',''),
 ('/.npmrc',''), ('/.dockerenv',''), ('/.bash_history',''), ('/.docker/',''), ('/.kube/',''),
 ('/phpmyadmin',''), ('/pma/',''), ('/myadmin',''), ('/phpinfo',''), ('/info.php',''), ('/test.php',''),
 ('/admin.php',''), ('/config.php',''), ('/configuration.php',''), ('/setup.php',''), ('/install.php',''),
 ('/shell.php',''), ('/cmd.php',''), ('/eval-stdin.php',''), ('/vendor/phpunit',''), ('/phpunit',''),
 ('/cgi-bin/',''), ('/boaform/',''), ('/hnap1',''), ('/goform/',''), ('/setup.cgi',''), ('/gponform',''),
 ('/server-status',''), ('/server-info',''), ('/actuator',''), ('/jolokia',''), ('/console/',''),
 ('/manager/html',''), ('/solr/',''), ('/api/jsonws',''), ('/telescope/',''), ('/_ignition/',''),
 ('/debug/default/view',''), ('/owa/',''), ('/autodiscover/',''), ('/ecp/',''), ('/remote/login',''),
 ('/sftp-config.json',''), ('/backup.zip',''), ('/backup.sql',''), ('/dump.sql',''), ('/db.sql',''),
 ('/database.sql',''), ('/site.zip',''), ('/www.zip',''), ('/web.config',''), ('/config.json',''),
 ('/config.yml',''), ('/docker-compose.yml',''), ('/.circleci/',''), ('/.travis.yml',''),
 ('/composer.json',''), ('/composer.lock',''), ('/package-lock.json',''),
 ('/elmah.axd',''), ('/trace.axd',''), ('/druid/',''), ('/nacos/',''), ('/geoserver/',''),
 ('/cf_scripts/',''), ('/invoker/',''), ('/jmx-console',''), ('/web-console',''), ('/axis2/',''),
 ('/hudson',''), ('/jenkins/',''), ('/.well-known/security.txt.bak',''),
 ('/administrator/',''), ('/user/register',''), ('/magento/',''), ('/admin/config.php',''),
 ('/vpn/',''), ('/global-protect/',''), ('/dana-na/',''), ('/sslvpn',''), ('/+cscoe+/','');
