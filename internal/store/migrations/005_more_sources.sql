-- 005: more sources (research pass), header rules, suspicious UAs,
-- behaviour bans (bursts of 4xx from the backend).

-- ua_rules gains kind 'suspicious' (adds ua-suspicious, does not decide).
CREATE TABLE ua_rules_new (
    id      INTEGER PRIMARY KEY,
    kind    TEXT NOT NULL CHECK (kind IN ('deny','automation','crawler','suspicious')),
    match   TEXT NOT NULL CHECK (match IN ('contains','regex')),
    pattern TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    note    TEXT NOT NULL DEFAULT '',
    source  TEXT NOT NULL DEFAULT 'manual',
    UNIQUE (kind, match, pattern)
);
INSERT INTO ua_rules_new (id, kind, match, pattern, enabled, note) SELECT id, kind, match, pattern, enabled, note FROM ua_rules;
DROP TABLE ua_rules;
ALTER TABLE ua_rules_new RENAME TO ua_rules;

INSERT INTO ua_rules (kind, match, pattern, note, source) VALUES
 ('automation', 'contains', 'Lightpanda',   'headless browser', 'anubis'),
 ('automation', 'contains', 'hyperbrowser', 'headless browser service', 'anubis'),
 ('automation', 'contains', 'Electron/',    'scripted desktop shells', 'manual'),
 ('suspicious', 'regex', 'MSIE [0-9]|Trident/|Presto/', 'dead engines in 2026', 'anubis'),
 ('suspicious', 'regex', 'Windows (95|98|CE|NT 4\.0|NT 5\.)', 'ancient Windows', 'anubis'),
 ('suspicious', 'contains', 'Windows NT 11.0', 'does not exist', 'anubis'),
 ('suspicious', 'regex', 'Chrome/([1-9][0-9]|1[0-2][0-9])\.', 'Chrome older than 130', 'manual'),
 ('suspicious', 'regex', 'Firefox/([1-9][0-9]|1[0-1][0-9])\.', 'Firefox older than 120', 'manual'),
 ('crawler', 'regex', '[bB]ot/[0-9]|compatible[;)]|\+https?://', 'go-away generic robot UA', 'go-away');

-- Request header rules. match: present | absent | contains | regex (RE2, case-insensitive).
-- code is a weights.code; the weight decides the impact.
CREATE TABLE header_rules (
    id      INTEGER PRIMARY KEY,
    header  TEXT NOT NULL,
    match   TEXT NOT NULL CHECK (match IN ('present','absent','contains','regex')),
    pattern TEXT NOT NULL DEFAULT '',
    code    TEXT NOT NULL,
    enabled INTEGER NOT NULL DEFAULT 1,
    note    TEXT NOT NULL DEFAULT ''
);
INSERT INTO header_rules (header, match, pattern, code, note) VALUES
 ('CF-Worker',        'present',  '',                 'hdr-cf-worker',  'request relayed by a Cloudflare Worker (anubis)'),
 ('Sec-Ch-Ua',        'regex',    'lightpanda|headless|hyperbrowser', 'hdr-headless', 'headless brand in client hints'),
 ('Via',              'present',  '',                 'hdr-proxy',      'client came through a proxy'),
 ('X-Forwarded-For',  'present',  '',                 'hdr-proxy',      'client-sent forwarding header'),
 ('Forwarded',        'present',  '',                 'hdr-proxy',      ''),
 ('X-Requested-With', 'regex',    '^(?:com\.|org\.)', 'hdr-webview-app','Android WebView app package (informational)'),
 ('Connection',       'regex',    '^close$',          'hdr-conn-close', 'browsers keep connections alive'),
 ('Accept',           'regex',    '^\*/\*$',          'hdr-accept-any', 'navigation with bare */* (tools)');

INSERT INTO weights (code, weight, note) VALUES
 ('ua-suspicious',   20, 'outdated / impossible browser'),
 ('hdr-cf-worker',   15, ''),
 ('hdr-headless',   100, ''),
 ('hdr-proxy',       10, ''),
 ('hdr-webview-app',  0, 'informational'),
 ('hdr-conn-close',  10, ''),
 ('hdr-accept-any',  10, 'also sent by fetch(); low on purpose'),
 ('js-automation-globals', 100, 'selenium/playwright/phantom globals'),
 ('js-webdriver-tampered',  60, 'navigator.webdriver redefined (stealth plugin)'),
 ('js-iframe-mismatch',     80, 'iframe navigator differs from top window'),
 ('js-default-screen',      20, '800x600 / headless default screen');

INSERT INTO settings (key, value, note) VALUES
 ('bad_status_codes',          '400,401,403,404,405,429,444', 'backend responses that count as probing'),
 ('bad_status_max',            '10',  'ban after this many within the window (0 = off)'),
 ('bad_status_window_seconds', '60',  ''),
 ('behavior_ban_minutes',      '60',  '');

-- ---------------------------------------------------------------- feeds (research pass)
INSERT INTO feeds (name, kind, format, url, category, score, refresh_hours, enabled, param, license, note) VALUES
 ('pqcrypta-ja4', 'fingerprints', 'pqcrypta', 'https://pqcrypta.com/ja4/api.php?q=&class=all&tier=all&sort=default', '', 0, 24, 1, '', 'CC BY 4.0 (pqcrypta.com)', '~74 MB JSON; inferred labels stored as unknown'),
 ('spamhaus-asndrop', 'asn_list', 'asn-json', 'https://www.spamhaus.org/drop/asndrop.json', 'drop', 90, 24, 1, '', 'Spamhaus DROP terms', 'criminal ASNs'),
 ('firehol-webserver', 'ip', 'auto', 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/firehol_webserver.netset', 'scanner', 80, 12, 1, '', 'per-source', 'attacks on web servers'),
 ('blocklist-de-apache', 'ip', 'auto', 'https://lists.blocklist.de/lists/apache.txt', 'scanner', 60, 12, 1, '', 'free use', ''),
 ('blocklist-de-bots', 'ip', 'auto', 'https://lists.blocklist.de/lists/bots.txt', 'abuse', 60, 12, 1, '', 'free use', ''),
 ('stopforumspam-7d', 'ip', 'auto', 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/stopforumspam_7d.ipset', 'abuse', 45, 24, 1, '', 'via FireHOL', ''),
 ('cleantalk-7d', 'ip', 'auto', 'https://raw.githubusercontent.com/firehol/blocklist-ipsets/master/cleantalk_7d.ipset', 'abuse', 40, 24, 1, '', 'via FireHOL', ''),
 ('threatfox-ips', 'ip', 'auto', 'https://raw.githubusercontent.com/elliotwutingfeng/ThreatFox-IOC-IPs/main/ips.txt', 'malware', 55, 24, 1, '', 'CC0 (abuse.ch)', ''),
 ('hagezi-tif-ips', 'ip', 'auto', 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/ips/tif.txt', 'malware', 55, 24, 1, '', 'GPL-3.0', ''),
 ('binarydefense', 'ip', 'auto', 'https://www.binarydefense.com/banlist.txt', 'abuse', 55, 24, 1, '', 'free use', ''),
 ('greensnow', 'ip', 'auto', 'https://blocklist.greensnow.co/greensnow.txt', 'scanner', 55, 12, 1, '', 'free use', ''),
 ('linode', 'ip', 'auto', 'https://geoip.linode.com/', 'datacenter', 25, 168, 1, '', '', 'geofeed'),
 ('vultr', 'ip', 'auto', 'https://geofeed.constant.com/?json', 'datacenter', 25, 168, 1, '', '', 'geofeed'),
 ('azure', 'ip', 'auto', 'https://raw.githubusercontent.com/femueller/cloud-ip-ranges/refs/heads/master/microsoft-azure-ip-ranges.json', 'datacenter', 25, 168, 1, '', 'MIT mirror', ''),
 ('protonvpn-exits', 'ip', 'auto', 'https://raw.githubusercontent.com/scriptzteam/ProtonVPN-VPN-IPs/main/exit_ips.txt', 'vpn', 25, 24, 1, '', '', ''),
 ('is-vpn', 'ip', 'auto', 'https://raw.githubusercontent.com/josephrocca/is-vpn/main/vpn-or-datacenter-ipv4-ranges.txt', 'vpn', 25, 168, 1, '', 'MIT', ''),
 ('proxies-proxifly', 'ip', 'auto', 'https://raw.githubusercontent.com/proxifly/free-proxy-list/main/proxies/all/data.txt', 'proxy', 50, 6, 1, '', 'MIT', ''),
 ('icloud-private-relay', 'ip', 'auto', 'https://mask-api.icloud.com/egress-ip-ranges.csv', 'relay', -50, 168, 1, '', 'Apple', 'real Safari users: offsets the datacenter score'),
 ('abuseipdb-mirror', 'ip', 'auto', 'https://raw.githubusercontent.com/borestad/blocklist-abuseipdb/main/abuseipdb-s100-30d.ipv4', 'abuse', 60, 24, 0, '', 'redistribution unverified', 'enable at your own discretion'),
 ('crs-scanners', 'bots', 'literal-lines', 'https://raw.githubusercontent.com/coreruleset/coreruleset/v4.10.0/rules/scanners-user-agents.data', 'scanner', 0, 168, 1, '', 'Apache-2.0 (OWASP CRS)', 'vulnerability scanner UAs'),
 ('crowdsec-bad-ua', 'bots', 'literal-lines', 'https://raw.githubusercontent.com/crowdsecurity/sec-lists/master/web/bad_user_agents.txt', 'bad-bot', 0, 168, 1, '', 'MIT', '');
