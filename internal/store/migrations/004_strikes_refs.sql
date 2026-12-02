CREATE TABLE strikes (
    key  TEXT PRIMARY KEY,
    n    INTEGER NOT NULL,
    last TEXT NOT NULL
);

ALTER TABLE events ADD COLUMN ref TEXT NOT NULL DEFAULT '';
CREATE INDEX events_ref ON events (ref) WHERE ref <> '';

UPDATE settings SET key = 'probe_max', value = '30',
    note = 'distinct paths a client may have refused (check page, block, 429) or answered with bad_status_codes before a behaviour ban (0 = off); attempting the check empties it'
    WHERE key = 'bad_status_max';
UPDATE settings SET key = 'probe_leak_seconds', value = '5', note = 'one path is forgiven every this many seconds'
    WHERE key = 'bad_status_window_seconds';
UPDATE settings SET note = 'backend responses that count toward probe_max' WHERE key = 'bad_status_codes';

INSERT INTO settings (key, value, note) VALUES
 ('ban_escalation', '3', 'each repeat ban of the same client lasts this many times longer (1 = off); never applied to mobile carriers'),
 ('ban_max_hours', '168', 'cap for escalated bans; a dynamic IP may belong to someone else next week'),
 ('strike_memory_days', '30', 'a client with no ban for this long starts over'),
 ('deny_contact', '', 'shown on the block page next to the reference, e.g. an email address or URL ("" = none)'),
 ('alert_webhook', '', 'POST a JSON alert here (Slack, Discord and most chat webhooks) on a challenge-failure or ban spike ("" = off)'),
 ('alert_fail_min', '25', 'challenge failures in 10 minutes, outnumbering passes, before an alert'),
 ('alert_ban_min', '50', 'new bans in 10 minutes before an alert');

INSERT INTO weights (code, weight, note, soft) VALUES
 ('js-mobile-x86', 60, 'iOS or Android UA on an x86 CPU (WebAssembly NaN sign): emulator or desktop', 1),
 ('js-mobile-fine-hover', 20, 'mobile UA with touch, but a hovering fine pointer as the primary input', 1);

UPDATE feeds SET format = 'regex-lines',
    url = 'https://raw.githubusercontent.com/crowdsecurity/sec-lists/master/web/bad_user_agents.regex.txt',
    note = 'word-bounded: plain substrings matched phone models (Titan, Bolt)'
    WHERE name = 'crowdsec-bad-ua';

INSERT INTO feeds (name, kind, format, url, enabled, refresh_hours, category, score, param, license, note, origin) VALUES
 ('crowdsec-tech', 'traps', 'crowdsec-tech', 'https://raw.githubusercontent.com/crowdsecurity/sec-lists/master/web/technology_probing.json',
  1, 168, '', 0, '', 'MIT', 'exact admin-panel and appliance paths (equals entries only)', 'seed');

UPDATE trap_paths SET match = 'segment', note = 'WordPress probes at any depth'
    WHERE feed = 'manual' AND prefix IN ('/wp-login.php', '/xmlrpc.php', '/wp-includes/', '/wp-content/plugins/');
INSERT OR IGNORE INTO trap_paths (prefix, note, match, feed) VALUES
 ('/wp-admin/', 'WordPress probes at any depth', 'segment', 'manual'),
 ('/wp-config.php', 'WordPress probes at any depth', 'segment', 'manual');
