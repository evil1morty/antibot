-- 024: review fixes, part 2.

-- Link-preview / social bots were admitted on their User-Agent alone, so
-- "python-requests facebookexternalhit/1.1" got in. Where the operator's
-- network is known, verify it (ASN or reverse DNS): a mismatch is a fake.
-- Matched by substring of the lower-cased bot name or ext_id, so it applies
-- to every catalogue and survives feed refreshes.
CREATE TABLE bot_verify (
    pattern TEXT PRIMARY KEY,           -- lower-case substring of name/ext_id
    asns    TEXT NOT NULL DEFAULT '',   -- comma-separated ASNs
    dns     TEXT NOT NULL DEFAULT '',   -- comma-separated reverse-DNS suffixes
    note    TEXT NOT NULL DEFAULT ''
);
INSERT INTO bot_verify (pattern, asns, dns, note) VALUES
 ('facebook',   '32934', '', 'Meta crawlers (facebookexternalhit, catalog)'),
 ('meta-',      '32934', '', 'meta-externalagent/-fetcher/-hit'),
 ('whatsapp',   '32934', '', ''),
 ('twitter',    '13414,35995', '', 'X / Twitterbot'),
 ('linkedin',   '14413,8075', '', 'LinkedInBot (LinkedIn, Microsoft)'),
 ('skype',      '8075', '', ''),
 ('telegram',   '62041,62014,59930,44907,211157', '', ''),
 ('pinterest',  '', 'pinterest.com', ''),
 ('google-',    '15169', '', 'Google preview/favicon/snippet fetchers'),
 ('feedfetcher-google', '15169', '', '');

-- Bots that can't be verified (Slack, Discord, feed readers...) share one
-- global budget, so a spoofed name can't be used to scrape in bulk.
INSERT OR IGNORE INTO settings (key, value, note) VALUES
 ('unverified_bot_rpm', '60', 'requests/minute shared by ALL unverifiable "allow" bots (link previews, feed readers); 0 = never admit them without the normal checks');

INSERT OR IGNORE INTO weights (code, weight, note) VALUES
 ('path-dot-segment', 100, '"." or ".." path segments: browsers never send them');
