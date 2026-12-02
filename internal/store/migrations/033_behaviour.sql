-- 033: behaviour after the challenge.
--  * honeypot_path: a hidden, nofollow link (challenge page + static HTML)
--    to a path disallowed in robots.txt; following it bans like a trap.
--    Pick a path your site doesn't use.
--  * beacon: static HTML pages carry /.antibot/b.js, which pings back on
--    every page view. More than beacon_miss_max HTML views without a ping
--    means the cookie was copied into an HTTP client: clearance revoked.
--  * pageviews_per_minute_max: faster than anyone reads: clearance revoked.
-- Revocation only means the invisible challenge runs again.
INSERT OR IGNORE INTO settings (key, value, note) VALUES
 ('honeypot_path', '/archive/full-index/', 'hidden trap link target ("" = off); must not be a real page'),
 ('beacon_miss_max', '4', 'HTML page views without a beacon ping before the clearance is revoked (0 = off)'),
 ('pageviews_per_minute_max', '40', 'HTML page views per minute per clearance before it is revoked (0 = off)');
INSERT OR IGNORE INTO weights (code, weight, note) VALUES
 ('honeypot', 100, 'followed the hidden honeypot link');
