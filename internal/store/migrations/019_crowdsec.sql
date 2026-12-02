-- 019: CrowdSec bouncer feed (disabled until you run a CrowdSec agent).
--   cscli bouncers add antibot          -> prints an API key
--   export CROWDSEC_LAPI_KEY=<key>       (environment of the antibot process)
--   UPDATE feeds SET enabled = 1 WHERE name = 'crowdsec';
-- Active ban decisions (local scenarios + the community blocklist when the
-- agent is enrolled) become IP reputation. refresh_hours is the minimum (1).
INSERT INTO feeds (name, kind, format, url, category, score, refresh_hours, enabled, param, license, note) VALUES
 ('crowdsec', 'ip', 'crowdsec', 'http://127.0.0.1:8080/v1/decisions/stream?startup=true', 'crowdsec', 80, 1, 0,
  'header:X-Api-Key=env:CROWDSEC_LAPI_KEY', 'CrowdSec (local LAPI)', 'bouncer: active ban decisions');
