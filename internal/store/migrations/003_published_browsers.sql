-- Browser fingerprints we can't record ourselves (Safari), taken from public
-- real-device captures and cross-checked across sources; see the note on each
-- row in seeds/published.jsonl.
INSERT INTO feeds (name, kind, format, url, category, score, refresh_hours, enabled, param, license, note) VALUES
 ('published-browsers', 'fingerprints', 'recordings', 'embed://published.jsonl', '', 0, 24, 1, '', 'own data', 'Safari 17/18/26 from public captures');

INSERT INTO weights (code, weight, note) VALUES
 ('webkit-session-ticket', 40, 'Safari UA with a session_ticket TLS extension (Safari never sends it; impersonators do)');
