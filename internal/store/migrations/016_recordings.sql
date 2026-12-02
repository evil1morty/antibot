-- 016: our own recordings (tools/recorder): real browsers driven against a
-- capture server (Chrome for Testing 113+, every Firefox major 78+) and the
-- impersonation libraries (curl_cffi, rnet, tls-client) plus plain clients.
-- Real-browser tuples seed the allowlist (source 'recorded'); impersonator
-- tuples that no real browser sends become known tools.
ALTER TABLE known_fingerprints ADD COLUMN header_order TEXT NOT NULL DEFAULT '';

INSERT INTO weights (code, weight, note) VALUES
 ('tuple-known-tool', 80, 'exact JA4 + HTTP/2 of an impersonation library that no recorded real browser sends');

INSERT INTO feeds (name, kind, format, url, refresh_hours, license, note) VALUES
 ('recorded', 'fingerprints', 'recordings', 'file://seeds/recordings.jsonl', 24, 'own data',
  'produced by tools/recorder; re-run it on Linux after browser releases');
