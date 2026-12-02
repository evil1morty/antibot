-- 009: JA3 fingerprints (tools/malware keep a fixed extension order, so an
-- exact JA3 still identifies them; Chrome's JA3 changes per connection).
ALTER TABLE known_fingerprints ADD COLUMN ja3 TEXT NOT NULL DEFAULT '';
CREATE INDEX known_fp_ja3 ON known_fingerprints (ja3);

INSERT INTO weights (code, weight, note) VALUES
 ('ja4-known-malware', 100, 'JA4 of known malware / C2'),
 ('ja3-known-malware', 100, 'JA3 of known malware (abuse.ch SSLBL)'),
 ('ja3-known-tool',     40, 'JA3 of a known non-browser application');

INSERT INTO feeds (name, kind, format, url, refresh_hours, license, note) VALUES
 ('sslbl-ja3',   'fingerprints', 'sslbl-ja3', 'https://sslbl.abuse.ch/blacklist/ja3_fingerprints.csv', 168, 'CC0 (abuse.ch)', 'malware JA3'),
 ('trisul-ja3',  'fingerprints', 'trisul-ja3', 'https://raw.githubusercontent.com/trisulnsm/trisul-scripts/master/lua/frontend_scripts/reassembly/ja3/prints/ja3fingerprint.json', 720, 'unstated (public repo)', 'application JA3 catalogue (found via tjnull/leetha)');
