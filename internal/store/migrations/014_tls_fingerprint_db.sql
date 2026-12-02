-- 014: 123xiao/tls_fingerprint_db - 1000 tls.peet.ws-style captures from a
-- public fingerprint checker (README: MIT). Scraper authors use such checkers
-- to test impersonation, so UA labels are untrusted: tuples are stored as
-- "unknown" observations (informational, never decisive). JA4s are
-- recomputed from ja4_r (fixes their missing-ALPN bug); visitor IPs are not stored.
INSERT INTO feeds (name, kind, format, url, refresh_hours, param, license, note) VALUES
 ('tls-fingerprint-db-123xiao', 'fingerprints', 'peet-tar',
  'https://codeload.github.com/123xiao/tls_fingerprint_db/tar.gz/refs/heads/main', 168, 'tls_json',
  'MIT (per README)', 'crowd captures; observations only');
