-- 018: HTTP/2 GREASE settings (0x?a?a, random per connection in Chrome) are
-- now stripped from Akamai fingerprints. Re-import feeds that carry HTTP/2
-- fingerprints and drop recorded allowlist rows stored with GREASE.
DELETE FROM allowlist WHERE source = 'recorded';
UPDATE feeds SET last_success = NULL, etag = '', last_modified = ''
    WHERE name IN ('recorded', 'curl-impersonate-signatures', 'tls-fingerprint-db-123xiao');
