-- 029: the stable JA4 now also ignores session_ticket (0x0023). Firefox
-- sends it on fresh connections and drops it when resuming (verified on
-- Firefox 159), so returning Firefox users got a different stable JA4 and
-- were challenged again. Every stored stable value changes:
--   * fingerprint feeds re-import with the new rule (recordings ship remapped);
--   * learned/recorded allowlist rows, observed tuples and learned version
--     ranges are reset (relearned from traffic; seeds come back on reload).
-- Manual allowlist rows are kept: re-add any whose stable JA4 changed.
UPDATE feeds SET etag = '', last_modified = '', last_success = NULL WHERE kind = 'fingerprints';
DELETE FROM allowlist WHERE source IN ('learned', 'recorded');
DELETE FROM observed;
DELETE FROM observed_passes;
DELETE FROM ja4_ua_versions;
