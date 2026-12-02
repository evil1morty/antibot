-- 022: review fixes.
-- Live test: curl_cffi chrome136/chrome124/firefox135 reproduce real
-- Chrome/Firefox TLS + HTTP/2 + header order byte for byte, so an exact
-- allowlist match cannot tell them apart. Default to "every visitor passes
-- the (invisible, ~1 s) JS challenge once per clearance_hours"; set to 1 to
-- admit exact real-browser fingerprints without a challenge.
UPDATE settings SET value = '0',
    note = '1 = exact real-browser fingerprints skip the challenge (perfect impersonators such as curl_cffi then pass too); 0 = everyone solves it once per clearance_hours'
    WHERE key = 'admit_on_fingerprint' AND value = '1';

-- Recordings were reclassified (browser-claiming profiles of unrecorded
-- versions are no longer "tool"): re-import.
UPDATE feeds SET last_success = NULL, etag = '', last_modified = '' WHERE name = 'recorded';
