-- 013: UA rotation detection and learned JA4 -> browser-version ranges.

-- Which browser versions each (stable) JA4 has been seen with, learned from
-- clients that passed the JS challenge with clean signals.
CREATE TABLE ja4_ua_versions (
    ja4       TEXT NOT NULL,
    browser   TEXT NOT NULL,          -- chrome | edge | firefox | safari | opera | samsung ...
    family    TEXT NOT NULL,
    min_major INTEGER NOT NULL,
    max_major INTEGER NOT NULL,
    passes    INTEGER NOT NULL DEFAULT 0,
    updated   TEXT NOT NULL,
    PRIMARY KEY (ja4, browser)
);

INSERT INTO settings (key, value, note) VALUES
 ('ua_rotation_window_seconds', '600', 'window for counting User-Agents per client stack'),
 ('ua_rotation_max',            '4',   'distinct UAs per (IP, JA4, HTTP/2, JA4T) in the window before ua-rotation (0 = off)'),
 ('version_check_min_passes',   '10',  'learned observations needed before a JA4 version range is enforced (feed seeds only widen ranges)'),
 ('version_check_tolerance',    '10',  'how many major versions below the known minimum are still accepted');

INSERT INTO weights (code, weight, note) VALUES
 ('ua-rotation',         60, 'same client stack, many User-Agents in a short window'),
 ('ua-rotation-family',  80, 'same client stack claimed two different browser engines'),
 ('ua-version-mismatch', 50, 'UA version far below anything seen with this JA4 (Chromium/Gecko only)');

-- Partial curl-impersonate profiles produced t00 JA4s before inference: re-import.
UPDATE feeds SET last_success = NULL, etag = '', last_modified = '' WHERE name = 'curl-impersonate-signatures';
