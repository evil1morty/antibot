-- 040: learned GPU pixel hashes (internal/gpu). Clean challenge passes
-- record (pixel hash, GPU vendor, OS) per network prefix; once a hash is
-- established by gpu_min_sources networks, a different vendor or OS claimed
-- with it is a lie about one of them.
CREATE TABLE gpu_hashes (
    hash       TEXT NOT NULL,
    vendor     TEXT NOT NULL,
    os         TEXT NOT NULL,
    sources    INTEGER NOT NULL DEFAULT 0, -- distinct network prefixes
    passes     INTEGER NOT NULL DEFAULT 0,
    first_seen TEXT NOT NULL,
    last_seen  TEXT NOT NULL,
    PRIMARY KEY (hash, vendor, os)
);
CREATE TABLE gpu_sources (
    hash   TEXT NOT NULL,
    vendor TEXT NOT NULL,
    os     TEXT NOT NULL,
    prefix TEXT NOT NULL,
    seen   TEXT NOT NULL,
    PRIMARY KEY (hash, vendor, os, prefix)
);
INSERT OR IGNORE INTO settings (key, value, note) VALUES
 ('gpu_min_sources', '5', 'networks that must agree before a learned pixel hash is used as evidence');
INSERT OR IGNORE INTO weights (code, weight, note) VALUES
 ('js-gl-hash-vendor-mismatch', 60, 'pixel hash established for another GPU vendor than the renderer string names'),
 ('js-gl-hash-os-mismatch',     40, 'pixel hash established on another operating system than the UA claims');
