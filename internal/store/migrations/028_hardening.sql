-- 028: browsers send exactly one User-Agent header; we score the first, so
-- a second one is someone testing what we read.
INSERT OR IGNORE INTO weights (code, weight, note) VALUES
 ('hdr-dup-ua', 60, 'more than one User-Agent header');
