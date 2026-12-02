-- 017: header order vs recorded real browsers (HTTP/2, Chromium/Gecko).
INSERT INTO weights (code, weight, note) VALUES
 ('hdr-order-mismatch', 40, 'relative header order matches no recorded real browser of the claimed engine');
