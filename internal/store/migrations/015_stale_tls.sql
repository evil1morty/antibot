-- 015: UA newer than its TLS stack (old impersonation profile + bumped UA).
INSERT INTO weights (code, weight, note) VALUES
 ('ua-version-stale-tls', 60, 'UA version above its JA4 range while the browser already uses a newer TLS stack for that version');
