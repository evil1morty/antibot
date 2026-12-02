-- 032: escalation (Imperva/DataDome/Anubis-style tiers) and risk-scored
-- clearance (Akamai _abck / Cloudflare __cf_bm style).
INSERT OR IGNORE INTO settings (key, value, note) VALUES
 ('challenge_bits_per', '25', 'request score per extra proof-of-work bit (each doubles the work); 0 = flat difficulty'),
 ('challenge_extra_bits_max', '4', 'cap on extra bits (phones get half)'),
 ('clearance_borderline_minutes', '60', 'clearance lifetime after a pass that raised any signal (clean passes get clearance_hours)');
