-- 036: gray zone. A challenge that fails on soft signals only (none
-- weighing 100) and scores below continue_max_score offers a "Continue"
-- button (a click or Enter, then a short clearance) instead of a dead end.
-- Verified against real browsers: a Linux Chrome claiming Windows scores 170
-- from soft-looking signals, so the ceiling matters.
INSERT OR IGNORE INTO settings (key, value, note) VALUES
 ('continue_max_score', '100', 'soft-only challenge failures scoring below this get a Continue button; 0 = never');
UPDATE weights SET weight = 100 WHERE code = 'js-platform-mismatch' AND weight = 60;
