-- 026: per-token probe script in the challenge page (internal/challenge/probe.go).
-- A wrong or missing result means the page's JavaScript did not run.
INSERT OR IGNORE INTO weights (code, weight, note) VALUES
 ('js-probe', 100, 'challenge probe result missing or wrong: the page JS did not run (canned submission)');
