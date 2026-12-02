-- 006: tuning from real-browser testing.
-- A fast desktop solves the default PoW in < 300 ms, so js-too-fast
-- penalised real users. Off by default.
UPDATE settings SET value = '0', note = 'issue->submit faster than this adds js-too-fast (0 = off; real fast machines solve in <300 ms)'
    WHERE key = 'min_solve_ms' AND value = '300';
UPDATE weights SET weight = 10 WHERE code = 'js-too-fast' AND weight = 40;
