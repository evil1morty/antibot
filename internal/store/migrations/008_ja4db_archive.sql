-- 008: last complete free ja4db.com export (archived 2025-12-03, while the
-- endpoint was free and public). The old database is being retired by
-- FoxIO and has known corrupted rows (FoxIO-LLC/ja4#286): invalid JA4s are
-- dropped, only verified rows produce decisive labels. Frozen: never refreshed.
INSERT INTO feeds (name, kind, format, url, category, score, refresh_hours, enabled, license, note) VALUES
 ('ja4db-archive-2025-12', 'fingerprints', 'ja4db',
  'https://web.archive.org/web/20251203141851if_/https://ja4db.com/api/download/',
  '', 0, 876000, 1, 'FoxIO ja4db (free export at capture time)',
  'frozen snapshot, 182 MB; see FoxIO-LLC/ja4#286');
