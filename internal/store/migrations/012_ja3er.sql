-- 012: JA3er crowd database (ja3er.com is offline). Only Common Crawl
-- copies of getAllUasJson survive, truncated at 1 MiB (UAs sorted "" .. "Go-http-client");
-- the parser keeps the decodable prefix. getAllHashesJson (complete
-- 2021-09-09 capture) has no labels and is not imported. Frozen snapshot.
INSERT INTO feeds (name, kind, format, url, refresh_hours, license, note) VALUES
 ('ja3er-archive-2022-01', 'fingerprints', 'ja3er-uas',
  'https://web.archive.org/web/20220123045913if_/https://ja3er.com/getAllUasJson', 876000,
  'ja3er.com crowd data (archived)', 'truncated snapshot; JA3s dominated by tool/crawler UAs only');
