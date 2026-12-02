-- 011: salesforce/ja3 list (archived; 2 hashes beyond trisul), Feodo
-- Tracker's historical C2 list as a weak signal, JA3 re-classification.
--
-- Not added, on purpose:
--  * sslbl sslipblacklist(.csv/_aggressive): deprecated by abuse.ch on 2025-01-03, now empty.
--  * sslbl sslblacklist.csv: SHA1 of malicious *server* certificates; clients
--    connecting to us present no certificate, so it cannot match.

INSERT INTO feeds (name, kind, format, url, category, score, refresh_hours, license, note) VALUES
 ('salesforce-ja3', 'fingerprints', 'salesforce-ja3',
  'https://raw.githubusercontent.com/salesforce/ja3/master/lists/osx-nix-ja3.csv', '', 0, 8760,
  'BSD-3-Clause (salesforce)', 'archived repo; macOS/Linux app JA3s'),
 ('feodo-aggressive', 'ip', 'auto',
  'https://feodotracker.abuse.ch/downloads/ipblocklist_aggressive.txt', 'malware-history', 10, 168,
  'CC0 (abuse.ch)', 'all historical botnet C2s, offline; many were infected home PCs (QakBot), so weak signal only');

-- Ambiguous JA3 labels ("used by many programs", system TLS stacks) are now
-- "unknown" instead of "tool": re-import.
UPDATE feeds SET last_success = NULL, etag = '', last_modified = '' WHERE name IN ('trisul-ja3', 'sslbl-ja3');
