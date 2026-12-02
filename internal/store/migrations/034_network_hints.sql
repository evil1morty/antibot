-- 034: network hints from the wiki review.
--  * mobile carriers: asn_name_rules with category "mobile" mark carrier
--    ASNs; bans on their IPv4 (CGNAT, thousands of phones per IP) are short
--    and never persisted.
--  * rtt-proxy: TLS handshake much slower than the TCP round trip (Linux):
--    a SOCKS/CONNECT proxy in between (residential proxy pools). Soft.
--  * js-tz-utc: browser time zone UTC (servers, Firefox resistFingerprinting).
INSERT OR IGNORE INTO asn_name_rules (pattern, category, score, note) VALUES
 ('\b(mobile|mobil|mobility|wireless|cellular|telkomsel|safaricom|indosat|ooredoo|celcom|maxis|vodafone|jio|airtel|t-mobile|mtn|tele2|hutchison)\b', 'mobile', 0, 'mobile carriers: short, unpersisted bans (CGNAT)');
INSERT OR IGNORE INTO settings (key, value, note) VALUES
 ('mobile_ban_minutes', '15', 'ban length on mobile-carrier IPv4 (CGNAT); never persisted; 0 = treat like any IP');
INSERT OR IGNORE INTO weights (code, weight, note) VALUES
 ('rtt-proxy', 20, 'TLS handshake >80 ms and >3x slower than the TCP RTT: proxy in between (Linux only)'),
 ('js-tz-utc', 10, 'browser time zone is UTC');
UPDATE weights SET soft = 1 WHERE code = 'rtt-proxy';
