-- 027: connection-level limits, applied before the TLS handshake.
INSERT OR IGNORE INTO settings (key, value, note) VALUES
 ('max_conns_per_client', '256', 'open connections per IPv4 address / IPv6 /64 (CGNAT shares an IPv4: keep it generous); 0 = no cap');
