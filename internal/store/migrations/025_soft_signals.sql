-- 025: soft signals. They describe the network a client shares with others
-- (NAT neighbours rotating User-Agents, a relay or proxy changing the TCP
-- stack), so on their own they may trigger the challenge but never a deny.
ALTER TABLE weights ADD COLUMN soft INTEGER NOT NULL DEFAULT 0;
UPDATE weights SET soft = 1 WHERE code IN ('ua-rotation', 'ua-rotation-family', 'tcp-os-mismatch');
