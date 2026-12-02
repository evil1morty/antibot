-- 007: AbuseIPDB mirror confirmed usable by the operator; enable it.
UPDATE feeds SET enabled = 1, license = 'AbuseIPDB data via borestad mirror (operator-approved)',
    note = '~100% confidence, last 30 days'
    WHERE name = 'abuseipdb-mirror';
