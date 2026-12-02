package store

import (
	"context"
	"time"

	_ "modernc.org/sqlite"
)

// AddIPRule inserts or refreshes a rule (e.g. a trap or penalty ban).
func (s *Store) AddIPRule(ctx context.Context, cidr, action, source, note string, ttl time.Duration) error {
	var exp any
	if ttl > 0 {
		exp = time.Now().Add(ttl).UTC().Format(time.RFC3339)
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO ip_rules (cidr, action, note, expires, source) VALUES (?,?,?,?,?)
		ON CONFLICT (cidr) DO UPDATE SET action = excluded.action, note = excluded.note,
			expires = excluded.expires, source = excluded.source
		WHERE ip_rules.source <> 'manual'`, cidr, action, note, exp, source)
	return err
}

// PruneIPRules deletes expired rules.
func (s *Store) PruneIPRules(ctx context.Context) (int64, error) {
	res, err := s.DB.ExecContext(ctx, "DELETE FROM ip_rules WHERE expires IS NOT NULL AND expires <> '' AND expires < ?",
		time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PruneObserved forgets unlisted tuples not seen for 30 days that never
// passed a challenge (the table is fed by arbitrary clients).
func (s *Store) PruneObserved(ctx context.Context) (int64, error) {
	cut := time.Now().Add(-30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	res, err := s.DB.ExecContext(ctx, "DELETE FROM observed WHERE last_seen < ? AND passes = 0", cut)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
