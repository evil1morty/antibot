package store

import (
	"context"
	"time"
)

type Strike struct {
	Key  string
	N    int
	Last time.Time
}

func (s *Store) SaveStrike(ctx context.Context, key string, n int, at time.Time) error {
	_, err := s.DB.ExecContext(ctx, `INSERT INTO strikes (key, n, last) VALUES (?,?,?)
		ON CONFLICT (key) DO UPDATE SET n = excluded.n, last = excluded.last`, key, n, at.UTC().Format(time.RFC3339))
	return err
}

func (s *Store) LoadStrikes(ctx context.Context, since time.Time) ([]Strike, error) {
	rs, err := s.DB.QueryContext(ctx, "SELECT key, n, last FROM strikes WHERE last >= ?", since.UTC().Format(time.RFC3339))
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []Strike
	for rs.Next() {
		var x Strike
		var last string
		if err := rs.Scan(&x.Key, &x.N, &last); err != nil {
			return nil, err
		}
		x.Last, _ = time.Parse(time.RFC3339, last)
		out = append(out, x)
	}
	return out, rs.Err()
}

func (s *Store) ForgetStrikes(ctx context.Context, keys []string) error {
	for _, k := range keys {
		if _, err := s.DB.ExecContext(ctx, "DELETE FROM strikes WHERE key = ?", k); err != nil {
			return err
		}
	}
	return nil
}

func (s *Store) PruneStrikes(ctx context.Context, before time.Time) (int64, error) {
	res, err := s.DB.ExecContext(ctx, "DELETE FROM strikes WHERE last < ?", before.UTC().Format(time.RFC3339))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

func (s *Store) LiftBans(ctx context.Context, source string) ([]string, error) {
	q := "DELETE FROM ip_rules WHERE action = 'deny' AND source <> 'manual'"
	var args []any
	if source != "" {
		q += " AND source = ?"
		args = append(args, source)
	}
	rs, err := s.DB.QueryContext(ctx, q+" RETURNING cidr", args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []string
	for rs.Next() {
		var c string
		if err := rs.Scan(&c); err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rs.Err()
}
