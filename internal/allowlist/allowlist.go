// Package allowlist matches connections against known-genuine browser
// network signatures (stable JA4 + Akamai HTTP/2) stored in SQLite, records
// unlisted tuples, and learns new tuples from clients that pass the JS
// challenge so new browser releases get admitted without manual work.
package allowlist

import (
	"context"
	"database/sql"
	"sync"
	"time"

	"antibot/internal/ua"
)

// Entry is one genuine browser network signature. H2 is "" for HTTP/1.1.
type Entry struct {
	JA4    string    `json:"ja4"`
	H2     string    `json:"h2"`
	Family ua.Family `json:"family"`
	Label  string    `json:"label"`
	Source string    `json:"source"`
	Added  string    `json:"added"`
}

// Match describes how a connection matched.
type Match int

const (
	None    Match = iota
	JA4Only       // TLS is a known browser, HTTP/2 belongs to something else
	Exact
)

func (m Match) String() string {
	return [...]string{"none", "ja4-only", "exact"}[m]
}

type obsDelta struct {
	family ua.Family
	label  string
	count  int
	last   time.Time
}

// Store caches the allowlist table in memory.
type Store struct {
	db *sql.DB

	mu       sync.RWMutex
	exact    map[[2]string]Entry
	byJA4    map[string]Entry
	versions map[verKey]VersionRange

	omu     sync.Mutex
	pending map[[2]string]*obsDelta
}

// New loads the allowlist from db.
func New(ctx context.Context, db *sql.DB) (*Store, error) {
	s := &Store{db: db, pending: map[[2]string]*obsDelta{}}
	return s, s.Reload(ctx)
}

// Reload re-reads the table.
func (s *Store) Reload(ctx context.Context) error {
	rs, err := s.db.QueryContext(ctx, "SELECT ja4, h2, family, label, source, added FROM allowlist")
	if err != nil {
		return err
	}
	defer rs.Close()
	exact, byJA4 := map[[2]string]Entry{}, map[string]Entry{}
	for rs.Next() {
		var e Entry
		var fam string
		if err := rs.Scan(&e.JA4, &e.H2, &fam, &e.Label, &e.Source, &e.Added); err != nil {
			return err
		}
		e.Family = ua.Family(fam)
		exact[[2]string{e.JA4, e.H2}] = e
		byJA4[e.JA4] = e
	}
	if err := rs.Err(); err != nil {
		return err
	}
	rs.Close()
	versions, err := s.loadVersions(ctx)
	if err != nil {
		return err
	}
	s.mu.Lock()
	s.exact, s.byJA4, s.versions = exact, byJA4, versions
	s.mu.Unlock()
	return nil
}

// Lookup matches a connection's tuple.
func (s *Store) Lookup(ja4, h2 string) (Entry, Match) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if e, ok := s.exact[[2]string{ja4, h2}]; ok {
		return e, Exact
	}
	if e, ok := s.byJA4[ja4]; ok {
		return e, JA4Only
	}
	return Entry{}, None
}

// Entries lists the table.
func (s *Store) Entries() []Entry {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]Entry, 0, len(s.exact))
	for _, e := range s.exact {
		out = append(out, e)
	}
	return out
}

// RecordUnknown counts traffic for an unlisted tuple (buffered; see Flush).
func (s *Store) RecordUnknown(ja4, h2 string, fam ua.Family, label string) {
	if ja4 == "" {
		return
	}
	k := [2]string{ja4, h2}
	s.omu.Lock()
	d := s.pending[k]
	if d == nil {
		if len(s.pending) > 20000 {
			s.omu.Unlock()
			return
		}
		d = &obsDelta{}
		s.pending[k] = d
	}
	d.family, d.label = fam, label
	d.count++
	d.last = time.Now()
	s.omu.Unlock()
}

// Flush writes buffered observation counts.
func (s *Store) Flush(ctx context.Context) error {
	s.omu.Lock()
	p := s.pending
	s.pending = map[[2]string]*obsDelta{}
	s.omu.Unlock()
	if len(p) == 0 {
		return nil
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	for k, d := range p {
		ts := d.last.UTC().Format(time.RFC3339)
		if _, err := tx.ExecContext(ctx, `INSERT INTO observed (ja4, h2, ua_family, label, count, first_seen, last_seen)
			VALUES (?,?,?,?,?,?,?)
			ON CONFLICT (ja4, h2) DO UPDATE SET count = count + excluded.count,
				last_seen = excluded.last_seen, ua_family = excluded.ua_family, label = excluded.label`,
			k[0], k[1], string(d.family), d.label, d.count, ts, ts); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RunFlusher flushes every interval until ctx ends.
func (s *Store) RunFlusher(ctx context.Context, every time.Duration, onErr func(error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			_ = s.Flush(context.Background())
			return
		case <-t.C:
			if err := s.Flush(ctx); err != nil && onErr != nil {
				onErr(err)
			}
		}
	}
}

// ChallengePassed feeds the learner: a client with this tuple ran the JS
// challenge from prefix with clean signals. Returns true if the tuple was
// promoted (promoteAfter distinct prefixes reached; 0 disables learning).
func (s *Store) ChallengePassed(ctx context.Context, ja4, h2 string, fam ua.Family, label, prefix string, promoteAfter int) (bool, error) {
	if ja4 == "" || fam == ua.Unknown {
		return false, nil
	}
	if _, m := s.Lookup(ja4, h2); m == Exact {
		return false, nil
	}
	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return false, err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO observed_passes (ja4, h2, prefix, at) VALUES (?,?,?,?)
		ON CONFLICT DO UPDATE SET at = excluded.at`, ja4, h2, prefix, now); err != nil {
		return false, err
	}
	var n int
	if err := tx.QueryRowContext(ctx, "SELECT COUNT(*) FROM observed_passes WHERE ja4 = ? AND h2 = ?", ja4, h2).Scan(&n); err != nil {
		return false, err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO observed (ja4, h2, ua_family, label, count, passes, prefixes, first_seen, last_seen)
		VALUES (?,?,?,?,0,1,?,?,?)
		ON CONFLICT (ja4, h2) DO UPDATE SET passes = passes + 1, prefixes = excluded.prefixes`,
		ja4, h2, string(fam), label, n, now, now); err != nil {
		return false, err
	}
	promoted := false
	if promoteAfter > 0 && n >= promoteAfter {
		if _, err := tx.ExecContext(ctx, `INSERT INTO allowlist (ja4, h2, family, label, source, added)
			VALUES (?,?,?,?, 'learned', ?) ON CONFLICT DO NOTHING`, ja4, h2, string(fam), label, now); err != nil {
			return false, err
		}
		promoted = true
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	if promoted {
		return true, s.Reload(ctx)
	}
	return false, nil
}

// Observed is a row of the observed table.
type Observed struct {
	JA4      string `json:"ja4"`
	H2       string `json:"h2"`
	UAFamily string `json:"ua_family"`
	Label    string `json:"label"`
	Count    int    `json:"count"`
	Passes   int    `json:"challenge_passes"`
	Prefixes int    `json:"passing_prefixes"`
	Last     string `json:"last_seen"`
}

// Unlisted returns the most frequent tuples not on the allowlist.
func (s *Store) Unlisted(ctx context.Context, limit int) ([]Observed, error) {
	rs, err := s.db.QueryContext(ctx, `SELECT o.ja4, o.h2, o.ua_family, o.label, o.count, o.passes, o.prefixes, o.last_seen
		FROM observed o LEFT JOIN allowlist a ON a.ja4 = o.ja4 AND a.h2 = o.h2
		WHERE a.ja4 IS NULL ORDER BY o.passes DESC, o.count DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []Observed
	for rs.Next() {
		var o Observed
		if err := rs.Scan(&o.JA4, &o.H2, &o.UAFamily, &o.Label, &o.Count, &o.Passes, &o.Prefixes, &o.Last); err != nil {
			return nil, err
		}
		out = append(out, o)
	}
	return out, rs.Err()
}

// Promote copies an observed tuple into the allowlist.
func (s *Store) Promote(ctx context.Context, ja4, h2, label string) error {
	now := time.Now().UTC().Format(time.RFC3339)
	res, err := s.db.ExecContext(ctx, `INSERT INTO allowlist (ja4, h2, family, label, source, added)
		SELECT ja4, h2, ua_family, CASE WHEN ? <> '' THEN ? ELSE label END, 'manual', ?
		FROM observed WHERE ja4 = ? AND h2 = ? AND ua_family <> ''
		ON CONFLICT DO NOTHING`, label, label, now, ja4, h2)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return sql.ErrNoRows
	}
	return s.Reload(ctx)
}

// Remove deletes an allowlist entry.
func (s *Store) Remove(ctx context.Context, ja4, h2 string) error {
	if _, err := s.db.ExecContext(ctx, "DELETE FROM allowlist WHERE ja4 = ? AND h2 = ?", ja4, h2); err != nil {
		return err
	}
	return s.Reload(ctx)
}
