package allowlist

import (
	"context"
	"database/sql"
	"time"

	"github.com/evil1morty/antibot/internal/ua"
)

type VersionRange struct {
	Min, Max int
	Passes   int
	Seeded   bool
}

type verKey struct{ ja4, browser string }

func (s *Store) loadVersions(ctx context.Context) (map[verKey]VersionRange, error) {
	out := map[verKey]VersionRange{}
	rs, err := s.db.QueryContext(ctx, "SELECT ja4, browser, min_major, max_major, passes FROM ja4_ua_versions")
	if err != nil {
		return nil, err
	}
	for rs.Next() {
		var k verKey
		var v VersionRange
		if err := rs.Scan(&k.ja4, &k.browser, &v.Min, &v.Max, &v.Passes); err != nil {
			rs.Close()
			return nil, err
		}
		out[k] = v
	}
	rs.Close()
	if err := rs.Err(); err != nil {
		return nil, err
	}

	seed, err := s.db.QueryContext(ctx, `SELECT ja4_stable, user_agent FROM known_fingerprints
		WHERE kind = 'browser' AND ja4_stable <> '' AND user_agent <> ''`)
	if err != nil {
		return out, nil // seeding is optional
	}
	defer seed.Close()
	for seed.Next() {
		var ja4, u string
		if err := seed.Scan(&ja4, &u); err != nil {
			return nil, err
		}
		in := ua.Parse(u)
		if in.Browser == "" || in.Major == 0 {
			continue
		}
		k := verKey{ja4, in.Browser}
		v, ok := out[k]
		if !ok {
			v = VersionRange{Min: in.Major, Max: in.Major}
		}
		v.Min, v.Max, v.Seeded = min(v.Min, in.Major), max(v.Max, in.Major), true
		out[k] = v
	}
	return out, seed.Err()
}

func (s *Store) VersionRangeFor(ja4, browser string) (VersionRange, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	v, ok := s.versions[verKey{ja4, browser}]
	return v, ok
}

func (s *Store) RecordVersion(ctx context.Context, ja4 string, in ua.Info) error {
	if ja4 == "" || in.Browser == "" || in.Major == 0 {
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339)
	_, err := s.db.ExecContext(ctx, `INSERT INTO ja4_ua_versions (ja4, browser, family, min_major, max_major, passes, updated)
		VALUES (?,?,?,?,?,1,?)
		ON CONFLICT (ja4, browser) DO UPDATE SET
			min_major = MIN(min_major, excluded.min_major), max_major = MAX(max_major, excluded.max_major),
			passes = passes + 1, updated = excluded.updated`,
		ja4, in.Browser, string(in.Family), in.Major, in.Major, now)
	if err != nil {
		return err
	}
	s.mu.Lock()
	k := verKey{ja4, in.Browser}
	v, ok := s.versions[k]
	if !ok {
		v = VersionRange{Min: in.Major, Max: in.Major}
	}
	v.Min, v.Max, v.Passes = min(v.Min, in.Major), max(v.Max, in.Major), v.Passes+1
	s.versions[k] = v
	s.mu.Unlock()
	return nil
}

var _ = sql.ErrNoRows

func (s *Store) NewerGeneration(browser string, after, minPasses int) (int, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	best, ok := 0, false
	for k, v := range s.versions {
		if k.browser != browser || v.Min <= after || v.Passes < minPasses {
			continue
		}
		if !ok || v.Min < best {
			best, ok = v.Min, true
		}
	}
	return best, ok
}
