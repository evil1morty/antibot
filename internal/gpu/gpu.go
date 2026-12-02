// A WebGL pixel hash depends on hardware, driver and OS, unlike the easily
// faked renderer string, so a claim contradicting an established hash is a lie.
package gpu

import (
	"context"
	"database/sql"
	"strings"
	"sync/atomic"
	"time"
)

// Firefox resistFingerprinting's generic "Mozilla" renderer stays unknown ("").
func Vendor(renderer string) string {
	r := strings.ToLower(renderer)
	for _, v := range []struct{ name, keys string }{
		{"software", "swiftshader|llvmpipe|softpipe|lavapipe|basic render"},
		{"vm", "vmware|virtualbox|parallels"},
		{"nvidia", "nvidia|geforce|quadro"},
		{"amd", "amd|radeon"},
		{"intel", "intel"},
		{"apple", "apple"},
		{"qualcomm", "adreno|qualcomm"},
		{"arm", "mali"},
		{"imagination", "powervr|imagination"},
	} {
		for _, k := range strings.Split(v.keys, "|") {
			if strings.Contains(r, k) {
				return v.name
			}
		}
	}
	return ""
}

type stat struct {
	vendors map[string]int
	oses    map[string]int
}

type Index struct {
	hashes     map[string]*stat
	minSources int
}

func (x *Index) Verdict(hash, vendor, os string) (vendorMismatch, osMismatch bool) {
	if x == nil || hash == "" {
		return false, false
	}
	st := x.hashes[hash]
	if st == nil {
		return false, false
	}
	return contradicts(st.vendors, vendor, x.minSources), contradicts(st.oses, os, x.minSources)
}

func contradicts(seen map[string]int, claim string, min int) bool {
	if claim == "" {
		return false
	}
	total, top, topName := 0, 0, ""
	for k, n := range seen {
		total += n
		if n > top {
			top, topName = n, k
		}
	}
	return top >= min && top*10 >= total*9 && topName != claim
}

type Store struct {
	db  *sql.DB
	idx atomic.Pointer[Index]
}

func NewStore(db *sql.DB) *Store { return &Store{db: db} }

func (s *Store) Index() *Index { return s.idx.Load() }

func (s *Store) Record(ctx context.Context, hash, vendor, os, prefix string) error {
	if hash == "" || vendor == "" || os == "" || prefix == "" {
		return nil
	}
	now := time.Now().UTC().Format(time.RFC3339)
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, `INSERT INTO gpu_sources (hash, vendor, os, prefix, seen) VALUES (?,?,?,?,?)
		ON CONFLICT DO UPDATE SET seen = excluded.seen`, hash, vendor, os, prefix, now); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, `INSERT INTO gpu_hashes (hash, vendor, os, sources, passes, first_seen, last_seen)
		VALUES (?,?,?,1,1,?,?)
		ON CONFLICT DO UPDATE SET passes = passes + 1, last_seen = excluded.last_seen,
			sources = (SELECT COUNT(*) FROM gpu_sources WHERE hash = excluded.hash AND vendor = excluded.vendor AND os = excluded.os)`,
		hash, vendor, os, now, now); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) Reload(ctx context.Context, minSources int) error {
	if minSources < 1 {
		minSources = 1
	}
	rows, err := s.db.QueryContext(ctx, "SELECT hash, vendor, os, sources FROM gpu_hashes WHERE sources >= ?", minSources)
	if err != nil {
		return err
	}
	defer rows.Close()
	x := &Index{hashes: map[string]*stat{}, minSources: minSources}
	for rows.Next() {
		var h, v, o string
		var n int
		if err := rows.Scan(&h, &v, &o, &n); err != nil {
			return err
		}
		st := x.hashes[h]
		if st == nil {
			st = &stat{vendors: map[string]int{}, oses: map[string]int{}}
			x.hashes[h] = st
		}
		st.vendors[v] += n
		st.oses[o] += n
	}
	if err := rows.Err(); err != nil {
		return err
	}
	s.idx.Store(x)
	return nil
}

type Learned struct {
	Hash     string `json:"hash"`
	Vendor   string `json:"vendor"`
	OS       string `json:"os"`
	Sources  int    `json:"sources"`
	Passes   int    `json:"passes"`
	LastSeen string `json:"last_seen"`
}

func (s *Store) Top(ctx context.Context, limit int) ([]Learned, error) {
	rows, err := s.db.QueryContext(ctx, `SELECT hash, vendor, os, sources, passes, last_seen FROM gpu_hashes
		ORDER BY sources DESC, passes DESC LIMIT ?`, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []Learned
	for rows.Next() {
		var l Learned
		if err := rows.Scan(&l.Hash, &l.Vendor, &l.OS, &l.Sources, &l.Passes, &l.LastSeen); err != nil {
			return nil, err
		}
		out = append(out, l)
	}
	return out, rows.Err()
}

func (s *Store) Prune(ctx context.Context) error {
	cut := time.Now().Add(-60 * 24 * time.Hour).UTC().Format(time.RFC3339)
	if _, err := s.db.ExecContext(ctx, "DELETE FROM gpu_hashes WHERE sources < 2 AND last_seen < ?", cut); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, "DELETE FROM gpu_sources WHERE seen < ? AND NOT EXISTS (SELECT 1 FROM gpu_hashes g WHERE g.hash = gpu_sources.hash AND g.vendor = gpu_sources.vendor AND g.os = gpu_sources.os)", cut)
	return err
}
