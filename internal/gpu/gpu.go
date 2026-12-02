// Package gpu learns which GPU produced which WebGL pixel hash.
//
// The challenge renders a fixed WebGL scene and hashes the pixels. The hash
// depends on the GPU, driver and OS, not on anything JavaScript can spoof,
// while the renderer string is easy to fake. Clean challenge passes record
// (hash, vendor, OS) from distinct networks; once a hash is established, a
// submission that pairs it with another vendor or OS is lying about one of
// them.
package gpu

import (
	"context"
	"database/sql"
	"strings"
	"sync/atomic"
	"time"
)

// Vendor maps a WebGL renderer string to a vendor family ("" = unknown,
// including Firefox resistFingerprinting's generic "Mozilla").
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

// stat is what clean passes established for one hash.
type stat struct {
	vendors map[string]int // distinct networks per vendor
	oses    map[string]int // distinct networks per OS
}

// Index is an immutable snapshot of established hashes.
type Index struct {
	hashes     map[string]*stat
	minSources int
}

// Verdict reports whether vendor or os contradicts what hash is known for.
// A hash counts as known for a value when at least minSources distinct
// networks saw it and 90% of them agree.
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

// Store records passes and serves the current Index.
type Store struct {
	db  *sql.DB
	idx atomic.Pointer[Index]
}

// NewStore uses db (tables from migration 040).
func NewStore(db *sql.DB) *Store { return &Store{db: db} }

// Index returns the current snapshot (nil before the first Reload).
func (s *Store) Index() *Index { return s.idx.Load() }

// Record notes one clean challenge pass from network prefix.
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

// Reload rebuilds the Index from hashes seen from at least minSources
// networks (smaller ones can't decide anything yet).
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

// Learned is one established row, for the admin API.
type Learned struct {
	Hash     string `json:"hash"`
	Vendor   string `json:"vendor"`
	OS       string `json:"os"`
	Sources  int    `json:"sources"`
	Passes   int    `json:"passes"`
	LastSeen string `json:"last_seen"`
}

// Top lists the most widely seen hashes.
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

// Prune forgets single-network hashes not seen for 60 days.
func (s *Store) Prune(ctx context.Context) error {
	cut := time.Now().Add(-60 * 24 * time.Hour).UTC().Format(time.RFC3339)
	if _, err := s.db.ExecContext(ctx, "DELETE FROM gpu_hashes WHERE sources < 2 AND last_seen < ?", cut); err != nil {
		return err
	}
	_, err := s.db.ExecContext(ctx, "DELETE FROM gpu_sources WHERE seen < ? AND NOT EXISTS (SELECT 1 FROM gpu_hashes g WHERE g.hash = gpu_sources.hash AND g.vendor = gpu_sources.vendor AND g.os = gpu_sources.os)", cut)
	return err
}
