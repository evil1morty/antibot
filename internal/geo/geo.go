// Package geo maps IPs to countries (country_ranges, from feeds) and IANA
// time zones to countries (tz_countries).
package geo

import (
	"context"
	"database/sql"
	"net/netip"
	"slices"
	"strings"

	"github.com/evil1morty/antibot/internal/ipset"
)

type rng struct {
	r  ipset.Range
	cc [2]byte
}

// Index is immutable once loaded.
type Index struct {
	lists [][]rng // by feed priority, highest first
	tz    map[string][]string
	n     int
}

// Load reads every enabled geo feed (ordered by feeds.score) and the time
// zone table.
func Load(ctx context.Context, db *sql.DB) (*Index, error) {
	x := &Index{tz: map[string][]string{}}
	rs, err := db.QueryContext(ctx, "SELECT name FROM feeds WHERE kind = 'geo' AND enabled = 1 ORDER BY score DESC, name")
	if err != nil {
		return nil, err
	}
	var feeds []string
	for rs.Next() {
		var n string
		if rs.Scan(&n) == nil {
			feeds = append(feeds, n)
		}
	}
	rs.Close()
	for _, f := range feeds {
		r2, err := db.QueryContext(ctx, "SELECT lo, hi, cc FROM country_ranges WHERE feed = ?", f)
		if err != nil {
			return nil, err
		}
		var list []rng
		var lo, hi []byte
		var cc string
		for r2.Next() {
			if err := r2.Scan(&lo, &hi, &cc); err != nil {
				r2.Close()
				return nil, err
			}
			l, e1 := ipset.FromBytes(lo)
			h, e2 := ipset.FromBytes(hi)
			if e1 != nil || e2 != nil || len(cc) != 2 {
				continue
			}
			list = append(list, rng{ipset.Range{Lo: l, Hi: h}, [2]byte{cc[0], cc[1]}})
		}
		r2.Close()
		list = ipset.Flatten(list, func(r *rng) *ipset.Range { return &r.r })
		if len(list) > 0 {
			x.lists = append(x.lists, list)
			x.n += len(list)
		}
	}
	// Time zones: direct rows, then aliases ("=Target") resolved.
	aliases := map[string]string{}
	t, err := db.QueryContext(ctx, "SELECT tz, cc FROM tz_countries")
	if err != nil {
		return nil, err
	}
	for t.Next() {
		var z, cc string
		if t.Scan(&z, &cc) != nil {
			continue
		}
		if target, ok := strings.CutPrefix(cc, "="); ok {
			aliases[z] = target
		} else if !slices.Contains(x.tz[z], cc) {
			x.tz[z] = append(x.tz[z], cc)
		}
	}
	t.Close()
	for alias, target := range aliases {
		if _, own := x.tz[alias]; !own && len(x.tz[target]) > 0 {
			x.tz[alias] = x.tz[target]
		}
	}
	return x, nil
}

func cmp(a, b ipset.U128) int {
	switch {
	case a.Hi != b.Hi:
		if a.Hi < b.Hi {
			return -1
		}
		return 1
	case a.Lo < b.Lo:
		return -1
	case a.Lo > b.Lo:
		return 1
	}
	return 0
}

// Country returns the ISO country of a ("" if unknown).
func (x *Index) Country(a netip.Addr) string {
	if x == nil || !a.IsValid() {
		return ""
	}
	u := ipset.FromAddr(a)
	for _, list := range x.lists {
		i, _ := slices.BinarySearchFunc(list, u, func(r rng, t ipset.U128) int {
			if cmp(t, r.r.Lo) < 0 {
				return 1
			}
			return -1
		})
		if i > 0 && cmp(u, list[i-1].r.Hi) <= 0 {
			return string(list[i-1].cc[:])
		}
	}
	return ""
}

// TZCountries returns the countries of an IANA time zone (nil if unknown).
func (x *Index) TZCountries(tz string) []string {
	if x == nil {
		return nil
	}
	return x.tz[tz]
}

// Len is the number of country ranges loaded.
func (x *Index) Len() int {
	if x == nil {
		return 0
	}
	return x.n
}
