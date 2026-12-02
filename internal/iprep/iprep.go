// Package iprep holds the in-memory IP reputation index built from the
// ip_ranges table (filled by feeds). Scores combine per category: the
// highest score within a category counts once, categories add up, so
// overlapping lists of the same kind don't double count.
package iprep

import (
	"context"
	"database/sql"
	"net/netip"

	"antibot/internal/ipset"
)

// Hit is a matching list.
type Hit struct {
	Feed     string `json:"feed"`
	Category string `json:"category"`
	Score    int    `json:"score"`
}

type list struct {
	name, kind, category string
	score                int
	set                  *ipset.Set
}

// Index is immutable once loaded.
type Index struct {
	lists  []list
	byName map[string]*ipset.Set
	total  int
}

// Load reads every enabled ip / bot_ip feed's ranges.
func Load(ctx context.Context, db *sql.DB) (*Index, error) {
	rs, err := db.QueryContext(ctx, "SELECT name, kind, category, score FROM feeds WHERE kind IN ('ip','bot_ip') AND enabled = 1")
	if err != nil {
		return nil, err
	}
	var lists []list
	for rs.Next() {
		var l list
		if err := rs.Scan(&l.name, &l.kind, &l.category, &l.score); err != nil {
			rs.Close()
			return nil, err
		}
		lists = append(lists, l)
	}
	rs.Close()
	idx := &Index{byName: map[string]*ipset.Set{}}
	for _, l := range lists {
		set, err := loadSet(ctx, db, l.name)
		if err != nil {
			return nil, err
		}
		if set.Len() == 0 {
			continue
		}
		l.set = set
		idx.lists = append(idx.lists, l)
		idx.byName[l.name] = set
		idx.total += set.Len()
	}
	return idx, nil
}

func loadSet(ctx context.Context, db *sql.DB, feed string) (*ipset.Set, error) {
	rs, err := db.QueryContext(ctx, "SELECT lo, hi FROM ip_ranges WHERE feed = ?", feed)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var b ipset.Builder
	var lo, hi []byte
	for rs.Next() {
		if err := rs.Scan(&lo, &hi); err != nil {
			return nil, err
		}
		l, err1 := ipset.FromBytes(lo)
		h, err2 := ipset.FromBytes(hi)
		if err1 == nil && err2 == nil {
			b.Add(ipset.Range{Lo: l, Hi: h})
		}
	}
	return b.Build(), rs.Err()
}

// Lookup returns reputation hits (kind ip only).
func (x *Index) Lookup(a netip.Addr) []Hit {
	if x == nil || !a.IsValid() {
		return nil
	}
	u := ipset.FromAddr(a)
	var out []Hit
	for _, l := range x.lists {
		if l.kind == "ip" && l.set.ContainsU(u) {
			out = append(out, Hit{l.name, l.category, l.score})
		}
	}
	return out
}

// InFeed reports whether a is in the named feed (bot verification).
func (x *Index) InFeed(name string, a netip.Addr) bool {
	if x == nil {
		return false
	}
	return x.byName[name].Contains(a)
}

// Sizes reports merged ranges per feed.
func (x *Index) Sizes() map[string]int {
	out := map[string]int{}
	if x == nil {
		return out
	}
	for _, l := range x.lists {
		out[l.name] = l.set.Len()
	}
	return out
}

// Total is the number of merged ranges across feeds.
func (x *Index) Total() int {
	if x == nil {
		return 0
	}
	return x.total
}

// CategoryScore combines hits: max per category, summed over categories.
func CategoryScore(hits []Hit) (int, []string) {
	best := map[string]Hit{}
	var order []string
	for _, h := range hits {
		b, ok := best[h.Category]
		if !ok {
			order = append(order, h.Category)
		}
		if !ok || h.Score > b.Score {
			best[h.Category] = h
		}
	}
	total := 0
	var why []string
	for _, c := range order {
		total += best[c].Score
		why = append(why, "ip:"+best[c].Feed)
	}
	return total, why
}
