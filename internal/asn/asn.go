// Package asn maps IPs to autonomous systems (from asn_ranges) and scores
// them from asn_scores and asn_name_rules.
package asn

import (
	"context"
	"database/sql"
	"net/netip"
	"regexp"
	"slices"

	"github.com/evil1morty/antibot/internal/ipset"
)

// Info is the AS an address belongs to.
type Info struct {
	ASN      int    `json:"asn"`
	CC       string `json:"cc"`
	Org      string `json:"org"`
	Score    int    `json:"score"`
	Category string `json:"category,omitempty"`
	Reason   string `json:"reason,omitempty"`
	// Mobile marks a carrier network (asn_name_rules category "mobile"):
	// thousands of phones share one CGNAT IPv4, so bans there must be short.
	Mobile bool `json:"mobile,omitempty"`
}

type row struct {
	r   ipset.Range
	asn uint32
	org uint32 // index into orgs
	cc  [2]byte
}

type scored struct {
	category string
	score    int
	reason   string
}

// Index is immutable once loaded.
type Index struct {
	rows   []row
	orgs   []string
	scores map[int]scored
	mobile map[int]bool
}

// Load reads asn_ranges, asn_scores and asn_name_rules.
func Load(ctx context.Context, db *sql.DB) (*Index, error) {
	x := &Index{scores: map[int]scored{}}
	orgID := map[string]uint32{}
	rs, err := db.QueryContext(ctx, "SELECT lo, hi, asn, cc, org FROM asn_ranges")
	if err != nil {
		return nil, err
	}
	var lo, hi []byte
	var n int64
	var cc, org string
	for rs.Next() {
		if err := rs.Scan(&lo, &hi, &n, &cc, &org); err != nil {
			rs.Close()
			return nil, err
		}
		l, err1 := ipset.FromBytes(lo)
		h, err2 := ipset.FromBytes(hi)
		if err1 != nil || err2 != nil {
			continue
		}
		id, ok := orgID[org]
		if !ok {
			id = uint32(len(x.orgs))
			orgID[org] = id
			x.orgs = append(x.orgs, org)
		}
		var c2 [2]byte
		copy(c2[:], cc)
		x.rows = append(x.rows, row{ipset.Range{Lo: l, Hi: h}, uint32(n), id, c2})
	}
	rs.Close()
	if err := rs.Err(); err != nil {
		return nil, err
	}
	// Nested ranges would hide addresses after an inner range from the
	// binary search, so flatten them (inner range wins).
	x.rows = ipset.Flatten(x.rows, func(r *row) *ipset.Range { return &r.r })
	// Explicit ASN scores (max per ASN).
	srs, err := db.QueryContext(ctx, "SELECT asn, category, score, feed FROM asn_scores")
	if err != nil {
		return nil, err
	}
	for srs.Next() {
		var a, s int
		var c, f string
		if err := srs.Scan(&a, &c, &s, &f); err != nil {
			srs.Close()
			return nil, err
		}
		if cur, ok := x.scores[a]; !ok || s > cur.score {
			x.scores[a] = scored{c, s, "asn-list:" + f}
		}
	}
	srs.Close()

	// Name rules, evaluated once per organisation.
	type nameRule struct {
		re       *regexp.Regexp
		category string
		score    int
		pattern  string
	}
	var rules []nameRule
	nrs, err := db.QueryContext(ctx, "SELECT pattern, category, score FROM asn_name_rules")
	if err != nil {
		return nil, err
	}
	for nrs.Next() {
		var p, c string
		var s int
		if err := nrs.Scan(&p, &c, &s); err != nil {
			nrs.Close()
			return nil, err
		}
		if re, err := regexp.Compile("(?i)" + p); err == nil {
			rules = append(rules, nameRule{re, c, s, p})
		}
	}
	nrs.Close()
	if len(rules) > 0 {
		orgScore := make([]scored, len(x.orgs))
		orgMobile := make([]bool, len(x.orgs))
		for i, o := range x.orgs {
			for _, r := range rules {
				if r.category == "mobile" {
					orgMobile[i] = orgMobile[i] || r.re.MatchString(o)
					continue
				}
				if r.score > orgScore[i].score && r.re.MatchString(o) {
					orgScore[i] = scored{r.category, r.score, "asn-name"}
				}
			}
		}
		x.mobile = map[int]bool{}
		for _, rw := range x.rows {
			a := int(rw.asn)
			if orgMobile[rw.org] {
				x.mobile[a] = true
			}
			if os := orgScore[rw.org]; os.score > 0 {
				if cur, ok := x.scores[a]; !ok || os.score > cur.score {
					x.scores[a] = os
				}
			}
		}
	}
	return x, nil
}

// Lookup returns the AS for a (ASN 0 when unknown).
func (x *Index) Lookup(a netip.Addr) Info {
	if x == nil || len(x.rows) == 0 || !a.IsValid() {
		return Info{}
	}
	u := ipset.FromAddr(a)
	i, _ := slices.BinarySearchFunc(x.rows, u, func(r row, t ipset.U128) int {
		if t.Hi < r.r.Lo.Hi || (t.Hi == r.r.Lo.Hi && t.Lo < r.r.Lo.Lo) {
			return 1
		}
		return -1
	})
	if i == 0 {
		return Info{}
	}
	r := x.rows[i-1]
	if r.r.Hi.Hi < u.Hi || (r.r.Hi.Hi == u.Hi && r.r.Hi.Lo < u.Lo) {
		return Info{}
	}
	in := Info{ASN: int(r.asn), Org: x.orgs[r.org], CC: string(r.cc[:])}
	if s, ok := x.scores[in.ASN]; ok {
		in.Score, in.Category, in.Reason = s.score, s.category, s.reason
	}
	in.Mobile = x.mobile[in.ASN]
	return in
}

// Len is the number of ranges.
func (x *Index) Len() int {
	if x == nil {
		return 0
	}
	return len(x.rows)
}
