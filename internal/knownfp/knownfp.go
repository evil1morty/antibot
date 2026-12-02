// Package knownfp indexes known_fingerprints (JA4 / Akamai h2 signatures of
// browsers, libraries, tools and malware from feeds).
package knownfp

import (
	"context"
	"database/sql"
	"strings"
)

// FP is a known signature.
type FP struct {
	JA4       string `json:"ja4"`
	JA4Stable string `json:"ja4_stable"`
	JA3       string `json:"ja3,omitempty"`
	JA4T      string `json:"ja4t,omitempty"`
	H2        string `json:"h2"`
	Client    string `json:"client"`
	Family    string `json:"family"`
	Kind      string `json:"kind"`
	Feed      string `json:"feed"`
}

// Index is immutable once loaded.
type Index struct {
	byJA4   map[string][]FP
	byJA3   map[string][]FP
	byJA4T  map[string][]FP
	byExact map[string]FP // ja4_stable|h2 -> browser
	byTool  map[string]FP // ja4_stable|h2 -> tool (recorded impersonators)
	orders  map[string][][]string
	n       int
}

// Load reads the table.
func Load(ctx context.Context, db *sql.DB) (*Index, error) {
	rs, err := db.QueryContext(ctx, "SELECT ja4, ja4_stable, ja3, ja4t, h2, client, family, kind, feed, header_order FROM known_fingerprints")
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	x := &Index{byJA4: map[string][]FP{}, byJA3: map[string][]FP{}, byJA4T: map[string][]FP{}, byExact: map[string]FP{}, byTool: map[string]FP{}, orders: map[string][][]string{}}
	seenOrder := map[string]bool{}
	for rs.Next() {
		var f FP
		var order string
		if err := rs.Scan(&f.JA4, &f.JA4Stable, &f.JA3, &f.JA4T, &f.H2, &f.Client, &f.Family, &f.Kind, &f.Feed, &order); err != nil {
			return nil, err
		}
		if f.Kind == "browser" && f.Family != "" && order != "" && !seenOrder[f.Family+"|"+order] {
			seenOrder[f.Family+"|"+order] = true
			x.orders[f.Family] = append(x.orders[f.Family], strings.Split(order, ","))
		}
		if f.JA4T != "" {
			x.byJA4T[f.JA4T] = append(x.byJA4T[f.JA4T], f)
		}
		if f.JA3 != "" {
			x.byJA3[f.JA3] = append(x.byJA3[f.JA3], f)
		}
		if f.JA4 == "" {
			x.n++
			continue
		}
		x.byJA4[f.JA4] = append(x.byJA4[f.JA4], f)
		if f.JA4Stable != "" && f.JA4Stable != f.JA4 {
			x.byJA4[f.JA4Stable] = append(x.byJA4[f.JA4Stable], f)
		}
		if f.Kind == "browser" && f.JA4Stable != "" && f.H2 != "" {
			x.byExact[f.JA4Stable+"|"+f.H2] = f
		}
		if (f.Kind == "tool" || f.Kind == "library") && f.JA4Stable != "" && f.H2 != "" {
			x.byTool[f.JA4Stable+"|"+f.H2] = f
		}
		x.n++
	}
	return x, rs.Err()
}

// Lookup returns signatures sharing either JA4 form.
func (x *Index) Lookup(ja4, ja4Stable string) []FP {
	if x == nil {
		return nil
	}
	out := x.byJA4[ja4]
	if ja4Stable != ja4 {
		out = append(append([]FP(nil), out...), x.byJA4[ja4Stable]...)
	}
	return out
}

// ExactBrowser returns a browser whose stable JA4 and h2 both match.
func (x *Index) ExactBrowser(ja4Stable, h2 string) (FP, bool) {
	if x == nil {
		return FP{}, false
	}
	f, ok := x.byExact[ja4Stable+"|"+h2]
	return f, ok
}

// Len is the number of rows loaded.
func (x *Index) Len() int {
	if x == nil {
		return 0
	}
	return x.n
}

// LookupJA3 returns signatures with this JA3 hash.
func (x *Index) LookupJA3(ja3 string) []FP {
	if x == nil || ja3 == "" {
		return nil
	}
	return x.byJA3[ja3]
}

// LookupJA4T returns signatures with this JA4T.
func (x *Index) LookupJA4T(ja4t string) []FP {
	if x == nil || ja4t == "" {
		return nil
	}
	return x.byJA4T[ja4t]
}

// ToolTuple returns a recorded impersonator / library whose stable JA4 and
// HTTP/2 both match, unless a real browser is known with the same tuple.
func (x *Index) ToolTuple(ja4Stable, h2 string) (FP, bool) {
	if x == nil || h2 == "" {
		return FP{}, false
	}
	k := ja4Stable + "|" + h2
	if _, browser := x.byExact[k]; browser {
		return FP{}, false
	}
	f, ok := x.byTool[k]
	return f, ok
}
