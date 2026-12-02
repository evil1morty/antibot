package store

import (
	"strings"

	_ "modernc.org/sqlite"
)

// Trap is a probe pattern: prefix/suffix match the lower-cased path,
// contains matches the lower-cased raw and decoded request URI, the
// User-Agent and the Referer.
type Trap struct {
	Pattern, Match string
}

// TrapHit reports the first trap a request hits.
func TrapHit(traps []Trap, path, rawURI, ua, referer string) (Trap, bool) {
	if len(traps) == 0 {
		return Trap{}, false
	}
	paths := decodeForms(path) // path is decoded once already; catch double encoding
	var hay []string
	for _, t := range traps {
		switch t.Match {
		case "suffix":
			for _, p := range paths {
				if strings.HasSuffix(p, t.Pattern) {
					return t, true
				}
			}
		case "contains":
			if hay == nil {
				hay = append(hay, decodeForms(rawURI)...)
				hay = append(hay, decodeForms(ua)...)
				hay = append(hay, decodeForms(referer)...)
			}
			for _, h := range hay {
				if strings.Contains(h, t.Pattern) {
					return t, true
				}
			}
		default: // prefix
			for _, p := range paths {
				if strings.HasPrefix(p, t.Pattern) {
					return t, true
				}
			}
		}
	}
	return Trap{}, false
}
