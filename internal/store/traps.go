package store

import (
	"strings"

	_ "modernc.org/sqlite"
)

type Trap struct {
	Pattern, Match string
}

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
		case "exact":
			for _, p := range paths {
				if strings.TrimSuffix(p, "/") == t.Pattern {
					return t, true
				}
			}
		case "segment":
			for _, p := range paths {
				if strings.Contains(p, t.Pattern) {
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
		default:
			for _, p := range paths {
				if strings.HasPrefix(p, t.Pattern) {
					return t, true
				}
			}
		}
	}
	return Trap{}, false
}
