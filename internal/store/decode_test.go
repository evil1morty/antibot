package store

import "testing"

func TestTrapHitDecodes(t *testing.T) {
	traps := []Trap{{Match: "contains", Pattern: "union select"}, {Match: "suffix", Pattern: ".env"}, {Match: "contains", Pattern: "<script"}}
	for _, uri := range []string{
		"/?q=%27%20union%20select%201",       // plain
		"/?a=%zz&q=%27%20union%20select%201", // bad escape elsewhere
		"/?q=%2527%2520union%2520select",     // double encoded
		"/?q=1+union+select+2",               // '+'
		"/?q=1/**/union/**/select",           // SQL comments
		"/?q=1%0aunion%09select",             // whitespace tricks
		"/?q=%u003cscript%u003e",             // %u
		"/?q=&lt;script&gt;",                 // HTML entities
		"/?q=%EF%BC%9Cscript%EF%BC%9E",       // fullwidth <
		"/?q=UNION%20SELECT",                 // case
	} {
		if _, hit := TrapHit(traps, "/", uri, "", ""); !hit {
			t.Errorf("missed %s", uri)
		}
	}
	if _, hit := TrapHit(traps, "/%2eenv", "/%252eenv", "", ""); !hit {
		t.Error("missed double-encoded .env path")
	}
	for _, uri := range []string{"/blog/union-selection", "/?q=50%25+off", "/search?q=selected+unions"} {
		if tr, hit := TrapHit(traps, "/blog", uri, "", ""); hit {
			t.Errorf("false positive on %s (%v)", uri, tr)
		}
	}
}

func FuzzDecodeForms(f *testing.F) {
	f.Add("%u00%zz%%2525+&#x3c;\x00＜")
	f.Fuzz(func(t *testing.T, s string) {
		for _, x := range decodeForms(s) {
			if len(x) > 4*maxDecode {
				t.Fatalf("output blew up: %d", len(x))
			}
		}
	})
}
