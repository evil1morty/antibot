package bots

import (
	"math/rand"
	"regexp"
	"slices"
	"strings"
	"testing"
)

func TestAhoCorasick(t *testing.T) {
	keys := []string{"he", "she", "his", "hers", "bot", "googlebot"}
	a := buildAutomaton(keys)
	got := map[string]bool{}
	for _, id := range a.find("ushers googlebot") {
		got[keys[id]] = true
	}
	for _, w := range []string{"he", "she", "hers", "bot", "googlebot"} {
		if !got[w] {
			t.Errorf("missing %q (got %v)", w, got)
		}
	}
	if got["his"] {
		t.Error("false positive his")
	}
}

// The prefilter must be sound: whenever a regex matches, one of its
// required literals occurs in the (lower-cased) input.
func TestRequiredLiteralsSound(t *testing.T) {
	pats := []string{`Googlebot\/`, `AdsBot-Google([^-]|$)`, `(?:bing|msn)bot`, `^Mozilla.*Applebot`,
		`Yandex(Bot|Images)`, `[a-z]+spider`, `curl`, `foo(bar)?baz`, `x{2,}yzz`, `(abc|de)`}
	inputs := []string{"Mozilla/5.0 (compatible; Googlebot/2.1)", "AdsBot-Google", "MSNBot/1.0", "bingbot",
		"Mozilla/5.0 Applebot/0.1", "YANDEXIMAGES", "Baiduspider", "CURL/8", "foobaz", "xxxyzz", "de", "abc"}
	r := rand.New(rand.NewSource(1))
	for i := 0; i < 200; i++ {
		inputs = append(inputs, strings.Repeat(string(rune('a'+r.Intn(26))), r.Intn(5))+inputs[r.Intn(len(inputs))])
	}
	for _, p := range pats {
		re := regexp.MustCompile("(?i)" + p)
		lits := requiredLiterals(p)
		for _, in := range inputs {
			if !re.MatchString(in) || lits == nil {
				continue
			}
			low := strings.ToLower(in)
			if !slices.ContainsFunc(lits, func(l string) bool { return strings.Contains(low, l) }) {
				t.Errorf("pattern %q matched %q but literals %v absent", p, in, lits)
			}
		}
	}
	if l := requiredLiterals(`(abc|de)`); l != nil {
		t.Errorf("2-byte literal should disable prefilter, got %v", l)
	}
	if l := requiredLiterals(`(?:bing|msn)bot`); !slices.Contains(l, "bot") && !(slices.Contains(l, "bing") && slices.Contains(l, "msn")) {
		t.Errorf("unexpected literals %v", l)
	}
}
