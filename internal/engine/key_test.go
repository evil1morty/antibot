package engine

import (
	"net/http"
	"net/netip"
	"testing"
)

func TestClientKey(t *testing.T) {
	for in, want := range map[string]string{
		"203.0.113.9":               "203.0.113.9",
		"::ffff:203.0.113.9":        "203.0.113.9",
		"2001:db8:1:2:aaaa::1":      "2001:db8:1:2::/64",
		"2001:db8:1:2:ffff:ffff::9": "2001:db8:1:2::/64",
	} {
		if got := clientKey(netip.MustParseAddr(in)); got != want {
			t.Errorf("%s: %s want %s", in, got, want)
		}
	}
}

func TestStripCookie(t *testing.T) {
	r, _ := http.NewRequest("GET", "/", nil)
	r.Header.Add("Cookie", "a=1; __ab_clr=xyz; b={\"j\":1}")
	r.Header.Add("Cookie", "__ab_clr=again")
	stripCookie(r, "__ab_clr")
	if got := r.Header.Get("Cookie"); got != `a=1; b={"j":1}` || len(r.Header.Values("Cookie")) != 1 {
		t.Fatalf("got %q", r.Header.Values("Cookie"))
	}
	r.Header.Set("Cookie", "__ab_clr=only")
	stripCookie(r, "__ab_clr")
	if _, ok := r.Header["Cookie"]; ok {
		t.Fatal("empty Cookie header left behind")
	}
}
