package geo

import (
	"net/netip"
	"testing"

	"github.com/evil1morty/antibot/internal/ipset"
)

func TestCountryPriorityAndTZ(t *testing.T) {
	mk := func(cidr, cc string) rng {
		r, _ := ipset.Parse(cidr)
		return rng{r, [2]byte{cc[0], cc[1]}}
	}
	x := &Index{
		lists: [][]rng{
			{mk("1.0.0.0/24", "AU"), mk("2.0.0.0/16", "FR")},                       // primary
			{mk("1.0.0.0/16", "CN"), mk("3.0.0.0/8", "US"), mk("2a00::/16", "DE")}, // fallback
		},
		tz: map[string][]string{"Europe/Paris": {"FR", "MC"}},
	}
	for ip, want := range map[string]string{"1.0.0.5": "AU", "1.0.5.5": "CN", "2.0.1.1": "FR", "3.3.3.3": "US", "2a00::1": "DE", "9.9.9.9": ""} {
		if got := x.Country(netip.MustParseAddr(ip)); got != want {
			t.Errorf("%s -> %q want %q", ip, got, want)
		}
	}
	if got := x.TZCountries("Europe/Paris"); len(got) != 2 {
		t.Errorf("tz: %v", got)
	}
}
