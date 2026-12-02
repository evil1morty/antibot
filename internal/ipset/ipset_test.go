package ipset

import (
	"math/rand"
	"net/netip"
	"testing"
)

func TestSet(t *testing.T) {
	var b Builder
	for _, s := range []string{"10.0.0.0/8", "10.1.0.0/16", "192.168.1.5", "192.168.1.6", "2001:db8::/32",
		"1.2.3.4-1.2.3.9", "http://5.6.7.8:3128", "0.0.0.0/0"} {
		r, ok := Parse(s)
		if !ok {
			t.Fatalf("parse %q", s)
		}
		if s == "0.0.0.0/0" {
			continue
		}
		b.Add(r)
	}
	set := b.Build()
	if set.Len() != 5 { // 10/8, 192.168.1.5-6, 1.2.3.4-9, 5.6.7.8, 2001:db8::/32
		t.Fatalf("len %d: %+v", set.Len(), set.Ranges())
	}
	in := []string{"10.255.255.255", "10.0.0.0", "192.168.1.6", "1.2.3.9", "5.6.7.8", "2001:db8:ffff::1", "::ffff:10.2.3.4"}
	out := []string{"11.0.0.0", "9.255.255.255", "192.168.1.7", "1.2.3.10", "2001:db9::", "::1", "0.0.0.0"}
	for _, s := range in {
		if !set.Contains(netip.MustParseAddr(s)) {
			t.Errorf("%s should be in", s)
		}
	}
	for _, s := range out {
		if set.Contains(netip.MustParseAddr(s)) {
			t.Errorf("%s should be out", s)
		}
	}
}

func TestPrefixEdges(t *testing.T) {
	for _, c := range []struct {
		p      string
		lo, hi string
	}{
		{"0.0.0.0/0", "0.0.0.0", "255.255.255.255"},
		{"::/0", "::", "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff"},
		{"2001:db8::/64", "2001:db8::", "2001:db8::ffff:ffff:ffff:ffff"},
		{"2001:db8::/63", "2001:db8::", "2001:db8:0:1:ffff:ffff:ffff:ffff"},
		{"1.2.3.4/32", "1.2.3.4", "1.2.3.4"},
	} {
		r := PrefixRange(netip.MustParsePrefix(c.p))
		if r.Lo != FromAddr(netip.MustParseAddr(c.lo)) || r.Hi != FromAddr(netip.MustParseAddr(c.hi)) {
			t.Errorf("%s: got %+v", c.p, r)
		}
	}
}

// Property test: Contains agrees with a brute-force scan over random ranges
// (IPv4 and IPv6, including boundaries).
func TestContainsMatchesBruteForce(t *testing.T) {
	rnd := rand.New(rand.NewSource(7))
	var b Builder
	var raw []Range
	for i := 0; i < 400; i++ {
		var p netip.Prefix
		if i%3 == 0 {
			a := netip.AddrFrom16([16]byte{0x20, 0x01, 0x0d, 0xb8, byte(rnd.Intn(4)), byte(rnd.Intn(256))})
			p = netip.PrefixFrom(a, 40+rnd.Intn(24))
		} else {
			a := netip.AddrFrom4([4]byte{byte(10 + rnd.Intn(3)), byte(rnd.Intn(256)), byte(rnd.Intn(256)), byte(rnd.Intn(256))})
			p = netip.PrefixFrom(a, 16+rnd.Intn(17))
		}
		r := PrefixRange(p)
		raw = append(raw, r)
		b.Add(r)
	}
	set := b.Build()
	brute := func(u U128) bool {
		for _, r := range raw {
			if !u.less(r.Lo) && !r.Hi.less(u) {
				return true
			}
		}
		return false
	}
	probe := func(u U128) {
		if set.ContainsU(u) != brute(u) {
			t.Fatalf("mismatch at %+v", u)
		}
	}
	for _, r := range raw {
		probe(r.Lo)
		probe(r.Hi)
		if lo, ok := r.Lo.dec(); ok {
			probe(lo)
		}
		if hi, ok := r.Hi.inc(); ok {
			probe(hi)
		}
	}
	for i := 0; i < 20000; i++ {
		a := netip.AddrFrom4([4]byte{byte(9 + rnd.Intn(5)), byte(rnd.Intn(256)), byte(rnd.Intn(256)), byte(rnd.Intn(256))})
		probe(FromAddr(a))
	}
	if got := len(set.Ranges()); got != set.Len() {
		t.Fatalf("Ranges() %d vs Len %d", got, set.Len())
	}
}

func TestV6RangeCoveringV4(t *testing.T) {
	var b Builder
	r, _ := Parse("::/0")
	b.Add(r)
	set := b.Build()
	if !set.Contains(netip.MustParseAddr("8.8.8.8")) || !set.Contains(netip.MustParseAddr("2001:db8::1")) {
		t.Fatal("::/0 must contain IPv4 and IPv6")
	}
}

type tagged struct {
	r   Range
	tag int
}

// Flatten agrees with "innermost / latest-starting range wins" brute force.
func TestFlattenMatchesBruteForce(t *testing.T) {
	rnd := rand.New(rand.NewSource(3))
	for round := 0; round < 200; round++ {
		var in []tagged
		for i := 0; i < 1+rnd.Intn(12); i++ {
			lo := uint64(rnd.Intn(200))
			hi := lo + uint64(rnd.Intn(60))
			in = append(in, tagged{Range{U128{0, lo}, U128{0, hi}}, i})
		}
		orig := append([]tagged(nil), in...)
		out := Flatten(in, func(x *tagged) *Range { return &x.r })
		for i := 1; i < len(out); i++ {
			if !out[i-1].r.Hi.less(out[i].r.Lo) {
				t.Fatalf("overlapping output: %+v", out)
			}
		}
		for a := uint64(0); a < 270; a++ {
			// brute force: among ranges containing a, the one with the
			// greatest start wins; ties -> the narrower; then the later.
			want := -1
			var best Range
			for _, x := range orig {
				if x.r.Lo.Lo <= a && a <= x.r.Hi.Lo {
					if want < 0 || x.r.Lo.Lo > best.Lo.Lo || (x.r.Lo.Lo == best.Lo.Lo && x.r.Hi.Lo <= best.Hi.Lo) {
						want, best = x.tag, x.r
					}
				}
			}
			got := -1
			for _, x := range out {
				if x.r.Lo.Lo <= a && a <= x.r.Hi.Lo {
					got = x.tag
				}
			}
			if got != want {
				t.Fatalf("round %d addr %d: got %d want %d; in %+v; out %+v", round, a, got, want, orig, out)
			}
		}
	}
}
