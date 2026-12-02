// Package ipset is a compact, immutable set of IP ranges (IPv4 stored as
// IPv4-mapped IPv6) with O(log n) lookups, built for millions of entries.
package ipset

import (
	"encoding/binary"
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// U128 is an IPv6 address (or IPv4-mapped) as two words.
type U128 struct{ Hi, Lo uint64 }

func (a U128) less(b U128) bool { return a.Hi < b.Hi || (a.Hi == b.Hi && a.Lo < b.Lo) }

func (a U128) inc() (U128, bool) {
	if a.Lo == ^uint64(0) {
		if a.Hi == ^uint64(0) {
			return a, false
		}
		return U128{a.Hi + 1, 0}, true
	}
	return U128{a.Hi, a.Lo + 1}, true
}

func (a U128) dec() (U128, bool) {
	if a.Lo == 0 {
		if a.Hi == 0 {
			return a, false
		}
		return U128{a.Hi - 1, ^uint64(0)}, true
	}
	return U128{a.Hi, a.Lo - 1}, true
}

// FromAddr converts an address (IPv4 becomes ::ffff:a.b.c.d).
func FromAddr(a netip.Addr) U128 {
	b := a.Unmap().As16()
	if a.Unmap().Is4() {
		b = netip.AddrFrom16(a.Unmap().As16()).As16()
	}
	return U128{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}
}

// Bytes encodes a as 16 bytes (for storage).
func (a U128) Bytes() []byte {
	b := make([]byte, 16)
	binary.BigEndian.PutUint64(b[:8], a.Hi)
	binary.BigEndian.PutUint64(b[8:], a.Lo)
	return b
}

// FromBytes decodes 16 bytes.
func FromBytes(b []byte) (U128, error) {
	if len(b) != 16 {
		return U128{}, errors.New("ipset: need 16 bytes")
	}
	return U128{binary.BigEndian.Uint64(b[:8]), binary.BigEndian.Uint64(b[8:])}, nil
}

// Range is an inclusive address range.
type Range struct{ Lo, Hi U128 }

// PrefixRange converts a prefix.
func PrefixRange(p netip.Prefix) Range {
	p = p.Masked()
	a := p.Addr().Unmap()
	bits := p.Bits()
	if a.Is4() {
		bits += 96
	}
	lo := FromAddr(a)
	hi := lo
	host := 128 - bits
	switch {
	case host >= 128:
		hi = U128{^uint64(0), ^uint64(0)}
	case host >= 64:
		hi.Lo = ^uint64(0)
		hi.Hi |= (uint64(1) << (host - 64)) - 1
		if host == 64 {
			hi.Hi = lo.Hi
		}
	case host > 0:
		hi.Lo |= (uint64(1) << host) - 1
	}
	return Range{lo, hi}
}

// Parse accepts "1.2.3.4", "1.2.3.0/24", "2001:db8::/32", "1.2.3.4-1.2.3.9",
// "1.2.3.4:8080" and "http://1.2.3.4:8080". ok is false for anything else.
func Parse(s string) (Range, bool) {
	s = strings.TrimSpace(s)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if i := strings.IndexByte(s, '@'); i >= 0 {
		s = s[i+1:]
	}
	if s == "" {
		return Range{}, false
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return Range{}, false
		}
		return PrefixRange(p), true
	}
	if i := strings.IndexByte(s, '-'); i > 0 {
		a, err1 := netip.ParseAddr(strings.TrimSpace(s[:i]))
		b, err2 := netip.ParseAddr(strings.TrimSpace(s[i+1:]))
		if err1 != nil || err2 != nil || a.Unmap().Is4() != b.Unmap().Is4() {
			return Range{}, false
		}
		r := Range{FromAddr(a), FromAddr(b)}
		if r.Hi.less(r.Lo) {
			return Range{}, false
		}
		return r, true
	}
	if a, err := netip.ParseAddr(s); err == nil {
		u := FromAddr(a)
		return Range{u, u}, true
	}
	if ap, err := netip.ParseAddrPort(s); err == nil {
		u := FromAddr(ap.Addr())
		return Range{u, u}, true
	}
	return Range{}, false
}

// Builder accumulates ranges.
type Builder struct{ r []Range }

// Add appends a range.
func (b *Builder) Add(r Range) { b.r = append(b.r, r) }

// Len is the number of ranges added so far.
func (b *Builder) Len() int { return len(b.r) }

// Build sorts and merges overlapping/adjacent ranges.
func (b *Builder) Build() *Set {
	r := b.r
	b.r = nil
	slices.SortFunc(r, func(x, y Range) int {
		if x.Lo.less(y.Lo) {
			return -1
		}
		if y.Lo.less(x.Lo) {
			return 1
		}
		return 0
	})
	out := r[:0]
	for _, x := range r {
		if n := len(out); n > 0 {
			last := &out[n-1]
			next, ok := last.Hi.inc()
			if !ok || !next.less(x.Lo) { // overlaps or adjacent
				if last.Hi.less(x.Hi) {
					last.Hi = x.Hi
				}
				continue
			}
		}
		out = append(out, x)
	}
	// IPv4 (::ffff:0:0/96) ranges are stored as uint32 pairs: 8 bytes
	// instead of 32 for the bulk of every list.
	s := &Set{}
	for _, x := range out {
		if isV4(x.Lo) && isV4(x.Hi) {
			s.v4 = append(s.v4, r4{uint32(x.Lo.Lo), uint32(x.Hi.Lo)})
		} else {
			s.v6 = append(s.v6, x)
		}
	}
	s.v4, s.v6 = slices.Clip(s.v4), slices.Clip(s.v6)
	return s
}

const v4Hi, v4Mark = 0, 0xffff << 32

func isV4(u U128) bool { return u.Hi == v4Hi && u.Lo>>32 == 0xffff }

type r4 struct{ lo, hi uint32 }

// Set is immutable and safe for concurrent use.
type Set struct {
	v4 []r4
	v6 []Range
}

// Len is the number of merged ranges.
func (s *Set) Len() int {
	if s == nil {
		return 0
	}
	return len(s.v4) + len(s.v6)
}

// Ranges returns the merged ranges (allocates; for storage, not lookups).
func (s *Set) Ranges() []Range {
	if s == nil {
		return nil
	}
	out := make([]Range, 0, s.Len())
	for _, x := range s.v4 {
		out = append(out, Range{U128{0, v4Mark | uint64(x.lo)}, U128{0, v4Mark | uint64(x.hi)}})
	}
	return append(out, s.v6...)
}

// Contains reports whether a is in the set.
func (s *Set) Contains(a netip.Addr) bool {
	if s == nil || !a.IsValid() {
		return false
	}
	return s.ContainsU(FromAddr(a))
}

// ContainsU is Contains for a pre-converted address.
func (s *Set) ContainsU(u U128) bool {
	if s == nil {
		return false
	}
	if isV4(u) {
		v := uint32(u.Lo)
		i, _ := slices.BinarySearchFunc(s.v4, v, func(r r4, t uint32) int {
			if t < r.lo {
				return 1
			}
			return -1
		})
		if i > 0 && v <= s.v4[i-1].hi {
			return true
		}
		if len(s.v6) == 0 {
			return false
		}
		// fall through: a v6 range may span IPv4-mapped space (::/0, ::ffff:0:0/96)
	}
	i, _ := slices.BinarySearchFunc(s.v6, u, func(r Range, t U128) int {
		if t.less(r.Lo) {
			return 1
		}
		return -1
	})
	return i > 0 && !s.v6[i-1].Hi.less(u)
}

// Flatten turns ranges that may nest or overlap into sorted,
// non-overlapping segments. Inside a nested range the inner one wins; on a
// partial overlap the later-starting one does. rng gives access to each
// element's range; segments are copies of the winning element.
func Flatten[T any](in []T, rng func(*T) *Range) []T {
	slices.SortStableFunc(in, func(a, b T) int {
		ra, rb := rng(&a), rng(&b)
		switch {
		case ra.Lo.less(rb.Lo):
			return -1
		case rb.Lo.less(ra.Lo):
			return 1
		case rb.Hi.less(ra.Hi): // same start: outer first
			return -1
		case ra.Hi.less(rb.Hi):
			return 1
		}
		return 0
	})
	out := make([]T, 0, len(in))
	var stack []T
	var cur U128  // first address not emitted yet
	done := false // cur overflowed past the top of the address space
	emit := func(lo, hi U128, v T) {
		if done || hi.less(lo) {
			return
		}
		*rng(&v) = Range{lo, hi}
		out = append(out, v)
	}
	pop := func() {
		top := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		hi := rng(&top).Hi
		if done || hi.less(cur) { // already covered by a later range
			return
		}
		emit(cur, hi, top)
		if n, ok := hi.inc(); ok {
			cur = n
		} else {
			done = true
		}
	}
	for _, x := range in {
		r := *rng(&x)
		for len(stack) > 0 && rng(&stack[len(stack)-1]).Hi.less(r.Lo) {
			pop()
		}
		if len(stack) > 0 {
			if lo, ok := r.Lo.dec(); ok {
				emit(cur, lo, stack[len(stack)-1])
			}
		}
		cur, done = r.Lo, false
		stack = append(stack, x)
	}
	for len(stack) > 0 {
		pop()
	}
	return slices.Clip(out)
}
