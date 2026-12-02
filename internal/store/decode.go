package store

import (
	"html"
	"strings"
	"unicode/utf8"
)

// maxDecode bounds how much of an input is normalised per request.
const maxDecode = 8 << 10

// decodeForms returns s lower-cased plus the forms an attacker's encoding
// hides behind: percent-decoding repeated up to three times (lenient: one
// bad escape doesn't abort it, %uXXXX and '+' included), HTML entities,
// fullwidth ASCII folded, NULs dropped, SQL comments and whitespace runs
// collapsed to one space. Duplicates are removed. Idea from GuardianWAF's
// sanitizer/normalize.go (MIT); this implementation is our own.
func decodeForms(s string) []string {
	if len(s) > maxDecode {
		s = s[:maxDecode]
	}
	s = strings.ToLower(s)
	out := []string{s}
	add := func(x string) {
		for _, o := range out {
			if o == x {
				return
			}
		}
		out = append(out, x)
	}
	cur := s
	for i := 0; i < 3; i++ {
		next := percentDecode(cur)
		if next == cur {
			break
		}
		cur = next
		add(cur)
	}
	if strings.ContainsRune(cur, '&') {
		cur = strings.ToLower(html.UnescapeString(cur))
	}
	add(squash(cur))
	return out
}

func unhex(c byte) (byte, bool) {
	switch {
	case '0' <= c && c <= '9':
		return c - '0', true
	case 'a' <= c && c <= 'f':
		return c - 'a' + 10, true
	case 'A' <= c && c <= 'F':
		return c - 'A' + 10, true
	}
	return 0, false
}

// percentDecode decodes %XX, %uXXXX and '+' and leaves anything invalid as is.
func percentDecode(s string) string {
	if !strings.ContainsAny(s, "%+") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c == '+':
			b.WriteByte(' ')
		case c == '%' && i+5 < len(s) && (s[i+1] == 'u' || s[i+1] == 'U'):
			var r rune
			ok := true
			for _, h := range []byte(s[i+2 : i+6]) {
				v, good := unhex(h)
				ok = ok && good
				r = r<<4 | rune(v)
			}
			if !ok {
				b.WriteByte(c)
				continue
			}
			b.WriteRune(r)
			i += 5
		case c == '%' && i+2 < len(s):
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if !ok1 || !ok2 {
				b.WriteByte(c)
				continue
			}
			b.WriteByte(hi<<4 | lo)
			i += 2
		default:
			b.WriteByte(c)
		}
	}
	return strings.ToLower(b.String())
}

// squash folds fullwidth ASCII, drops NULs and turns SQL comments and
// whitespace runs into single spaces.
func squash(s string) string {
	s = strings.ReplaceAll(s, "/**/", " ")
	var b strings.Builder
	b.Grow(len(s))
	space := false
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		i += n
		if r >= 0xFF01 && r <= 0xFF5E { // fullwidth ！..～
			r -= 0xFEE0
		}
		switch r {
		case 0:
			continue
		case ' ', '\t', '\n', '\r', '\v', '\f':
			if !space {
				b.WriteByte(' ')
			}
			space = true
			continue
		}
		space = false
		if r < utf8.RuneSelf {
			b.WriteByte(byte(r))
		} else {
			b.WriteRune(r)
		}
	}
	return strings.ToLower(b.String())
}
