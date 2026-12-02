package fp

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"

	"golang.org/x/net/http2/hpack"
)

// HTTPFingerprint describes the client's HTTP layer on one connection.
type HTTPFingerprint struct {
	Proto string `json:"proto"` // "h2" or "h1"
	// Akamai is the Akamai HTTP/2 fingerprint:
	// SETTINGS|WINDOW_UPDATE|PRIORITY|pseudo-header order. Empty for h1.
	Akamai      string   `json:"akamai,omitempty"`
	PseudoOrder string   `json:"pseudo_order,omitempty"`
	HeaderOrder []string `json:"header_order"` // first request, lower-case, wire order
	// FetchMode is the first request's Sec-Fetch-Mode ("navigate", "cors",
	// ...; "" if absent). Header order differs by request type.
	FetchMode string `json:"fetch_mode,omitempty"`
	// HeadersPrio is the first HEADERS frame's priority block
	// "exclusive:dependency:weight" ("" when the flag is absent). Chrome
	// sends one (weight 220/256), Firefox 22/42, Safari none. Recorded, not
	// yet scored: kept out of the Akamai string so tuples stay comparable.
	HeadersPrio string `json:"headers_prio,omitempty"`
	Partial     bool   `json:"partial,omitempty"`
}

const (
	h2Preface = "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"
	maxSniff  = 64 << 10
	maxPrios  = 32
)

// Sniffer passively parses the start of a decrypted client stream. Feed it
// every chunk read from the connection until it reports done. It is not
// safe for concurrent use (a connection has a single reader).
type Sniffer struct {
	buf  []byte
	off  int
	done bool

	settings     string
	haveSettings bool
	wu           uint32
	haveWU       bool
	prios        []string
	block        []byte
	inHeaders    bool
	headersPrio  string
}

// Feed consumes p. It returns the fingerprint and true once finished
// (including partial results on malformed or oversized input).
func (s *Sniffer) Feed(p []byte) (*HTTPFingerprint, bool) {
	if s.done {
		return nil, true
	}
	s.buf = append(s.buf, p...)
	if len(s.buf) > maxSniff {
		return s.finish(&HTTPFingerprint{Proto: s.proto(), Partial: true})
	}
	if len(s.buf) < len(h2Preface) && strings.HasPrefix(h2Preface, string(s.buf)) {
		return nil, false
	}
	if !bytes.HasPrefix(s.buf, []byte(h2Preface)) {
		return s.feedH1()
	}
	if s.off == 0 {
		s.off = len(h2Preface)
	}
	return s.feedH2()
}

func (s *Sniffer) proto() string {
	if bytes.HasPrefix(s.buf, []byte(h2Preface)) {
		return "h2"
	}
	return "h1"
}

func (s *Sniffer) finish(f *HTTPFingerprint) (*HTTPFingerprint, bool) {
	s.done = true
	s.buf, s.block, s.prios = nil, nil, nil
	return f, true
}

func (s *Sniffer) feedH1() (*HTTPFingerprint, bool) {
	end := bytes.Index(s.buf, []byte("\r\n\r\n"))
	if end < 0 {
		return nil, false
	}
	lines := strings.Split(string(s.buf[:end]), "\r\n")
	f := &HTTPFingerprint{Proto: "h1"}
	for _, ln := range lines[1:] {
		if i := strings.IndexByte(ln, ':'); i > 0 {
			name := strings.ToLower(strings.TrimSpace(ln[:i]))
			f.HeaderOrder = append(f.HeaderOrder, name)
			if name == "sec-fetch-mode" {
				f.FetchMode = strings.ToLower(strings.TrimSpace(ln[i+1:]))
			}
		}
	}
	return s.finish(f)
}

func (s *Sniffer) feedH2() (*HTTPFingerprint, bool) {
	for {
		if len(s.buf)-s.off < 9 {
			return nil, false
		}
		h := s.buf[s.off:]
		length := int(h[0])<<16 | int(h[1])<<8 | int(h[2])
		typ, flags := h[3], h[4]
		sid := binary.BigEndian.Uint32(h[5:9]) & 0x7fffffff
		if len(h)-9 < length {
			return nil, false
		}
		payload := h[9 : 9+length]
		s.off += 9 + length

		switch typ {
		case 0x4: // SETTINGS
			if flags&0x1 == 0 && !s.haveSettings && length%6 == 0 {
				var parts []string
				for i := 0; i+6 <= length; i += 6 {
					id := binary.BigEndian.Uint16(payload[i:])
					val := binary.BigEndian.Uint32(payload[i+2:])
					if isGreaseSetting(id) {
						continue // random per connection (Chrome)
					}
					parts = append(parts, fmt.Sprintf("%d:%d", id, val))
				}
				s.settings, s.haveSettings = strings.Join(parts, ";"), true
			}
		case 0x8: // WINDOW_UPDATE
			if sid == 0 && !s.haveWU && length == 4 {
				s.wu, s.haveWU = binary.BigEndian.Uint32(payload)&0x7fffffff, true
			}
		case 0x2: // PRIORITY
			if length == 5 && len(s.prios) < maxPrios {
				dep := binary.BigEndian.Uint32(payload) & 0x7fffffff
				excl := payload[0] >> 7
				s.prios = append(s.prios, fmt.Sprintf("%d:%d:%d:%d", sid, excl, dep, int(payload[4])+1))
			}
		case 0x1: // HEADERS
			if s.inHeaders {
				return s.finish(&HTTPFingerprint{Proto: "h2", Partial: true})
			}
			p := payload
			if flags&0x8 != 0 { // PADDED
				if len(p) < 1 || int(p[0]) > len(p)-1 {
					return s.finish(&HTTPFingerprint{Proto: "h2", Partial: true})
				}
				p = p[1 : len(p)-int(p[0])]
			}
			if flags&0x20 != 0 { // PRIORITY
				if len(p) < 5 {
					return s.finish(&HTTPFingerprint{Proto: "h2", Partial: true})
				}
				s.headersPrio = fmt.Sprintf("%d:%d:%d", p[0]>>7, binary.BigEndian.Uint32(p)&0x7fffffff, int(p[4])+1)
				p = p[5:]
			}
			s.block = append(s.block[:0], p...)
			s.inHeaders = true
			if flags&0x4 != 0 {
				return s.finish(s.h2Result())
			}
		case 0x9: // CONTINUATION
			if s.inHeaders {
				s.block = append(s.block, payload...)
				if flags&0x4 != 0 {
					return s.finish(s.h2Result())
				}
			}
		}
	}
}

func (s *Sniffer) h2Result() *HTTPFingerprint {
	f := &HTTPFingerprint{Proto: "h2", HeadersPrio: s.headersPrio}
	var pseudo []string
	seen := map[string]bool{}
	dec := hpack.NewDecoder(4096, func(hf hpack.HeaderField) {
		if strings.HasPrefix(hf.Name, ":") {
			switch hf.Name {
			case ":method", ":authority", ":scheme", ":path":
				if seen[hf.Name] { // invalid request: don't let it shape the fingerprint
					f.Partial = true
					return
				}
				seen[hf.Name] = true
				pseudo = append(pseudo, hf.Name[1:2])
			}
			return
		}
		if len(f.HeaderOrder) >= maxHeaderOrder {
			f.Partial = true
			return
		}
		f.HeaderOrder = append(f.HeaderOrder, hf.Name)
		if hf.Name == "sec-fetch-mode" {
			f.FetchMode = strings.ToLower(hf.Value)
		}
	})
	dec.SetMaxStringLength(16 << 10)
	if _, err := dec.Write(s.block); err != nil {
		f.Partial = true
	}
	f.PseudoOrder = strings.Join(pseudo, ",")

	wu := "00"
	if s.haveWU {
		wu = fmt.Sprint(s.wu)
	}
	pr := "0"
	if len(s.prios) > 0 {
		pr = strings.Join(s.prios, ",")
	}
	f.Akamai = s.settings + "|" + wu + "|" + pr + "|" + f.PseudoOrder
	if len(f.Akamai) > maxAkamai {
		f.Akamai, f.Partial = f.Akamai[:maxAkamai], true
	}
	return f
}

const maxHeaderOrder, maxAkamai = 64, 512
