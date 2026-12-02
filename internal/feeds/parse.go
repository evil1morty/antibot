package feeds

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"antibot/internal/ipset"
	"antibot/internal/tcpfp"
)

// Feed is a row of the feeds table.
type Feed struct {
	Name, Kind, Format, URL, Category, Param, Origin string
	Score, RefreshHours                              int
	Enabled                                          bool
	LastSuccess, ETag, LastModified                  string
}

// ASNRange is one ip2asn row.
type ASNRange struct {
	R       ipset.Range
	ASN     int
	CC, Org string
}

// ASNScore is one ASN reputation row.
type ASNScore struct {
	ASN  int
	Note string
}

// Bot is one catalogue entry.
type Bot struct {
	ExtID, Name, URL string
	Categories       []string
	Patterns         []string
	Negate           []string
	VerifyFeeds      []string // feed names
	VerifyDNS        []string // PTR suffixes
}

// Fingerprint is a known TLS/HTTP2 signature.
type Fingerprint struct {
	JA4, JA4Stable, JA3, JA4T, H2, Client, Family, Kind, UserAgent, Note string
	HeaderOrder                                                          string
	Allow                                                                bool // also seed the allowlist
}

// Result is what a parser produced.
type Result struct {
	Ranges       []ipset.Range
	ASNRanges    []ASNRange
	ASNs         []ASNScore
	Bots         []Bot
	BotFeeds     []Feed // verification feeds discovered in a bot catalogue
	Fingerprints []Fingerprint
	TCPSigs      []tcpfp.Signature
	ChildRanges  map[string][]ipset.Range // bot verification lists carried inline (format "child" feeds)
	Traps        []Trap
	Geo          []GeoRange
	TZ           []TZCountry
}

// Trap is a probe pattern (trap_paths row).
type Trap struct {
	Pattern, Match string // match: prefix | suffix | contains
}

// Count is the number of records parsed.
func (r Result) Count() int {
	return len(r.Ranges) + len(r.ASNRanges) + len(r.ASNs) + len(r.Bots) + len(r.Fingerprints) + len(r.TCPSigs) + len(r.Traps) + len(r.Geo) + len(r.TZ)
}

// Env gives parsers what they need beyond the body.
type Env struct {
	Ctx           context.Context
	Fetch         *Fetcher
	VerifyExclude []string // URL substrings never used for bot verification
}

type parser func(env Env, f Feed, body []byte) (Result, error)

// parsers maps feeds.format to its parser.
var parsers = map[string]parser{
	// IP and ASN lists (iplists.go, ipverse.go, crowdsec.go, geo.go)
	"auto":           parseAuto,
	"ipsum":          parseIPsum,
	"ip2asn":         parseIP2ASN,
	"asn-csv":        parseASNCSV,
	"asn-json":       parseASNJSON,
	"ipverse-asmeta": parseIpverseASMeta,
	"crowdsec":       parseCrowdSec,
	"geo-tar":        parseGeoTar,
	"zonetab":        parseZoneTab,
	"tz-backward":    parseTZBackward,

	// Bot catalogues and traps (botlists.go, ipverse.go)
	"arcjet":              parseArcjet,
	"matomo":              parseMatomo,
	"ai-robots":           parseAIRobots,
	"crawler-user-agents": parseCrawlerUA,
	"regex-lines":         parseRegexLines,
	"literal-lines":       parseLiteralLines,
	"ipverse-bots":        parseIpverseBots,
	"trap-lines":          parseTrapLines,

	// TLS fingerprints (fingerprints.go, ja3.go, ja3er.go, ja4db.go, peet.go, recordings.go)
	"foxio-ja4":        parseFoxIO,
	"curl-impersonate": parseCurlImpersonate,
	"pqcrypta":         parsePQCrypta,
	"sslbl-ja3":        parseSSLBLJA3,
	"trisul-ja3":       parseTrisulJA3,
	"salesforce-ja3":   parseHashDescCSV,
	"ja3er-uas":        parseJA3erUAs,
	"ja4db":            parseJA4DB,
	"peet-tar":         parsePeetTar,
	"recordings":       parseRecordings,

	// TCP/OS signatures (tcp.go)
	"p0f":        parseP0f,
	"satori-tcp": parseSatoriTCP,
	"satori-ua":  parseSatoriUA,
}

// Parse runs the feed's format parser.
func Parse(env Env, f Feed, body []byte) (Result, error) {
	p, ok := parsers[f.Format]
	if !ok {
		return Result{}, fmt.Errorf("unknown format %q", f.Format)
	}
	return p(env, f, body)
}

// NormCategory lower-cases and hyphenates a category name.
func NormCategory(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '_' || r == '/' }), "-")
}

// ---------------------------------------------------------------- IP lists

// ---------------------------------------------------------------- ASN

// ---------------------------------------------------------------- bots

var slugRe = regexp.MustCompile(`[^a-z0-9]+`)

func slug(s string) string {
	s = strings.TrimPrefix(strings.TrimPrefix(strings.ToLower(s), "https://"), "http://")
	s = strings.Trim(slugRe.ReplaceAllString(s, "-"), "-")
	if len(s) > 80 {
		s = s[:80]
	}
	return s
}

func excluded(url string, ex []string) bool {
	for _, e := range ex {
		if e != "" && strings.Contains(url, e) {
			return true
		}
	}
	return false
}

// ---------------------------------------------------------------- fingerprints

// ---------------------------------------------------------------- research-pass formats

// ---------------------------------------------------------------- JA3 catalogues
