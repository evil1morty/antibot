package feeds

import (
	"context"
	"fmt"
	"regexp"
	"strings"

	"github.com/evil1morty/antibot/internal/ipset"
	"github.com/evil1morty/antibot/internal/tcpfp"
)

type Feed struct {
	Name, Kind, Format, URL, Category, Param, Origin string
	Score, RefreshHours                              int
	Enabled                                          bool
	LastSuccess, ETag, LastModified                  string
}

type ASNRange struct {
	R       ipset.Range
	ASN     int
	CC, Org string
}

type ASNScore struct {
	ASN  int
	Note string
}

type Bot struct {
	ExtID, Name, URL string
	Categories       []string
	Patterns         []string
	Negate           []string
	VerifyFeeds      []string
	VerifyDNS        []string
}

type Fingerprint struct {
	JA4, JA4Stable, JA3, JA4T, H2, Client, Family, Kind, UserAgent, Note string
	HeaderOrder                                                          string
	Allow                                                                bool
}

type Result struct {
	Ranges       []ipset.Range
	ASNRanges    []ASNRange
	ASNs         []ASNScore
	Bots         []Bot
	BotFeeds     []Feed
	Fingerprints []Fingerprint
	TCPSigs      []tcpfp.Signature
	ChildRanges  map[string][]ipset.Range
	Traps        []Trap
	Geo          []GeoRange
	TZ           []TZCountry
}

type Trap struct {
	Pattern, Match string
}

func (r Result) Count() int {
	return len(r.Ranges) + len(r.ASNRanges) + len(r.ASNs) + len(r.Bots) + len(r.Fingerprints) + len(r.TCPSigs) + len(r.Traps) + len(r.Geo) + len(r.TZ)
}

type Env struct {
	Ctx           context.Context
	Fetch         *Fetcher
	VerifyExclude []string
}

type parser func(env Env, f Feed, body []byte) (Result, error)

var parsers = map[string]parser{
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

	"arcjet":              parseArcjet,
	"matomo":              parseMatomo,
	"ai-robots":           parseAIRobots,
	"crawler-user-agents": parseCrawlerUA,
	"regex-lines":         parseRegexLines,
	"literal-lines":       parseLiteralLines,
	"ipverse-bots":        parseIpverseBots,
	"trap-lines":          parseTrapLines,
	"crowdsec-tech":       parseTechProbing,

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

	"p0f":        parseP0f,
	"satori-tcp": parseSatoriTCP,
	"satori-ua":  parseSatoriUA,
}

func Parse(env Env, f Feed, body []byte) (Result, error) {
	p, ok := parsers[f.Format]
	if !ok {
		return Result{}, fmt.Errorf("unknown format %q", f.Format)
	}
	return p(env, f, body)
}

func NormCategory(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	return strings.Join(strings.FieldsFunc(s, func(r rune) bool { return r == ' ' || r == '_' || r == '/' }), "-")
}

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
