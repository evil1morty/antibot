package feeds

import (
	"bufio"
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/netip"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"antibot/internal/fp"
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

var parsers = map[string]parser{
	"auto":                parseAuto,
	"ipsum":               parseIPsum,
	"ip2asn":              parseIP2ASN,
	"asn-csv":             parseASNCSV,
	"arcjet":              parseArcjet,
	"matomo":              parseMatomo,
	"ai-robots":           parseAIRobots,
	"crawler-user-agents": parseCrawlerUA,
	"regex-lines":         parseRegexLines,
	"foxio-ja4":           parseFoxIO,
	"curl-impersonate":    parseCurlImpersonate,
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

func parseAuto(_ Env, _ Feed, body []byte) (Result, error) {
	t := bytes.TrimLeft(bytes.TrimPrefix(body, []byte("\xef\xbb\xbf")), " \t\r\n")
	if len(t) > 0 && (t[0] == '{' || t[0] == '[') {
		return Result{Ranges: jsonCIDRs(t)}, nil
	}
	var out []ipset.Range
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		ln := sc.Text()
		if i := strings.IndexAny(ln, "#;"); i >= 0 {
			ln = ln[:i]
		}
		f := strings.FieldsFunc(ln, func(r rune) bool { return r == ' ' || r == '\t' || r == ',' })
		if len(f) == 0 {
			continue
		}
		if r, ok := ipset.Parse(f[0]); ok {
			out = append(out, r)
		}
	}
	return Result{Ranges: out}, sc.Err()
}

// jsonCIDRs collects every string value that parses as an IP/CIDR from a
// JSON document or NDJSON stream.
func jsonCIDRs(b []byte) []ipset.Range {
	var out []ipset.Range
	var walk func(v any)
	walk = func(v any) {
		switch x := v.(type) {
		case string:
			if len(x) <= 64 && strings.ContainsAny(x, ".:") && !strings.Contains(x, "://") {
				if r, ok := ipset.Parse(x); ok {
					out = append(out, r)
				}
			}
		case []any:
			for _, e := range x {
				walk(e)
			}
		case map[string]any:
			for _, e := range x {
				walk(e)
			}
		}
	}
	for _, v := range jsonValues(b) {
		walk(v)
	}
	return out
}

func parseIPsum(_ Env, f Feed, body []byte) (Result, error) {
	min, _ := strconv.Atoi(f.Param)
	var out []ipset.Range
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		ln := sc.Text()
		if strings.HasPrefix(ln, "#") {
			continue
		}
		fs := strings.Fields(ln)
		if len(fs) < 2 {
			continue
		}
		if n, _ := strconv.Atoi(fs[1]); n < min {
			continue
		}
		if r, ok := ipset.Parse(fs[0]); ok {
			out = append(out, r)
		}
	}
	return Result{Ranges: out}, sc.Err()
}

// ---------------------------------------------------------------- ASN

func parseIP2ASN(_ Env, _ Feed, body []byte) (Result, error) {
	var out []ASNRange
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		fs := strings.SplitN(sc.Text(), "\t", 5)
		if len(fs) < 5 {
			continue
		}
		asn, err := strconv.Atoi(fs[2])
		if err != nil || asn == 0 {
			continue // 0 = not routed
		}
		lo, err1 := netip.ParseAddr(fs[0])
		hi, err2 := netip.ParseAddr(fs[1])
		if err1 != nil || err2 != nil {
			continue
		}
		out = append(out, ASNRange{R: ipset.Range{Lo: ipset.FromAddr(lo), Hi: ipset.FromAddr(hi)}, ASN: asn, CC: fs[3], Org: fs[4]})
	}
	return Result{ASNRanges: out}, sc.Err()
}

func parseASNCSV(_ Env, _ Feed, body []byte) (Result, error) {
	r := csv.NewReader(bytes.NewReader(body))
	r.FieldsPerRecord = -1
	var out []ASNScore
	for {
		rec, err := r.Read()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Result{}, err
		}
		if len(rec) == 0 {
			continue
		}
		n, err := strconv.Atoi(strings.TrimPrefix(strings.ToUpper(strings.TrimSpace(rec[0])), "AS"))
		if err != nil {
			continue // header
		}
		note := ""
		if len(rec) > 1 {
			note = rec[1]
		}
		out = append(out, ASNScore{ASN: n, Note: note})
	}
	return Result{ASNs: out}, nil
}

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

func parseArcjet(env Env, _ Feed, body []byte) (Result, error) {
	var in []struct {
		ID         string   `json:"id"`
		Categories []string `json:"categories"`
		URL        string   `json:"url"`
		Pattern    struct {
			Accepted  []string `json:"accepted"`
			Forbidden []string `json:"forbidden"`
		} `json:"pattern"`
		Verification []struct {
			Type    string   `json:"type"`
			Masks   []string `json:"masks"`
			Sources []struct {
				URL string `json:"url"`
			} `json:"sources"`
		} `json:"verification"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return Result{}, err
	}
	var res Result
	feedSeen := map[string]bool{}
	for _, b := range in {
		if len(b.Pattern.Accepted) == 0 {
			continue
		}
		bot := Bot{ExtID: b.ID, Name: b.ID, URL: b.URL, Patterns: b.Pattern.Accepted, Negate: b.Pattern.Forbidden}
		for _, c := range b.Categories {
			bot.Categories = append(bot.Categories, NormCategory(c))
		}
		for _, v := range b.Verification {
			switch v.Type {
			case "cidr", "ip":
				for _, s := range v.Sources {
					if s.URL == "" || excluded(s.URL, env.VerifyExclude) {
						continue
					}
					name := "arcjet-" + slug(s.URL)
					bot.VerifyFeeds = append(bot.VerifyFeeds, name)
					if !feedSeen[name] {
						feedSeen[name] = true
						res.BotFeeds = append(res.BotFeeds, Feed{Name: name, Kind: "bot_ip", Format: "auto", URL: s.URL, RefreshHours: 24, Origin: "arcjet", Enabled: true})
					}
				}
			case "dns":
				for _, m := range v.Masks {
					if i := strings.LastIndex(m, "*"); i >= 0 {
						m = m[i+1:]
					}
					if m = strings.ToLower(strings.TrimSpace(m)); strings.Count(m, ".") >= 2 {
						if !strings.HasPrefix(m, ".") {
							m = "." + strings.TrimLeft(m, "-")
						}
						bot.VerifyDNS = append(bot.VerifyDNS, m)
					}
				}
			}
		}
		res.Bots = append(res.Bots, bot)
	}
	return res, nil
}

func parseMatomo(_ Env, _ Feed, body []byte) (Result, error) {
	var in []struct {
		Regex    string `yaml:"regex"`
		Name     string `yaml:"name"`
		Category string `yaml:"category"`
		URL      string `yaml:"url"`
	}
	if err := yaml.Unmarshal(body, &in); err != nil {
		return Result{}, err
	}
	var res Result
	seen := map[string]int{}
	for _, b := range in {
		if b.Regex == "" {
			continue
		}
		id := b.Name
		if n := seen[id]; n > 0 {
			id = fmt.Sprintf("%s#%d", b.Name, n)
		}
		seen[b.Name]++
		cat := NormCategory(b.Category)
		if cat == "" {
			cat = "crawler"
		}
		// device-detector matches case-insensitively after a non-letter boundary.
		pat := "(?i)(?:^|[^A-Z_-])(?:" + b.Regex + ")"
		res.Bots = append(res.Bots, Bot{ExtID: id, Name: b.Name, URL: b.URL, Categories: []string{cat}, Patterns: []string{pat}})
	}
	return res, nil
}

func parseAIRobots(_ Env, f Feed, body []byte) (Result, error) {
	var in map[string]struct {
		Operator string `json:"operator"`
		Function string `json:"function"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return Result{}, err
	}
	cat := f.Category
	if cat == "" {
		cat = "ai"
	}
	var res Result
	for k := range in {
		if strings.HasPrefix(k, "__") || strings.TrimSpace(k) == "" {
			continue
		}
		res.Bots = append(res.Bots, Bot{ExtID: k, Name: k, Categories: []string{cat}, Patterns: []string{"(?i)" + regexp.QuoteMeta(k)}})
	}
	return res, nil
}

func parseCrawlerUA(_ Env, f Feed, body []byte) (Result, error) {
	var in []struct {
		Pattern string   `json:"pattern"`
		URL     string   `json:"url"`
		Tags    []string `json:"tags"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return Result{}, err
	}
	var res Result
	for _, b := range in {
		if b.Pattern == "" {
			continue
		}
		cats := []string{f.Category}
		for _, t := range b.Tags {
			cats = append(cats, NormCategory(t))
		}
		res.Bots = append(res.Bots, Bot{ExtID: b.Pattern, Name: strings.ReplaceAll(b.Pattern, `\`, ""), URL: b.URL, Categories: cats, Patterns: []string{b.Pattern}})
	}
	return res, nil
}

func parseRegexLines(_ Env, f Feed, body []byte) (Result, error) {
	var res Result
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		p := strings.TrimSpace(sc.Text())
		if p == "" || strings.HasPrefix(p, "#") {
			continue
		}
		// nginx-ultimate-bad-bot-blocker: case-insensitive, word-bounded.
		res.Bots = append(res.Bots, Bot{ExtID: p, Name: strings.ReplaceAll(p, `\`, ""), Categories: []string{f.Category},
			Patterns: []string{`(?i)\b(?:` + p + `)\b`}})
	}
	return res, sc.Err()
}

// ---------------------------------------------------------------- fingerprints

func familyOf(name string) string {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "firefox"), strings.Contains(n, "gecko"), strings.Contains(n, "tor browser"):
		return "gecko"
	case strings.Contains(n, "safari"), strings.Contains(n, "webkit"):
		return "webkit"
	case strings.Contains(n, "chrom"), strings.Contains(n, "edge"), strings.Contains(n, "opera"), strings.Contains(n, "brave"):
		return "chromium"
	}
	return ""
}

func parseFoxIO(_ Env, _ Feed, body []byte) (Result, error) {
	r := csv.NewReader(bytes.NewReader(body))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil {
		return Result{}, err
	}
	if len(rows) < 2 {
		return Result{}, errors.New("empty csv")
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	get := func(rec []string, k string) string {
		if i, ok := col[k]; ok && i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}
	var res Result
	for _, rec := range rows[1:] {
		ja4, ja4t := get(rec, "ja4"), get(rec, "ja4t")
		if ja4 == "" && ja4t == "" {
			continue
		}
		app, lib, notes := get(rec, "application"), get(rec, "library"), get(rec, "notes")
		client := strings.TrimSpace(strings.Join([]string{app, lib}, " "))
		kind := "unknown"
		fam := familyOf(app)
		low := strings.ToLower(app + " " + notes)
		switch {
		case strings.Contains(low, "malware"), strings.Contains(low, "c2"), strings.Contains(low, "rat"), strings.Contains(low, "stealer"):
			kind = "malware"
		case fam != "" || strings.Contains(strings.ToLower(app), "browser"):
			kind = "browser"
		case app == "" && lib != "":
			kind = "library"
		case app != "":
			kind = "tool"
		}
		res.Fingerprints = append(res.Fingerprints, Fingerprint{JA4: ja4, JA4T: ja4t, Client: client, Family: fam, Kind: kind, Note: notes})
	}
	return res, nil
}

// TLS extension names used by curl-impersonate signature files.
var extIDs = map[string]uint16{
	"server_name": 0x0000, "status_request": 0x0005, "supported_groups": 0x000a, "ec_point_formats": 0x000b,
	"signature_algorithms": 0x000d, "application_layer_protocol_negotiation": 0x0010,
	"signed_certificate_timestamp": 0x0012, "padding": 0x0015, "extended_master_secret": 0x0017,
	"compress_certificate": 0x001b, "record_size_limit": 0x001c, "delegated_credentials": 0x0022,
	"session_ticket": 0x0023, "pre_shared_key": 0x0029, "early_data": 0x002a, "supported_versions": 0x002b,
	"psk_key_exchange_modes": 0x002d, "keyshare": 0x0033, "application_settings": 0x4469,
	"application_settings_new": 0x44cd, "trust_anchors": 0xca34, "encrypted_client_hello": 0xfe0d,
	"renegotiation_info": 0xff01, "GREASE": 0x0a0a,
}

var tlsVersions = map[string]uint16{
	"TLS_VERSION_1_3": 0x0304, "TLS_VERSION_1_2": 0x0303, "TLS_VERSION_1_1": 0x0302, "TLS_VERSION_1_0": 0x0301, "GREASE": 0x0a0a,
}

type sigFile struct {
	Browser struct {
		Name    string `yaml:"name"`
		OS      string `yaml:"os"`
		Version string `yaml:"version"`
	} `yaml:"browser"`
	Signature struct {
		HTTP2 struct {
			Frames []struct {
				Type     string `yaml:"frame_type"`
				StreamID uint32 `yaml:"stream_id"`
				Settings []struct {
					Key   uint16 `yaml:"key"`
					Value uint32 `yaml:"value"`
				} `yaml:"settings"`
				Increment     uint32   `yaml:"window_size_increment"`
				Headers       []string `yaml:"headers"`
				Pseudo        []string `yaml:"pseudo_headers"`
				Exclusive     *int     `yaml:"exclusive"`
				Dependency    uint32   `yaml:"stream_dependency"`
				Weight        int      `yaml:"weight"`
				PriorityExcl  *int     `yaml:"priority_exclusive"`
				PriorityDep   uint32   `yaml:"priority_stream_dependency"`
				PriorityWeigh int      `yaml:"priority_weight"`
			} `yaml:"frames"`
		} `yaml:"http2"`
		TLS struct {
			Ciphers    []any `yaml:"ciphersuites"`
			Extensions []struct {
				Type     string   `yaml:"type"`
				Versions []any    `yaml:"supported_versions"`
				SigAlgs  []uint16 `yaml:"sig_hash_algs"`
				ALPN     []string `yaml:"alpn_list"`
			} `yaml:"extensions"`
		} `yaml:"tls_client_hello"`
	} `yaml:"signature"`
}

func anyU16(v any, names map[string]uint16) (uint16, bool) {
	switch x := v.(type) {
	case int:
		return uint16(x), true
	case string:
		u, ok := names[x]
		return u, ok
	}
	return 0, false
}

// SignatureFingerprint computes JA4 + Akamai from a curl-impersonate file.
func SignatureFingerprint(b []byte) (Fingerprint, error) {
	var s sigFile
	if err := yaml.Unmarshal(b, &s); err != nil {
		return Fingerprint{}, err
	}
	var h fp.Hello
	for _, c := range s.Signature.TLS.Ciphers {
		if u, ok := anyU16(c, map[string]uint16{"GREASE": 0x0a0a}); ok {
			h.Ciphers = append(h.Ciphers, u)
		}
	}
	for _, e := range s.Signature.TLS.Extensions {
		id, ok := extIDs[e.Type]
		if !ok {
			return Fingerprint{}, fmt.Errorf("unknown extension %q", e.Type)
		}
		h.Extensions = append(h.Extensions, id)
		for _, v := range e.Versions {
			if u, ok := anyU16(v, tlsVersions); ok {
				h.Versions = append(h.Versions, u)
			}
		}
		if len(e.SigAlgs) > 0 {
			h.SigAlgs = e.SigAlgs
		}
		if len(e.ALPN) > 0 {
			h.ALPN = e.ALPN
		}
	}
	// "partial: true" files (newest profiles) list supported_versions and ALPN
	// without contents. Every browser sends TLS 1.3+1.2 and h2,http/1.1 there.
	for _, id := range h.Extensions {
		if id == 0x002b && len(h.Versions) == 0 {
			h.Versions = []uint16{0x0304, 0x0303}
		}
		if id == 0x0010 && len(h.ALPN) == 0 {
			h.ALPN = []string{"h2", "http/1.1"}
		}
	}
	if len(h.Ciphers) == 0 || len(h.Extensions) == 0 {
		return Fingerprint{}, errors.New("no client hello")
	}
	j := fp.Compute(h)

	var settings, prios, pseudo []string
	wu := "00"
	ua := ""
	for _, fr := range s.Signature.HTTP2.Frames {
		switch fr.Type {
		case "SETTINGS":
			for _, kv := range fr.Settings {
				if kv.Key&0x0f0f == 0x0a0a {
					continue // GREASE setting
				}
				settings = append(settings, fmt.Sprintf("%d:%d", kv.Key, kv.Value))
			}
		case "WINDOW_UPDATE":
			if fr.StreamID == 0 && wu == "00" {
				wu = strconv.FormatUint(uint64(fr.Increment), 10)
			}
		case "PRIORITY":
			excl := 0
			if fr.Exclusive != nil {
				excl = *fr.Exclusive
			}
			prios = append(prios, fmt.Sprintf("%d:%d:%d:%d", fr.StreamID, excl, fr.Dependency, fr.Weight))
		case "HEADERS":
			if pseudo == nil {
				for _, p := range fr.Pseudo {
					if len(p) > 1 {
						pseudo = append(pseudo, p[1:2])
					}
				}
				for _, hl := range fr.Headers {
					if k, v, ok := strings.Cut(hl, ": "); ok && strings.EqualFold(k, "user-agent") {
						ua = v
					}
				}
			}
		}
	}
	pr := "0"
	if len(prios) > 0 {
		pr = strings.Join(prios, ",")
	}
	h2 := ""
	if len(settings) > 0 {
		h2 = strings.Join(settings, ";") + "|" + wu + "|" + pr + "|" + strings.Join(pseudo, ",")
	}
	client := strings.TrimSpace(s.Browser.Name + " " + s.Browser.Version + " " + s.Browser.OS)
	return Fingerprint{JA4: j.Full, JA4Stable: j.Stable, H2: h2, Client: client, Family: familyOf(s.Browser.Name),
		Kind: "browser", UserAgent: ua}, nil
}

func parseCurlImpersonate(env Env, _ Feed, body []byte) (Result, error) {
	var list []struct {
		Name        string `json:"name"`
		DownloadURL string `json:"download_url"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return Result{}, fmt.Errorf("directory listing: %w", err)
	}
	var res Result
	var errs []string
	for _, f := range list {
		if !strings.HasSuffix(f.Name, ".yaml") || f.DownloadURL == "" {
			continue
		}
		got, err := env.Fetch.Get(env.Ctx, f.DownloadURL, "", "")
		if err != nil {
			errs = append(errs, f.Name+": "+err.Error())
			continue
		}
		fpr, err := SignatureFingerprint(got.Body)
		if err != nil {
			errs = append(errs, f.Name+": "+err.Error())
			continue
		}
		fpr.Note = f.Name
		res.Fingerprints = append(res.Fingerprints, fpr)
	}
	if len(res.Fingerprints) == 0 && len(errs) > 0 {
		return res, errors.New(strings.Join(errs, "; "))
	}
	return res, nil
}

// ---------------------------------------------------------------- research-pass formats

func init() {
	parsers["pqcrypta"] = parsePQCrypta
	parsers["asn-json"] = parseASNJSON
	parsers["literal-lines"] = parseLiteralLines
}

// parsePQCrypta reads the pqcrypta.com JA4 database (CC BY 4.0). Records
// whose label is inferred from a fingerprint family are stored as
// "unknown" so they never drive a decision on their own.
func parsePQCrypta(_ Env, f Feed, body []byte) (Result, error) {
	var in struct {
		Entries []struct {
			Hash           string `json:"hash"`
			Kind           string `json:"kind"`
			Tier           string `json:"tier"`
			Classification string `json:"classification"`
			Description    string `json:"description"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return Result{}, err
	}
	var res Result
	for _, e := range in.Entries {
		if e.Kind != "ja4" || e.Hash == "" {
			continue
		}
		inferred := strings.Contains(strings.ToLower(e.Description), "inferred")
		kind := "unknown"
		switch e.Classification {
		case "browser":
			kind = "browser"
		case "scanner", "monitor":
			kind = "tool"
		case "api_client":
			kind = "library"
		}
		if inferred && kind != "browser" {
			kind = "unknown"
		}
		fam := ""
		if kind == "browser" && !inferred {
			fam = familyOf(e.Description)
		}
		note := e.Tier + ": " + e.Description
		if len(note) > 300 {
			note = note[:300]
		}
		res.Fingerprints = append(res.Fingerprints, Fingerprint{JA4: e.Hash, Client: e.Classification, Family: fam, Kind: kind, Note: note})
	}
	return res, nil
}

// parseASNJSON collects "asn" fields from a JSON document or NDJSON stream.
func parseASNJSON(_ Env, _ Feed, body []byte) (Result, error) {
	var res Result
	var rows []map[string]any
	for _, x := range jsonValues(body) {
		switch t := x.(type) {
		case map[string]any:
			rows = append(rows, t)
		case []any:
			for _, e := range t {
				if m, ok := e.(map[string]any); ok {
					rows = append(rows, m)
				}
			}
		}
	}
	for _, v := range rows {
		n, ok := v["asn"].(float64)
		if !ok || n <= 0 {
			continue
		}
		note, _ := v["asname"].(string)
		res.ASNs = append(res.ASNs, ASNScore{ASN: int(n), Note: note})
	}
	return res, nil
}

// parseLiteralLines treats each non-comment line as a literal,
// case-insensitive User-Agent substring.
func parseLiteralLines(_ Env, f Feed, body []byte) (Result, error) {
	var res Result
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		p := strings.TrimSpace(sc.Text())
		if p == "" || strings.HasPrefix(p, "#") || len(p) < 3 || seen[strings.ToLower(p)] {
			continue
		}
		seen[strings.ToLower(p)] = true
		res.Bots = append(res.Bots, Bot{ExtID: p, Name: p, Categories: []string{f.Category}, Patterns: []string{"(?i)" + regexp.QuoteMeta(p)}})
	}
	return res, sc.Err()
}

// ---------------------------------------------------------------- JA3 catalogues

func init() {
	parsers["sslbl-ja3"] = parseSSLBLJA3
	parsers["trisul-ja3"] = parseTrisulJA3
}

var md5Hex = regexp.MustCompile(`^[0-9a-f]{32}$`)

// parseSSLBLJA3 reads abuse.ch's malware JA3 CSV: hash,first,last,reason.
func parseSSLBLJA3(_ Env, _ Feed, body []byte) (Result, error) {
	var res Result
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		f := strings.Split(ln, ",")
		h := strings.ToLower(strings.TrimSpace(f[0]))
		if !md5Hex.MatchString(h) {
			continue
		}
		reason := ""
		if len(f) >= 4 {
			reason = strings.TrimSpace(f[3])
		}
		res.Fingerprints = append(res.Fingerprints, Fingerprint{JA3: h, Client: reason, Kind: "malware", Note: "abuse.ch SSLBL"})
	}
	return res, sc.Err()
}

// parseTrisulJA3 reads trisul's JA3 catalogue (one JSON object per line).
func parseTrisulJA3(_ Env, _ Feed, body []byte) (Result, error) {
	var res Result
	for _, x := range jsonValues(body) {
		m, ok := x.(map[string]any)
		if !ok {
			continue
		}
		var v struct{ Desc, Hash string }
		v.Desc, _ = m["desc"].(string)
		v.Hash, _ = m["ja3_hash"].(string)
		h := strings.ToLower(strings.TrimSpace(v.Hash))
		if !md5Hex.MatchString(h) || v.Desc == "" {
			continue
		}
		kind, fam := classifyJA3(v.Desc)
		res.Fingerprints = append(res.Fingerprints, Fingerprint{JA3: h, Client: v.Desc, Family: fam, Kind: kind})
	}
	return res, nil
}

// jsonValues decodes a JSON document or an NDJSON/JSONL stream. Streams
// are read line by line so comment or broken lines are skipped instead of
// truncating everything after them.
func jsonValues(b []byte) []any {
	var whole any
	if err := json.Unmarshal(b, &whole); err == nil {
		return []any{whole}
	}
	var out []any
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		ln := bytes.TrimSpace(sc.Bytes())
		if len(ln) == 0 || (ln[0] != '{' && ln[0] != '[') {
			continue
		}
		var v any
		if json.Unmarshal(ln, &v) == nil {
			out = append(out, v)
		}
	}
	return out
}
