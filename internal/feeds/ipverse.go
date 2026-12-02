package feeds

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"github.com/evil1morty/antibot/internal/ipset"
)

var ipversePurpose = map[string]string{
	"search": "search-engine", "ai-training": "ai-training", "ai-assistant": "ai-assistant",
	"ai-search": "ai-search-crawler", "ads": "advertising", "seo": "seo", "social": "social",
	"monitoring": "monitor", "other": "unknown",
}

func globToRegex(g string) string {
	parts := strings.Split(strings.Trim(g, "*"), "*")
	for i, p := range parts {
		parts[i] = regexp.QuoteMeta(p)
	}
	return "(?i)" + strings.Join(parts, ".*")
}

func parseIpverseBots(_ Env, f Feed, body []byte) (Result, error) {
	var in struct {
		Services map[string]struct {
			Website string `json:"website"`
			Agents  []struct {
				Name    string `json:"name"`
				Pattern string `json:"pattern"`
				Purpose string `json:"purpose"`
			} `json:"agents"`
			RDNS []string `json:"rdns_patterns"`
			IPv4 []string `json:"ipv4"`
			IPv6 []string `json:"ipv6"`
		} `json:"services"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return Result{}, err
	}
	res := Result{ChildRanges: map[string][]ipset.Range{}}
	names := make([]string, 0, len(in.Services))
	for n := range in.Services {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, svc := range names {
		s := in.Services[svc]
		child := f.Name + "-" + slug(svc)
		for _, c := range append(s.IPv4, s.IPv6...) {
			if r, ok := ipset.Parse(c); ok {
				res.ChildRanges[child] = append(res.ChildRanges[child], r)
			}
		}
		var verify []string
		if len(res.ChildRanges[child]) > 0 {
			verify = []string{child}
		}
		var dns []string
		for _, p := range s.RDNS {
			if i := strings.LastIndex(p, "*"); i >= 0 {
				p = p[i+1:]
			}
			if p = strings.ToLower(p); strings.Count(p, ".") >= 2 {
				if !strings.HasPrefix(p, ".") {
					p = "." + strings.TrimLeft(p, "-")
				}
				dns = append(dns, p)
			}
		}
		for _, a := range s.Agents {
			if strings.Trim(a.Pattern, "*") == "" {
				continue
			}
			cat := ipversePurpose[a.Purpose]
			if cat == "" {
				cat = "unknown"
			}
			res.Bots = append(res.Bots, Bot{ExtID: svc + "/" + a.Name, Name: a.Name, URL: s.Website,
				Categories: []string{cat}, Patterns: []string{globToRegex(a.Pattern)}, VerifyFeeds: verify, VerifyDNS: dns})
		}
	}
	return res, nil
}

func parseIpverseASMeta(_ Env, f Feed, body []byte) (Result, error) {
	want := f.Param
	if want == "" {
		want = "hosting"
	}
	// Stream the ~70 MB array element by element (bounded memory).
	dec := json.NewDecoder(bytes.NewReader(body))
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return Result{}, fmt.Errorf("expected a JSON array")
	}
	var res Result
	for dec.More() {
		var a struct {
			ASN      int `json:"asn"`
			Metadata struct {
				Description string `json:"description"`
				Category    string `json:"category"`
			} `json:"metadata"`
		}
		if err := dec.Decode(&a); err != nil {
			return Result{}, err
		}
		if a.ASN > 0 && strings.EqualFold(a.Metadata.Category, want) {
			res.ASNs = append(res.ASNs, ASNScore{ASN: a.ASN, Note: a.Metadata.Description})
		}
	}
	if len(res.ASNs) == 0 {
		return res, fmt.Errorf("no ASNs with category %q", want)
	}
	return res, nil
}

// Suffix traps on ordinary site assets and downloads would hit real visitors.
var safeExt = map[string]bool{".js": true, ".mjs": true, ".css": true, ".json": true, ".xml": true, ".txt": true,
	".pdf": true, ".zip": true, ".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".svg": true, ".webp": true,
	".avif": true, ".ico": true, ".html": true, ".htm": true, ".woff": true, ".woff2": true, ".ttf": true,
	".mp4": true, ".webm": true, ".mp3": true, ".map": true, ".webmanifest": true, ".md": true,
	".exe": true, ".dll": true, ".bat": true, ".msi": true, ".dmg": true, ".apk": true}

var genericSegment = map[string]bool{"login": true, "logon": true, "new": true, "admin": true, "portal": true, "start": true, "auth": true, "ui": true, "shares": true}

// Only "equals" entries, minus short or generic ones (/mlb, /users/new,
// /app/login) that a real site may serve. "contains" entries are too broad.
func parseTechProbing(_ Env, f Feed, body []byte) (Result, error) {
	var res Result
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var e struct{ Pattern, Type string }
		if json.Unmarshal([]byte(line), &e) != nil || e.Type != "equals" || !strings.HasPrefix(e.Pattern, "/") {
			continue
		}
		p := strings.ToLower(strings.TrimSuffix(e.Pattern, "/"))
		segs := strings.Split(strings.Trim(p, "/"), "/")
		if len(p) < 6 || (len(segs) <= 2 && genericSegment[segs[len(segs)-1]]) {
			continue
		}
		res.Traps = append(res.Traps, Trap{Pattern: p, Match: "exact"})
	}
	return res, sc.Err()
}

func parseTrapLines(_ Env, f Feed, body []byte) (Result, error) {
	var res Result
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		p := strings.TrimSpace(sc.Text())
		if p == "" || strings.HasPrefix(p, "#") {
			continue
		}
		var t Trap
		switch f.Param {
		case "file":
			if strings.ContainsAny(p, "/\\ ") || len(p) < 4 {
				continue
			}
			t = Trap{Pattern: "/" + strings.ToLower(p), Match: "suffix"}
		case "suffix":
			low := strings.ToLower(p)
			if len(low) < 4 || safeExt[low] {
				continue
			}
			t = Trap{Pattern: low, Match: "suffix"}
		case "contains":
			if len(p) < 5 {
				continue
			}
			t = Trap{Pattern: strings.ToLower(p), Match: "contains"}
		case "prefix":
			if !strings.HasPrefix(p, "/") || len(p) < 5 {
				continue
			}
			t = Trap{Pattern: strings.ToLower(p), Match: "prefix"}
		default:
			return res, fmt.Errorf("trap-lines: unknown param %q", f.Param)
		}
		if !seen[t.Match+t.Pattern] {
			seen[t.Match+t.Pattern] = true
			res.Traps = append(res.Traps, t)
		}
	}
	return res, sc.Err()
}
