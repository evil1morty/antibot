package feeds

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

func init() { parsers["ja3er-uas"] = parseJA3erUAs }

var ja3erToolUA = regexp.MustCompile(`(?i)^(curl|wget|python|go-http-client|java|okhttp|apache-http|axios|node|undici|libwww|scrapy|aiohttp|httpx|guzzle|ruby|php|powershell|postman|insomnia|dart|reqwest)|bot\b|spider|crawl`)

// parseJA3erUAs reads JA3er's getAllUasJson dump (a JSON array of
// {"User-Agent","Count","md5","Last_seen"}). Archived copies are truncated,
// so the array is streamed and everything before the cut is kept.
//
// The UAs are self-reported by clients that visited ja3er.com, so a JA3 is
// labelled a tool only when tool/crawler UAs dominate its observations
// (>= 3 sightings, >= 80% of them); everything else is "unknown".
func parseJA3erUAs(_ Env, _ Feed, body []byte) (Result, error) {
	type agg struct {
		total, tool int
		top         map[string]int
	}
	all := map[string]*agg{}
	dec := json.NewDecoder(bytes.NewReader(body))
	if t, err := dec.Token(); err != nil || t != json.Delim('[') {
		return Result{}, fmt.Errorf("expected a JSON array")
	}
	for dec.More() {
		var r struct {
			UA    string `json:"User-Agent"`
			Count int    `json:"Count"`
			MD5   string `json:"md5"`
		}
		if err := dec.Decode(&r); err != nil {
			break // truncated archive copy: keep what decoded
		}
		h := strings.ToLower(strings.TrimSpace(r.MD5))
		if !md5Hex.MatchString(h) || r.Count <= 0 {
			continue
		}
		a := all[h]
		if a == nil {
			a = &agg{top: map[string]int{}}
			all[h] = a
		}
		a.total += r.Count
		ua := strings.TrimSpace(r.UA)
		if ua != "" && ja3erToolUA.MatchString(ua) {
			a.tool += r.Count
			name := strings.FieldsFunc(ua, func(c rune) bool { return c == '/' || c == ' ' || c == ';' })[0]
			a.top[name] += r.Count
		}
	}
	var res Result
	for h, a := range all {
		if a.tool < 3 || a.tool*5 < a.total*4 {
			continue // not clearly a tool: no decisive label, skip
		}
		type kv struct {
			k string
			n int
		}
		var xs []kv
		for k, n := range a.top {
			xs = append(xs, kv{k, n})
		}
		sort.Slice(xs, func(i, j int) bool { return xs[i].n > xs[j].n })
		client := xs[0].k
		res.Fingerprints = append(res.Fingerprints, Fingerprint{JA3: h, Client: client, Kind: "tool",
			Note: fmt.Sprintf("ja3er crowd: %d/%d sightings with tool UAs", a.tool, a.total)})
	}
	if len(res.Fingerprints) == 0 {
		return res, fmt.Errorf("no decisive records")
	}
	return res, nil
}
