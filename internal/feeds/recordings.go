package feeds

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"strings"

	"antibot/internal/fp"
)

func init() { parsers["recordings"] = parseRecordings }

// parseRecordings reads the output of tools/recorder (export.py): one JSON
// object per line, already classified on the recording machine.
func parseRecordings(_ Env, _ Feed, body []byte) (Result, error) {
	var res Result
	sc := bufio.NewScanner(bytes.NewReader(body))
	sc.Buffer(make([]byte, 64<<10), 1<<20)
	for sc.Scan() {
		var r struct {
			Label       string `json:"label"`
			Kind        string `json:"kind"`
			Family      string `json:"family"`
			Allow       bool   `json:"allow"`
			UA          string `json:"ua"`
			JA4         string `json:"ja4"`
			JA4Stable   string `json:"ja4_stable"`
			JA4R        string `json:"ja4_r"`
			JA3         string `json:"ja3"`
			H2          string `json:"h2"`
			HeaderOrder string `json:"header_order"`
			Note        string `json:"note"`
		}
		if json.Unmarshal(sc.Bytes(), &r) != nil || !ValidJA4(r.JA4) {
			continue
		}
		switch r.Kind {
		case "browser", "library", "tool", "malware", "unknown":
		default:
			continue
		}
		if r.JA4R != "" { // recompute with today's stable rule
			if full, stable, err := fp.FromRaw(r.JA4R); err == nil && full == r.JA4 {
				r.JA4Stable = stable
			}
		}
		note := r.Note
		if note == "" {
			note = "recorded: " + r.Label
		}
		res.Fingerprints = append(res.Fingerprints, Fingerprint{
			JA4: r.JA4, JA4Stable: r.JA4Stable, JA3: r.JA3, H2: fp.NormalizeAkamai(r.H2), Client: r.Label, Family: r.Family,
			Kind: r.Kind, UserAgent: r.UA, Note: note, Allow: r.Allow && r.Kind == "browser",
			HeaderOrder: r.HeaderOrder,
		})
	}
	if len(res.Fingerprints) == 0 {
		return res, errors.New("no recordings")
	}
	// After GREASE normalisation an impersonator may turn out to be a
	// perfect copy of a real browser: never call those "tool".
	real := map[string]bool{}
	for _, f := range res.Fingerprints {
		if f.Kind == "browser" {
			real[f.JA4Stable+"|"+f.H2] = true
		}
	}
	for i := range res.Fingerprints {
		f := &res.Fingerprints[i]
		switch {
		case f.Kind == "tool" && real[f.JA4Stable+"|"+f.H2]:
			f.Kind, f.Note = "unknown", "perfect copy of a real browser recording (after HTTP/2 GREASE normalisation): "+f.Note
		case f.Kind == "tool" && strings.HasPrefix(f.Note, "browser ") && !impossibleForBrowser(f.JA4):
			// A profile claiming a browser version we did not record (e.g.
			// Chrome < 113, Firefox Android) may be an exact copy of it:
			// never penalise such tuples.
			f.Kind, f.Note = "unknown", "unverifiable (browser version not recorded): "+f.Note
		}
	}
	return res, sc.Err()
}

// impossibleForBrowser: JA4s no browser sends over TCP TLS (h3 ALPN on TCP,
// no ALPN at all, TLS < 1.2).
func impossibleForBrowser(ja4 string) bool {
	if len(ja4) < 10 {
		return true
	}
	alpn, ver := ja4[8:10], ja4[1:3]
	return alpn == "h3" || alpn == "00" || (ver != "13" && ver != "12")
}
