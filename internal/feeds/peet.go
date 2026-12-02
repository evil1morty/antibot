package feeds

import (
	"archive/tar"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"path"
	"sort"
	"strings"

	"antibot/internal/fp"
	"antibot/internal/ua"
)

func init() { parsers["peet-tar"] = parsePeetTar }

// parsePeetTar reads a repository tarball of tls.peet.ws-style capture JSON
// files (e.g. 123xiao/tls_fingerprint_db). Captures come from visitors of a
// public fingerprint checker, where scraper authors test impersonation, so
// the UA labels are not trusted: every tuple is stored as kind "unknown"
// with its UA/version breakdown. Visitor IPs in the files are ignored.
func parsePeetTar(_ Env, f Feed, body []byte) (Result, error) {
	dir := f.Param // e.g. "tls_json"
	type agg struct {
		full, stable, h2 string
		n                int
		seen             map[string]int
	}
	all := map[string]*agg{}
	tr := tar.NewReader(bytes.NewReader(body))
	files := 0
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return Result{}, err
		}
		if h.Typeflag != tar.TypeReg || !strings.HasSuffix(h.Name, ".json") ||
			(dir != "" && path.Base(path.Dir(h.Name)) != dir) || h.Size > 1<<20 {
			continue
		}
		var c struct {
			UA  string `json:"user_agent"`
			TLS struct {
				JA4R string `json:"ja4_r"`
			} `json:"tls"`
			HTTP2 *struct {
				Akamai string `json:"akamai_fingerprint"`
			} `json:"http2"`
		}
		if err := json.NewDecoder(io.LimitReader(tr, 1<<20)).Decode(&c); err != nil {
			continue
		}
		full, stable, err := fp.FromRaw(c.TLS.JA4R)
		if err != nil || !ValidJA4(full) {
			continue
		}
		files++
		h2 := ""
		if c.HTTP2 != nil {
			h2 = fp.NormalizeAkamai(c.HTTP2.Akamai)
		}
		k := stable + "|" + h2
		a := all[k]
		if a == nil {
			a = &agg{full: full, stable: stable, h2: h2, seen: map[string]int{}}
			all[k] = a
		}
		a.n++
		in := ua.Parse(c.UA)
		label := "other"
		if in.Browser != "" {
			label = fmt.Sprintf("%s %d", in.Browser, in.Major)
		}
		a.seen[label]++
	}
	var res Result
	for _, a := range all {
		type kv struct {
			k string
			n int
		}
		var xs []kv
		for k, n := range a.seen {
			xs = append(xs, kv{k, n})
		}
		sort.Slice(xs, func(i, j int) bool { return xs[i].n > xs[j].n })
		var parts []string
		for i, x := range xs {
			if i == 6 {
				parts = append(parts, "...")
				break
			}
			parts = append(parts, fmt.Sprintf("%s x%d", x.k, x.n))
		}
		res.Fingerprints = append(res.Fingerprints, Fingerprint{
			JA4: a.full, JA4Stable: a.stable, H2: a.h2, Kind: "unknown", Client: "observed",
			Note: fmt.Sprintf("%d captures, UAs (untrusted): %s", a.n, strings.Join(parts, ", ")),
		})
	}
	if files == 0 {
		return res, errors.New("no capture files found")
	}
	return res, nil
}
