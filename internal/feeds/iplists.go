package feeds

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"errors"
	"io"
	"net/netip"
	"strconv"
	"strings"

	"github.com/evil1morty/antibot/internal/ipset"
)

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
