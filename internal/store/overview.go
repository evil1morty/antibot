package store

import (
	"context"
	"database/sql"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Tally struct {
	Key   string `json:"key"`
	Label string `json:"label,omitempty"`
	N     int    `json:"n"`
}

type Hour struct {
	Start time.Time      `json:"start"`
	N     map[string]int `json:"n"`
}

type Overview struct {
	Since     time.Time      `json:"since"`
	Actions   map[string]int `json:"actions"`
	Hours     []Hour         `json:"hours"`
	Reasons   []Tally        `json:"reasons"`
	IPs       []Tally        `json:"ips"`
	ASNs      []Tally        `json:"asns"`
	Countries []Tally        `json:"countries"`
	JA4s      []Tally        `json:"ja4s"`
	Paths     []Tally        `json:"paths"`
	Recent    []Event        `json:"recent"`
}

const eventCols = "ts, ip, method, host, path, action, score, reasons, ja4, h2, ua, observe, asn, org, cc, ref"

func (s *Store) Overview(ctx context.Context, since time.Time, top int) (Overview, error) {
	since = since.UTC().Truncate(time.Hour)
	o := Overview{Since: since, Actions: map[string]int{}}
	from := since.Format(time.RFC3339Nano)

	byHour := map[string]map[string]int{}
	rs, err := s.DB.QueryContext(ctx, "SELECT substr(ts, 1, 13), action, COUNT(*) FROM events WHERE ts >= ? GROUP BY 1, 2", from)
	if err != nil {
		return o, err
	}
	for rs.Next() {
		var h, a string
		var n int
		if err := rs.Scan(&h, &a, &n); err != nil {
			rs.Close()
			return o, err
		}
		if byHour[h] == nil {
			byHour[h] = map[string]int{}
		}
		byHour[h][a] += n
		o.Actions[a] += n
	}
	rs.Close()
	if err := rs.Err(); err != nil {
		return o, err
	}
	for t := since; t.Before(time.Now()); t = t.Add(time.Hour) {
		o.Hours = append(o.Hours, Hour{Start: t, N: byHour[t.Format("2006-01-02T15")]})
	}

	rs, err = s.DB.QueryContext(ctx, `SELECT ip, path, reasons, ja4, asn, org, cc FROM events
		WHERE ts >= ? AND action NOT IN ('admit', 'challenge-pass') ORDER BY id DESC LIMIT 100000`, from)
	if err != nil {
		return o, err
	}
	reasons, ips, asns, ccs, ja4s, paths := counter{}, counter{}, counter{}, counter{}, counter{}, counter{}
	for rs.Next() {
		var ip, path, rsn, ja4, org, cc string
		var asn int
		if err := rs.Scan(&ip, &path, &rsn, &ja4, &asn, &org, &cc); err != nil {
			rs.Close()
			return o, err
		}
		for _, r := range strings.Split(rsn, ",") {
			reasons.add(r, "")
		}
		ips.add(ip, strings.TrimSpace(cc+" "+org))
		if asn != 0 {
			asns.add("AS"+strconv.Itoa(asn), org)
		}
		ccs.add(cc, "")
		ja4s.add(ja4, "")
		paths.add(path, "")
	}
	rs.Close()
	if err := rs.Err(); err != nil {
		return o, err
	}
	o.Reasons, o.IPs, o.ASNs = reasons.top(top), ips.top(top), asns.top(top)
	o.Countries, o.JA4s, o.Paths = ccs.top(top), ja4s.top(top), paths.top(top)

	rs, err = s.DB.QueryContext(ctx, "SELECT "+eventCols+` FROM events
		WHERE action NOT IN ('admit', 'challenge-pass') ORDER BY id DESC LIMIT 40`)
	if err != nil {
		return o, err
	}
	o.Recent, err = scanEvents(rs)
	return o, err
}

type counter map[string]*Tally

func (c counter) add(key, label string) {
	if key == "" {
		return
	}
	t := c[key]
	if t == nil {
		t = &Tally{Key: key, Label: label}
		c[key] = t
	}
	t.N++
}

func (c counter) top(n int) []Tally {
	out := make([]Tally, 0, len(c))
	for _, t := range c {
		out = append(out, *t)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].N != out[j].N {
			return out[i].N > out[j].N
		}
		return out[i].Key < out[j].Key
	})
	return out[:min(n, len(out))]
}

func scanEvents(rs *sql.Rows) ([]Event, error) {
	defer rs.Close()
	var out []Event
	for rs.Next() {
		var e Event
		var ts, reasons string
		var obs int
		if err := rs.Scan(&ts, &e.IP, &e.Method, &e.Host, &e.Path, &e.Action, &e.Score, &reasons, &e.JA4, &e.H2, &e.UA, &obs, &e.ASN, &e.Org, &e.CC, &e.Ref); err != nil {
			return nil, err
		}
		e.TS, _ = time.Parse(time.RFC3339Nano, ts)
		if reasons != "" {
			e.Reasons = strings.Split(reasons, ",")
		}
		e.Observe = obs == 1
		out = append(out, e)
	}
	return out, rs.Err()
}
