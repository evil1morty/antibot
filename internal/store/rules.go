package store

import (
	"context"
	"database/sql"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"time"

	_ "modernc.org/sqlite"

	"github.com/evil1morty/antibot/internal/ipset"
	"github.com/evil1morty/antibot/internal/ua"
)

// Matcher is a compiled UA rule.
type Matcher struct {
	ID      int64
	Pattern string
	Note    string
	low     string
	re      *regexp.Regexp
}

// Match reports whether s matches; it returns the matched text.
func (m Matcher) Match(s string) (string, bool) {
	if m.re != nil {
		if f := m.re.FindString(s); f != "" {
			return f, true
		}
		return "", false
	}
	if strings.Contains(strings.ToLower(s), m.low) {
		return m.Pattern, true
	}
	return "", false
}

// CountryRule is a country_rules row.
type CountryRule struct {
	Action string // deny | score
	Score  int
}

// HeaderRule is a compiled header_rules row.
type HeaderRule struct {
	Header, Match, Pattern, Code string
	re                           *regexp.Regexp
}

// Hit reports whether h triggers the rule.
func (hr HeaderRule) Hit(h http.Header) bool {
	vals, present := h[http.CanonicalHeaderKey(hr.Header)]
	switch hr.Match {
	case "present":
		return present
	case "absent":
		return !present
	case "contains":
		for _, v := range vals {
			if strings.Contains(strings.ToLower(v), strings.ToLower(hr.Pattern)) {
				return true
			}
		}
	case "regex":
		for _, v := range vals {
			if hr.re != nil && hr.re.MatchString(v) {
				return true
			}
		}
	}
	return false
}

// Rules is an immutable snapshot of every rule table.
type Rules struct {
	Settings   Settings
	Weights    map[string]int
	Soft       map[string]bool // weights that alone may challenge but never deny
	Deny       []Matcher
	Automation []Matcher
	Crawler    []Matcher
	Suspicious []Matcher
	Headers    []HeaderRule
	IPAllow    *ipset.Set
	IPDeny     *ipset.Set
	H2Families map[string]ua.Family
	Exempt     []string
	Traps      []Trap
	Countries  map[string]CountryRule
	// RenderHashes maps known WebGL pixel hashes to their kind.
	RenderHashes map[string]string
	Loaded       time.Time
}

// W returns the weight of a reason code (0 when unknown/disabled).
func (r *Rules) W(code string) int { return r.Weights[code] }

// Rules returns the current snapshot.
func (s *Store) Rules() *Rules { return s.rules.Load() }

// Reload rebuilds the snapshot from the database. On error the previous
// snapshot stays active.
func (s *Store) Reload(ctx context.Context) (*Rules, error) {
	r := &Rules{Weights: map[string]int{}, Soft: map[string]bool{}, H2Families: map[string]ua.Family{}, Loaded: time.Now()}

	kv := map[string]string{}
	if err := s.each(ctx, "SELECT key, value FROM settings", func(rs *sql.Rows) error {
		var k, v string
		if err := rs.Scan(&k, &v); err != nil {
			return err
		}
		kv[k] = v
		return nil
	}); err != nil {
		return nil, err
	}
	st, err := parseSettings(kv)
	if err != nil {
		return nil, err
	}
	r.Settings = st

	if err := s.each(ctx, "SELECT code, weight, soft FROM weights", func(rs *sql.Rows) error {
		var k string
		var w int
		var soft bool
		if err := rs.Scan(&k, &w, &soft); err != nil {
			return err
		}
		r.Weights[k] = w
		r.Soft[k] = soft
		return nil
	}); err != nil {
		return nil, err
	}

	if err := s.each(ctx, "SELECT id, kind, match, pattern, note FROM ua_rules WHERE enabled = 1 ORDER BY id", func(rs *sql.Rows) error {
		var m Matcher
		var kind, match string
		if err := rs.Scan(&m.ID, &kind, &match, &m.Pattern, &m.Note); err != nil {
			return err
		}
		if match == "regex" {
			re, err := regexp.Compile(m.Pattern)
			if err != nil {
				return fmt.Errorf("ua_rules id %d: %w", m.ID, err)
			}
			m.re = re
		} else {
			m.low = strings.ToLower(m.Pattern)
		}
		switch kind {
		case "deny":
			r.Deny = append(r.Deny, m)
		case "automation":
			r.Automation = append(r.Automation, m)
		case "crawler":
			r.Crawler = append(r.Crawler, m)
		case "suspicious":
			r.Suspicious = append(r.Suspicious, m)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	now := time.Now()
	var allowB, denyB ipset.Builder
	if err := s.each(ctx, "SELECT cidr, action, expires FROM ip_rules", func(rs *sql.Rows) error {
		var cidr, action string
		var exp sql.NullString
		if err := rs.Scan(&cidr, &action, &exp); err != nil {
			return err
		}
		if exp.Valid && exp.String != "" {
			if t, err := time.Parse(time.RFC3339, exp.String); err == nil && now.After(t) {
				return nil
			}
		}
		rg, ok := ipset.Parse(cidr)
		if !ok {
			return fmt.Errorf("ip_rules: %q is not an IP, CIDR or range", cidr)
		}
		if action == "allow" {
			allowB.Add(rg)
		} else {
			denyB.Add(rg)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	r.IPAllow, r.IPDeny = allowB.Build(), denyB.Build()

	if err := s.each(ctx, "SELECT prefix, match FROM trap_paths", func(rs *sql.Rows) error {
		var t Trap
		if err := rs.Scan(&t.Pattern, &t.Match); err != nil {
			return err
		}
		t.Pattern = strings.ToLower(t.Pattern)
		r.Traps = append(r.Traps, t)
		return nil
	}); err != nil {
		return nil, err
	}

	r.RenderHashes = map[string]string{}
	if err := s.each(ctx, "SELECT hash, kind FROM render_hashes", func(rs *sql.Rows) error {
		var h, k string
		if err := rs.Scan(&h, &k); err != nil {
			return err
		}
		r.RenderHashes[strings.ToLower(h)] = k
		return nil
	}); err != nil {
		return nil, err
	}

	r.Countries = map[string]CountryRule{}
	if err := s.each(ctx, "SELECT cc, action, score FROM country_rules", func(rs *sql.Rows) error {
		var cc string
		var cr CountryRule
		if err := rs.Scan(&cc, &cr.Action, &cr.Score); err != nil {
			return err
		}
		r.Countries[strings.ToUpper(cc)] = cr
		return nil
	}); err != nil {
		return nil, err
	}

	if err := s.each(ctx, "SELECT id, header, match, pattern, code FROM header_rules WHERE enabled = 1 ORDER BY id", func(rs *sql.Rows) error {
		var id int64
		var hr HeaderRule
		if err := rs.Scan(&id, &hr.Header, &hr.Match, &hr.Pattern, &hr.Code); err != nil {
			return err
		}
		if hr.Match == "regex" {
			re, err := regexp.Compile("(?i)" + hr.Pattern)
			if err != nil {
				return fmt.Errorf("header_rules id %d: %w", id, err)
			}
			hr.re = re
		}
		r.Headers = append(r.Headers, hr)
		return nil
	}); err != nil {
		return nil, err
	}

	if err := s.each(ctx, "SELECT pseudo_order, family FROM h2_families", func(rs *sql.Rows) error {
		var o, f string
		if err := rs.Scan(&o, &f); err != nil {
			return err
		}
		r.H2Families[o] = ua.Family(f)
		return nil
	}); err != nil {
		return nil, err
	}

	if err := s.each(ctx, "SELECT prefix FROM exempt_paths", func(rs *sql.Rows) error {
		var p string
		if err := rs.Scan(&p); err != nil {
			return err
		}
		r.Exempt = append(r.Exempt, p)
		return nil
	}); err != nil {
		return nil, err
	}

	s.rules.Store(r)
	return r, nil
}

// WatchRules reloads the snapshot periodically so edits made with any
// SQLite tool take effect.
func (s *Store) WatchRules(ctx context.Context, every time.Duration, onErr func(error)) {
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if _, err := s.Reload(ctx); err != nil && onErr != nil {
				onErr(err)
			}
		}
	}
}
