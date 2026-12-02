// Package store owns the SQLite database: schema migrations, the rule
// snapshot the request path reads, settings, and the decision log.
package store

import (
	"context"
	"database/sql"
	"embed"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	_ "modernc.org/sqlite"

	"antibot/internal/ipset"
	"antibot/internal/ua"
)

//go:embed migrations/*.sql
var migrations embed.FS

// Store is the database plus the current rule snapshot.
type Store struct {
	DB    *sql.DB
	rules atomic.Pointer[Rules]
	evq   chan Event
}

// Open opens (creating if needed) the database at path and migrates it.
func Open(ctx context.Context, path string) (*Store, error) {
	dsn := "file:" + filepath.ToSlash(path) +
		"?_pragma=busy_timeout(5000)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)"
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(4)
	s := &Store{DB: db, evq: make(chan Event, 4096)}
	if err := s.migrate(ctx); err != nil {
		db.Close()
		return nil, err
	}
	if _, err := s.Reload(ctx); err != nil {
		db.Close()
		return nil, err
	}
	return s, nil
}

// Close flushes nothing further and closes the DB.
func (s *Store) Close() error { return s.DB.Close() }

func (s *Store) migrate(ctx context.Context) error {
	var cur int
	if err := s.DB.QueryRowContext(ctx, "PRAGMA user_version").Scan(&cur); err != nil {
		return err
	}
	ents, err := migrations.ReadDir("migrations")
	if err != nil {
		return err
	}
	names := make([]string, 0, len(ents))
	for _, e := range ents {
		names = append(names, e.Name())
	}
	sort.Strings(names)
	if last := len(names) - 1; last >= 0 {
		if v, err := strconv.Atoi(strings.SplitN(names[last], "_", 2)[0]); err == nil && cur > v {
			return fmt.Errorf("database schema version %d is newer than this binary (%d)", cur, v)
		}
	}
	for _, n := range names {
		v, err := strconv.Atoi(strings.SplitN(n, "_", 2)[0])
		if err != nil || v <= cur {
			continue
		}
		body, err := migrations.ReadFile("migrations/" + n)
		if err != nil {
			return err
		}
		tx, err := s.DB.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, string(body)); err != nil {
			tx.Rollback()
			return fmt.Errorf("migration %s: %w", n, err)
		}
		if _, err := tx.ExecContext(ctx, fmt.Sprintf("PRAGMA user_version = %d", v)); err != nil {
			tx.Rollback()
			return err
		}
		if err := tx.Commit(); err != nil {
			return err
		}
	}
	return nil
}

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

// Settings are the typed policy settings.
type Settings struct {
	Observe                bool
	SiteName               string
	AdmitOnFingerprint     bool
	AdmitBelow             int
	DenyAt                 int
	Difficulty             int
	TokenTTL               time.Duration
	Clearance              time.Duration
	BindV4, BindV6         int
	SignalFailAt           int
	MinSolveMillis         int
	MaxFailures            int
	Penalty                time.Duration
	PromoteAfter           int
	RateRPS                float64
	RateBurst              int
	EventRetention         time.Duration
	LogAdmits              bool
	RobotsTxt              string
	FeedsEnabled           bool
	TrustKnownBrowsers     bool
	TrapsEnabled           bool
	TrapBan                time.Duration
	PersistBans            bool
	BotCacheSize           int
	BadStatus              map[int]bool
	BadStatusMax           int
	BadStatusWindow        time.Duration
	BehaviorBan            time.Duration
	TCPFingerprinting      bool
	UARotationWindow       time.Duration
	UARotationMax          int
	UnverifiedBotRPM       int
	MaxConnsPerClient      int
	ChallengeBitsPer       int // request score per extra PoW bit (0 = off)
	ChallengeExtraBitsMax  int
	ClearanceBorderlineMin int // clearance minutes after a pass with signals
	HoneypotPath           string
	BeaconMissMax          int // HTML page views without a beacon before revoking (0 = off)
	PageViewsPerMin        int // HTML page views per minute per clearance before revoking (0 = off)
	MobileBanMinutes       int // ban length on mobile-carrier IPv4 (CGNAT); not persisted
	ContinueMaxScore       int // challenge score below which a soft-only failure gets "Continue"
	GPUMinSources          int // networks that must agree before a learned pixel hash counts
	VersionMinPasses       int
	VersionTolerance       int
}

// CountryRule is a country_rules row.
type CountryRule struct {
	Action string // deny | score
	Score  int
}

// Trap is a probe pattern: prefix/suffix match the lower-cased path,
// contains matches the lower-cased raw and decoded request URI, the
// User-Agent and the Referer.
type Trap struct {
	Pattern, Match string
}

// TrapHit reports the first trap a request hits.
func TrapHit(traps []Trap, path, rawURI, ua, referer string) (Trap, bool) {
	if len(traps) == 0 {
		return Trap{}, false
	}
	paths := decodeForms(path) // path is decoded once already; catch double encoding
	var hay []string
	for _, t := range traps {
		switch t.Match {
		case "suffix":
			for _, p := range paths {
				if strings.HasSuffix(p, t.Pattern) {
					return t, true
				}
			}
		case "contains":
			if hay == nil {
				hay = append(hay, decodeForms(rawURI)...)
				hay = append(hay, decodeForms(ua)...)
				hay = append(hay, decodeForms(referer)...)
			}
			for _, h := range hay {
				if strings.Contains(h, t.Pattern) {
					return t, true
				}
			}
		default: // prefix
			for _, p := range paths {
				if strings.HasPrefix(p, t.Pattern) {
					return t, true
				}
			}
		}
	}
	return Trap{}, false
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
	// RenderHashes: known WebGL pixel hashes (render_hashes) -> kind.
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

func (s *Store) each(ctx context.Context, q string, fn func(*sql.Rows) error) error {
	rs, err := s.DB.QueryContext(ctx, q)
	if err != nil {
		return err
	}
	defer rs.Close()
	for rs.Next() {
		if err := fn(rs); err != nil {
			return err
		}
	}
	return rs.Err()
}

func parseSettings(kv map[string]string) (Settings, error) {
	var errs []string
	str := func(k string) string {
		v, ok := kv[k]
		if !ok {
			errs = append(errs, "missing setting "+k)
		}
		return v
	}
	num := func(k string) int {
		v := str(k)
		n, err := strconv.Atoi(strings.TrimSpace(v))
		if err != nil && v != "" {
			errs = append(errs, fmt.Sprintf("setting %s: %q is not an integer", k, v))
		}
		return n
	}
	flt := func(k string) float64 {
		v := str(k)
		n, err := strconv.ParseFloat(strings.TrimSpace(v), 64)
		if err != nil && v != "" {
			errs = append(errs, fmt.Sprintf("setting %s: %q is not a number", k, v))
		}
		return n
	}
	flag := func(k string) bool { return num(k) != 0 }

	mode := str("mode")
	if mode != "observe" && mode != "enforce" {
		errs = append(errs, `setting mode must be "observe" or "enforce"`)
	}
	st := Settings{
		Observe:                mode == "observe",
		SiteName:               str("site_name"),
		AdmitOnFingerprint:     flag("admit_on_fingerprint"),
		AdmitBelow:             num("admit_below"),
		DenyAt:                 num("deny_at"),
		Difficulty:             num("challenge_difficulty"),
		TokenTTL:               time.Duration(num("token_ttl_seconds")) * time.Second,
		Clearance:              time.Duration(num("clearance_hours")) * time.Hour,
		BindV4:                 num("bind_v4_bits"),
		BindV6:                 num("bind_v6_bits"),
		SignalFailAt:           num("signal_fail_at"),
		MinSolveMillis:         num("min_solve_ms"),
		MaxFailures:            num("max_failures"),
		Penalty:                time.Duration(num("penalty_minutes")) * time.Minute,
		PromoteAfter:           num("learn_promote_after"),
		RateRPS:                flt("rate_rps"),
		RateBurst:              num("rate_burst"),
		EventRetention:         time.Duration(num("event_retention_days")) * 24 * time.Hour,
		LogAdmits:              flag("log_admits"),
		RobotsTxt:              str("robots_txt"),
		FeedsEnabled:           flag("feeds_enabled"),
		TrustKnownBrowsers:     flag("trust_known_browsers"),
		TrapsEnabled:           flag("traps_enabled"),
		TrapBan:                time.Duration(num("trap_ban_hours")) * time.Hour,
		PersistBans:            flag("persist_bans"),
		BotCacheSize:           num("bot_cache_size"),
		BadStatus:              map[int]bool{},
		BadStatusMax:           num("bad_status_max"),
		BadStatusWindow:        time.Duration(num("bad_status_window_seconds")) * time.Second,
		BehaviorBan:            time.Duration(num("behavior_ban_minutes")) * time.Minute,
		TCPFingerprinting:      flag("tcp_fingerprinting"),
		UARotationWindow:       time.Duration(num("ua_rotation_window_seconds")) * time.Second,
		UARotationMax:          num("ua_rotation_max"),
		UnverifiedBotRPM:       num("unverified_bot_rpm"),
		MaxConnsPerClient:      num("max_conns_per_client"),
		ChallengeBitsPer:       num("challenge_bits_per"),
		ChallengeExtraBitsMax:  num("challenge_extra_bits_max"),
		ClearanceBorderlineMin: num("clearance_borderline_minutes"),
		HoneypotPath:           str("honeypot_path"),
		BeaconMissMax:          num("beacon_miss_max"),
		PageViewsPerMin:        num("pageviews_per_minute_max"),
		MobileBanMinutes:       num("mobile_ban_minutes"),
		ContinueMaxScore:       num("continue_max_score"),
		GPUMinSources:          num("gpu_min_sources"),
		VersionMinPasses:       num("version_check_min_passes"),
		VersionTolerance:       num("version_check_tolerance"),
	}
	for _, c := range strings.Split(str("bad_status_codes"), ",") {
		if n, err := strconv.Atoi(strings.TrimSpace(c)); err == nil {
			st.BadStatus[n] = true
		}
	}
	if st.Difficulty < 0 || st.Difficulty > 32 {
		errs = append(errs, "challenge_difficulty must be 0..32")
	}
	if st.BindV4 < 0 || st.BindV4 > 32 || st.BindV6 < 0 || st.BindV6 > 128 {
		errs = append(errs, "bind_v4_bits/bind_v6_bits out of range")
	}
	if st.TokenTTL <= 0 || st.Clearance <= 0 {
		errs = append(errs, "token_ttl_seconds and clearance_hours must be > 0")
	}
	if len(errs) > 0 {
		return st, errors.New(strings.Join(errs, "; "))
	}
	return st, nil
}

// SetSetting updates one setting after validating the resulting snapshot.
func (s *Store) SetSetting(ctx context.Context, key, value string) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	res, err := tx.ExecContext(ctx, "UPDATE settings SET value = ? WHERE key = ?", value, key)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("unknown setting %q", key)
	}
	kv := map[string]string{}
	rs, err := tx.QueryContext(ctx, "SELECT key, value FROM settings")
	if err != nil {
		return err
	}
	for rs.Next() {
		var k, v string
		if err := rs.Scan(&k, &v); err != nil {
			rs.Close()
			return err
		}
		kv[k] = v
	}
	rs.Close()
	if _, err := parseSettings(kv); err != nil {
		return err
	}
	if err := tx.Commit(); err != nil {
		return err
	}
	_, err = s.Reload(ctx)
	return err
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

// AddIPRule inserts or refreshes a rule (e.g. a trap or penalty ban).
func (s *Store) AddIPRule(ctx context.Context, cidr, action, source, note string, ttl time.Duration) error {
	var exp any
	if ttl > 0 {
		exp = time.Now().Add(ttl).UTC().Format(time.RFC3339)
	}
	_, err := s.DB.ExecContext(ctx, `INSERT INTO ip_rules (cidr, action, note, expires, source) VALUES (?,?,?,?,?)
		ON CONFLICT (cidr) DO UPDATE SET action = excluded.action, note = excluded.note,
			expires = excluded.expires, source = excluded.source
		WHERE ip_rules.source <> 'manual'`, cidr, action, note, exp, source)
	return err
}

// PruneIPRules deletes expired rules.
func (s *Store) PruneIPRules(ctx context.Context) (int64, error) {
	res, err := s.DB.ExecContext(ctx, "DELETE FROM ip_rules WHERE expires IS NOT NULL AND expires <> '' AND expires < ?",
		time.Now().UTC().Format(time.RFC3339))
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}

// PruneObserved forgets unlisted tuples not seen for 30 days that never
// passed a challenge (the table is fed by arbitrary clients).
func (s *Store) PruneObserved(ctx context.Context) (int64, error) {
	cut := time.Now().Add(-30 * 24 * time.Hour).UTC().Format(time.RFC3339)
	res, err := s.DB.ExecContext(ctx, "DELETE FROM observed WHERE last_seen < ? AND passes = 0", cut)
	if err != nil {
		return 0, err
	}
	return res.RowsAffected()
}
