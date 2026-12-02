// Package bots classifies User-Agents against thousands of bot patterns
// (bots + bot_patterns tables) and resolves each bot's action from
// bot_policy.
//
// Matching is fast: every regex contributes the literals any match must
// contain (derived from its syntax tree) to one Aho-Corasick automaton, so
// a UA only runs the few regexes whose literals it contains. Results are
// cached per UA. Patterns that match a real browser UA (ua_canaries) are
// disabled at load, so one over-broad third-party pattern can't block
// everyone.
package bots

import (
	"context"
	"database/sql"
	"regexp"
	"regexp/syntax"
	"strconv"
	"strings"

	lru "github.com/hashicorp/golang-lru/v2"
)

// Actions from bot_policy, strongest first.
const (
	Deny          = "deny"
	AllowVerified = "allow_verified"
	Allow         = "allow"
	Score         = "score"
)

var actionRank = map[string]int{Deny: 4, AllowVerified: 3, Allow: 2, Score: 1}

// Bot is a catalogue entry with its resolved action.
type Bot struct {
	ID          int64    `json:"id"`
	Feed        string   `json:"feed"`
	Name        string   `json:"name"`
	Categories  []string `json:"categories"`
	Action      string   `json:"action"`
	VerifyFeeds []string `json:"verify_feeds,omitempty"`
	VerifyDNS   []string `json:"verify_dns,omitempty"`
	VerifyASNs  []int    `json:"verify_asns,omitempty"`
	Override    bool     `json:"override,omitempty"` // Action came from bot_overrides
	Code        string   `json:"code,omitempty"`     // weight code for "score"
}

// Verifiable reports whether the bot publishes a way to verify it.
func (b *Bot) Verifiable() bool {
	return len(b.VerifyFeeds) > 0 || len(b.VerifyDNS) > 0 || len(b.VerifyASNs) > 0
}

type verifyRule struct {
	pattern string
	asns    []int
	dns     []string
}

type pattern struct {
	bot    int
	re     *regexp.Regexp
	negate bool
}

// Stats describes a loaded matcher.
type Stats struct {
	Bots     int `json:"bots"`
	Patterns int `json:"patterns"`
	Invalid  int `json:"invalid_patterns"`
	Canary   int `json:"disabled_by_canary"`
	Always   int `json:"unfiltered_patterns"`
	Keys     int `json:"prefilter_literals"`
}

// Matcher is immutable apart from its cache.
type Matcher struct {
	bots   []Bot
	pats   []pattern
	ac     *automaton
	keyPat [][]int32 // AC key -> pattern indices
	always []int32   // patterns without a usable prefilter
	cache  *lru.Cache[string, []int32]
	Stats  Stats
}

// Load builds a matcher from the database.
func Load(ctx context.Context, db *sql.DB, cacheSize int) (*Matcher, error) {
	policy := map[string]string{}
	codes := map[string]string{}
	if err := each(ctx, db, "SELECT category, action, code FROM bot_policy", func(rs *sql.Rows) error {
		var c, a, code string
		if err := rs.Scan(&c, &a, &code); err != nil {
			return err
		}
		policy[c], codes[c] = a, code
		return nil
	}); err != nil {
		return nil, err
	}

	overrides := map[[2]string]string{}
	if err := each(ctx, db, "SELECT feed, ext_id, action FROM bot_overrides", func(rs *sql.Rows) error {
		var f, id, a string
		if err := rs.Scan(&f, &id, &a); err != nil {
			return err
		}
		overrides[[2]string{f, id}] = a
		return nil
	}); err != nil {
		return nil, err
	}

	var vrules []verifyRule
	if err := each(ctx, db, "SELECT pattern, asns, dns FROM bot_verify", func(rs *sql.Rows) error {
		var p, asns, dns string
		if err := rs.Scan(&p, &asns, &dns); err != nil {
			return err
		}
		vr := verifyRule{pattern: strings.ToLower(p), dns: split(dns)}
		for _, a := range split(asns) {
			if n, err := strconv.Atoi(a); err == nil {
				vr.asns = append(vr.asns, n)
			}
		}
		if vr.pattern != "" {
			vrules = append(vrules, vr)
		}
		return nil
	}); err != nil {
		return nil, err
	}

	m := &Matcher{}
	botIdx := map[int64]int{}
	if err := each(ctx, db, "SELECT id, feed, ext_id, name, categories, verify_feeds, verify_dns FROM bots WHERE enabled = 1", func(rs *sql.Rows) error {
		var b Bot
		var extID, cats, vf, vd string
		if err := rs.Scan(&b.ID, &b.Feed, &extID, &b.Name, &cats, &vf, &vd); err != nil {
			return err
		}
		b.Categories, b.VerifyFeeds, b.VerifyDNS = split(cats), split(vf), split(vd)
		ln, le := strings.ToLower(b.Name), strings.ToLower(extID)
		for _, vr := range vrules {
			if strings.Contains(ln, vr.pattern) || strings.Contains(le, vr.pattern) {
				b.VerifyASNs = append(b.VerifyASNs, vr.asns...)
				b.VerifyDNS = append(b.VerifyDNS, vr.dns...)
			}
		}
		b.Action, b.Code = Score, "ua-crawler"
		for _, c := range b.Categories {
			a, ok := policy[c]
			if ok && actionRank[a] > actionRank[b.Action] {
				b.Action = a
			}
			if ok && a == Score && codes[c] != "" && b.Code == "ua-crawler" {
				b.Code = codes[c]
			}
		}
		if a, ok := overrides[[2]string{b.Feed, extID}]; ok {
			b.Action, b.Override = a, true
		} else if a, ok := overrides[[2]string{"*", extID}]; ok {
			b.Action, b.Override = a, true
		}
		botIdx[b.ID] = len(m.bots)
		m.bots = append(m.bots, b)
		return nil
	}); err != nil {
		return nil, err
	}

	var keys []string
	keyID := map[string]int32{}
	if err := each(ctx, db, "SELECT bot_id, pattern, negate FROM bot_patterns", func(rs *sql.Rows) error {
		var id int64
		var p string
		var neg bool
		if err := rs.Scan(&id, &p, &neg); err != nil {
			return err
		}
		bi, ok := botIdx[id]
		if !ok {
			return nil
		}
		re, err := regexp.Compile(p) // patterns carry their own flags
		if err != nil {
			m.Stats.Invalid++
			return nil
		}
		pi := int32(len(m.pats))
		m.pats = append(m.pats, pattern{bot: bi, re: re, negate: neg})
		lits := requiredLiterals(p)
		if lits == nil {
			m.always = append(m.always, pi)
			return nil
		}
		for _, l := range lits {
			k, ok := keyID[l]
			if !ok {
				k = int32(len(keys))
				keyID[l] = k
				keys = append(keys, l)
				m.keyPat = append(m.keyPat, nil)
			}
			m.keyPat[k] = append(m.keyPat[k], pi)
		}
		return nil
	}); err != nil {
		return nil, err
	}
	m.ac = buildAutomaton(keys)
	m.Stats.Keys, m.Stats.Always = len(keys), len(m.always)

	// Canary check: disable positive patterns that match real browsers.
	var canaries []string
	if err := each(ctx, db, "SELECT ua FROM ua_canaries", func(rs *sql.Rows) error {
		var u string
		if err := rs.Scan(&u); err != nil {
			return err
		}
		canaries = append(canaries, u)
		return nil
	}); err != nil {
		return nil, err
	}
	for _, u := range canaries {
		for _, pi := range m.candidates(strings.ToLower(u)) {
			p := &m.pats[pi]
			if p.re != nil && !p.negate && p.re.MatchString(u) {
				p.re = nil // disabled
				m.Stats.Canary++
			}
		}
	}
	m.Stats.Bots, m.Stats.Patterns = len(m.bots), len(m.pats)
	if cacheSize <= 0 {
		cacheSize = 20000
	}
	m.cache, _ = lru.New[string, []int32](cacheSize)
	return m, nil
}

func (m *Matcher) candidates(lowUA string) []int32 {
	seen := map[int32]bool{}
	var out []int32
	for _, k := range m.ac.find(lowUA) {
		for _, pi := range m.keyPat[k] {
			if !seen[pi] {
				seen[pi] = true
				out = append(out, pi)
			}
		}
	}
	return append(out, m.always...)
}

// Match returns every bot whose patterns match ua.
func (m *Matcher) Match(ua string) []*Bot {
	if m == nil || ua == "" {
		return nil
	}
	if len(ua) > 1024 {
		ua = ua[:1024]
	}
	idx, ok := m.cache.Get(ua)
	if !ok {
		idx = m.match(ua)
		// Clone: a substring would pin the whole header buffer in the cache.
		m.cache.Add(strings.Clone(ua), idx)
	}
	out := make([]*Bot, len(idx))
	for i, b := range idx {
		out[i] = &m.bots[b]
	}
	return out
}

func (m *Matcher) match(ua string) []int32 {
	pos := map[int]bool{}
	neg := map[int]bool{}
	for _, pi := range m.candidates(strings.ToLower(ua)) {
		p := m.pats[pi]
		if p.re == nil || !p.re.MatchString(ua) {
			continue
		}
		if p.negate {
			neg[p.bot] = true
		} else {
			pos[p.bot] = true
		}
	}
	var out []int32
	for b := range pos {
		if !neg[b] {
			out = append(out, int32(b))
		}
	}
	return out
}

// requiredLiterals returns a set of lower-case literals such that every
// match of the regex contains at least one of them, or nil if no useful set
// (all >= 3 bytes) exists.
func requiredLiterals(pat string) []string {
	re, err := syntax.Parse(pat, syntax.Perl|syntax.FoldCase)
	if err != nil {
		return nil
	}
	lits := required(re.Simplify())
	for _, l := range lits {
		if len(l) < 3 {
			return nil
		}
	}
	return lits
}

func required(re *syntax.Regexp) []string {
	switch re.Op {
	case syntax.OpLiteral:
		return []string{strings.ToLower(string(re.Rune))}
	case syntax.OpCapture, syntax.OpPlus:
		return required(re.Sub[0])
	case syntax.OpRepeat:
		if re.Min >= 1 {
			return required(re.Sub[0])
		}
	case syntax.OpConcat:
		var best []string
		bestScore := 0
		for _, s := range re.Sub {
			if l := required(s); l != nil {
				if sc := minLen(l); sc > bestScore {
					best, bestScore = l, sc
				}
			}
		}
		return best
	case syntax.OpAlternate:
		var out []string
		for _, s := range re.Sub {
			l := required(s)
			if l == nil {
				return nil
			}
			out = append(out, l...)
		}
		return out
	}
	return nil
}

func minLen(ls []string) int {
	m := 1 << 30
	for _, l := range ls {
		m = min(m, len(l))
	}
	return m
}

func split(s string) []string {
	var out []string
	for _, x := range strings.Split(s, ",") {
		if x = strings.TrimSpace(x); x != "" {
			out = append(out, x)
		}
	}
	return out
}

func each(ctx context.Context, db *sql.DB, q string, fn func(*sql.Rows) error) error {
	rs, err := db.QueryContext(ctx, q)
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
