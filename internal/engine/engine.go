// Package engine is the decision layer: it combines the passive fingerprints,
// User-Agent/header consistency, bot catalogues, IP/ASN reputation, rate
// limits and the challenge into admit / challenge / deny, driven entirely by
// the rules and datasets in SQLite.
package engine

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"antibot/internal/allowlist"
	"antibot/internal/asn"
	"antibot/internal/bots"
	"antibot/internal/challenge"
	"antibot/internal/dataset"
	"antibot/internal/feeds"
	"antibot/internal/goodbots"
	"antibot/internal/gpu"
	"antibot/internal/iprep"
	"antibot/internal/knownfp"
	"antibot/internal/netx"
	"antibot/internal/ratelimit"
	"antibot/internal/store"
	"antibot/internal/tcpfp"
	"antibot/internal/ua"
)

// Actions.
const (
	Admit     = "admit"
	Challenge = "challenge"
	Deny      = "deny"
	RateLimit = "ratelimit"
	Pass      = "challenge-pass"
	Fail      = "challenge-fail"
)

// Decision is the outcome for one request.
type Decision struct {
	Action  string   `json:"action"`
	Score   int      `json:"score"`
	Reasons []string `json:"reasons"`
	// refresh is a clearance cookie value to send back (dual-stack slot fill).
	refresh string
	// clearID identifies the clearance that admitted the request.
	clearID string
}

// Engine is an http.Handler that guards Next.
type Engine struct {
	Store *store.Store
	Allow *allowlist.Store
	DNS   *goodbots.Verifier
	Iss   *challenge.Issuer
	Feeds *feeds.Runner // optional (admin endpoints)
	Next  http.Handler
	Log   *slog.Logger

	data atomic.Pointer[dataset.Data]

	mu      sync.Mutex
	applied *store.Rules
	lim     atomic.Pointer[ratelimit.Limiter]
	botLim  atomic.Pointer[ratelimit.Limiter] // global budget, unverifiable bots
	sess    sessions                          // behaviour per clearance

	// GPU learns pixel hash -> GPU vendor/OS from clean passes (optional).
	GPU *gpu.Store

	// BeaconEnforce: pages carry the beacon script (static_dir injects it;
	// upstream sites add it themselves), so HTML views without beacons
	// revoke the clearance.
	BeaconEnforce bool
	pen           atomic.Pointer[ratelimit.Penalty]
	beh           ratelimit.Counter // bad backend statuses per IP
	rot           rotation          // UAs per client stack

	counts sync.Map // action -> *atomic.Int64
}

// SetData installs a freshly loaded dataset bundle.
func (e *Engine) SetData(d *dataset.Data) { e.data.Store(d) }

// Data returns the active dataset bundle (may be nil before the first load).
func (e *Engine) Data() *dataset.Data { return e.data.Load() }

type facts struct {
	ip     netip.Addr
	tls    *netx.TLSInfo
	http   *httpFP
	ua     ua.Info
	uaRaw  string
	ja4    string // stable JA4
	h2     string // Akamai fingerprint or ""
	asn    asn.Info
	family ua.Family
	st     *netx.State
	tcp    *tcpfp.Match
	cc     string
}

type httpFP struct {
	proto, akamai, pseudo string
	partial               bool
	headerOrder           []string
	fetchMode             string
}

// Apply pushes a rule snapshot's settings into the live components.
func (e *Engine) Apply(r *store.Rules) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.applied == r {
		return
	}
	s := r.Settings
	old := e.applied
	if old == nil || old.Settings.RateRPS != s.RateRPS || old.Settings.RateBurst != s.RateBurst {
		e.lim.Store(ratelimit.New(s.RateRPS, s.RateBurst))
	}
	if old == nil || old.Settings.UnverifiedBotRPM != s.UnverifiedBotRPM {
		e.botLim.Store(ratelimit.New(float64(s.UnverifiedBotRPM)/60, s.UnverifiedBotRPM))
	}
	if old == nil || old.Settings.MaxFailures != s.MaxFailures || old.Settings.Penalty != s.Penalty {
		np := ratelimit.NewPenalty(s.MaxFailures, s.Penalty)
		np.Adopt(e.pen.Load()) // keep current bans
		e.pen.Store(np)
	}
	e.Iss.SetConfig(challenge.Config{
		Difficulty: s.Difficulty, TokenTTL: s.TokenTTL, ClearanceTTL: s.Clearance,
		BindV4Bits: s.BindV4, BindV6Bits: s.BindV6, SignalFailAt: s.SignalFailAt, MinSolveMillis: s.MinSolveMillis,
	})
	e.applied = r
}

// Sweep clears expired limiter/penalty/nonce state.
func (e *Engine) Sweep() {
	if l := e.lim.Load(); l != nil {
		l.Sweep()
	}
	if p := e.pen.Load(); p != nil {
		p.Sweep()
	}
	e.Iss.Sweep()
	e.sess.sweep(time.Now(), 24*time.Hour)
	if r := e.Store.Rules(); r != nil {
		e.beh.Sweep(r.Settings.BadStatusWindow)
		e.rot.sweep(r.Settings.UARotationWindow)
	}
}

func (e *Engine) gather(r *http.Request) facts {
	f := facts{uaRaw: r.UserAgent()}
	if len(f.uaRaw) > maxUA { // real UAs are < 512 bytes; bound all UA work
		f.uaRaw = f.uaRaw[:maxUA]
	}
	f.ua = ua.Parse(f.uaRaw)
	if st := netx.FromContext(r.Context()); st != nil {
		f.st = st
		f.ip = st.Remote.Addr()
		f.tls = st.TLS()
		if h := st.HTTP(); h != nil {
			f.http = &httpFP{proto: h.Proto, akamai: h.Akamai, pseudo: h.PseudoOrder, partial: h.Partial, headerOrder: h.HeaderOrder, fetchMode: h.FetchMode}
		}
	}
	if !f.ip.IsValid() {
		if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
			f.ip = ap.Addr().Unmap()
		}
	}
	if f.tls != nil {
		f.ja4 = f.tls.JA4.Stable
	}
	if f.http != nil {
		f.h2 = f.http.akamai
	}
	if d := e.Data(); d != nil && publicIP(f.ip) {
		f.asn = d.ASN.Lookup(f.ip)
		f.cc = d.Geo.Country(f.ip)
		if f.st != nil && f.st.SYN() != nil && e.Store.Rules().Settings.TCPFingerprinting {
			m := f.st.TCPMatch.Load()
			if m == nil {
				mm := d.TCP.Classify(f.st.SYN())
				f.st.TCPMatch.Store(&mm)
				m = &mm
			}
			f.tcp = m
		}
	}
	return f
}

func (e *Engine) bind(f facts) string { return e.Iss.Binding(f.ip, f.ja4, f.h2, f.uaRaw) }

// ban puts ip in the penalty box and, if configured, persists it. In
// observe mode it only logs: observe must have no side effects, or bans
// collected while testing would hit visitors after switching to enforce.
func (e *Engine) ban(ip netip.Addr, source, note string, ttl time.Duration, s store.Settings) {
	if s.Observe {
		e.Log.Info("would ban (observe mode)", "ip", ip.String(), "source", source, "note", note)
		return
	}
	persist := s.PersistBans
	// Mobile carrier IPv4 is CGNAT: one bot's ban would lock out thousands
	// of phones. Ban briefly, in memory only.
	if ip.Unmap().Is4() && s.MobileBanMinutes > 0 {
		if d := e.Data(); d != nil && d.ASN.Lookup(ip).Mobile {
			ttl, persist = min(ttl, time.Duration(s.MobileBanMinutes)*time.Minute), false
		}
	}
	if !e.pen.Load().BanFor(clientKey(ip), ttl) || !persist {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := e.Store.AddIPRule(ctx, clientKey(ip), "deny", source, note, ttl); err != nil {
			e.Log.Error("persist ban", "err", err)
		}
	}()
}

const maxUA = 1024

// verifyBot checks a bot's published IP ranges, then reverse DNS.
func (e *Engine) verifyBot(ctx context.Context, d *dataset.Data, b *bots.Bot, ip netip.Addr, asn int) bool {
	for _, a := range b.VerifyASNs {
		if asn != 0 && asn == a {
			return true
		}
	}
	for _, f := range b.VerifyFeeds {
		if d.IP.InFeed(f, ip) {
			return true
		}
	}
	if len(b.VerifyDNS) > 0 {
		return e.DNS.Verify(ctx, goodbots.Bot{Name: b.Name, Suffixes: b.VerifyDNS}, ip)
	}
	return false
}

// decide runs the full pipeline for a request.
func (e *Engine) decide(ctx context.Context, r *http.Request, rules *store.Rules, f *facts) Decision {
	d := Decision{}
	data := e.Data()
	softScore := 0
	add := func(code string) {
		if w := rules.W(code); w > 0 {
			d.Score += w
			d.Reasons = append(d.Reasons, code)
			if rules.Soft[code] {
				softScore += w
			}
		}
	}
	done := func(action, why string) Decision {
		d.Action = action
		if why != "" {
			d.Reasons = append(d.Reasons, why)
		}
		return d
	}
	s := rules.Settings

	// Manual / persisted IP rules.
	if rules.IPAllow.Contains(f.ip) {
		return done(Admit, "ip-allow")
	}
	if rules.IPDeny.Contains(f.ip) {
		add("ip-deny")
		return done(Deny, "")
	}
	if hp := s.HoneypotPath; hp != "" && strings.HasPrefix(r.URL.Path, hp) {
		add("honeypot")
		// Prefetchers and link checkers aren't people following a link.
		if mode := r.Header.Get("Sec-Fetch-Mode"); r.Header.Get("Sec-Purpose") != "" || (mode != "" && mode != "navigate") {
			return done(Deny, "honeypot-no-ban")
		}
		e.ban(f.ip, "honeypot", hp, s.TrapBan, s)
		return done(Deny, "")
	}
	if s.TrapsEnabled {
		if t, hit := store.TrapHit(rules.Traps, r.URL.Path, r.RequestURI, f.uaRaw, r.Referer()); hit {
			add("trap")
			// Another site embedding <img src="https://you/.env"> makes its
			// visitors' browsers request the trap: deny, but don't ban.
			if sfs := r.Header.Get("Sec-Fetch-Site"); sfs == "cross-site" || sfs == "same-site" {
				return done(Deny, "trap-cross-site-no-ban")
			}
			e.ban(f.ip, "trap", t.Match+":"+t.Pattern, s.TrapBan, s)
			return done(Deny, "")
		}
	}
	if len(r.Header.Values("User-Agent")) > 1 {
		add("hdr-dup-ua") // browsers send exactly one; we score the first
	}
	if hasDotSegment(r.URL.Path) {
		add("path-dot-segment")
		return done(Deny, "")
	}
	if e.pen.Load().Banned(clientKey(f.ip)) {
		return done(Deny, "penalty-box")
	}
	cleared := false
	rlKey := clientKey(f.ip)
	if c, err := r.Cookie(challenge.CookieName); err == nil {
		if ok, refresh, id := e.Iss.CheckClearance(c.Value, e.Iss.FPBinding(f.ja4, f.h2, f.uaRaw), f.ip); ok {
			if e.sess.revoked(id, time.Now()) {
				d.Reasons = append(d.Reasons, "clearance-revoked")
			} else {
				cleared, d.refresh, d.clearID = true, refresh, id
				rlKey += "|c:" + id // users sharing a NAT don't share a bucket
			}
		}
	}
	if !e.lim.Load().Allow(rlKey) {
		return done(RateLimit, "rate-limit")
	}
	if cr, ok := rules.Countries[f.cc]; ok && f.cc != "" {
		if cr.Action == "deny" {
			return done(Deny, "geo-deny:"+f.cc)
		}
		if cr.Score != 0 {
			d.Score += cr.Score
			d.Reasons = append(d.Reasons, "geo:"+f.cc)
		}
	}

	// User-Agent: empty, manual rules, bot catalogues.
	if f.uaRaw == "" {
		add("ua-empty")
		return done(Deny, "")
	}
	for _, m := range rules.Deny {
		if _, ok := m.Match(f.uaRaw); ok {
			return done(Deny, "ua-deny:"+m.Pattern)
		}
	}
	var scoreCodes []string
	if data != nil {
		matched := data.Bots.Match(f.uaRaw)
		// bot_overrides express the operator's intent and beat catalogue
		// categories: keep only overridden matches when there are any.
		var overridden []*bots.Bot
		for _, b := range matched {
			if b.Override {
				overridden = append(overridden, b)
			}
		}
		if len(overridden) > 0 {
			matched = overridden
		}
		var denyBot, allowBot *bots.Bot
		failedVerified, failedAllow := false, false
		for _, b := range matched {
			switch b.Action {
			case bots.AllowVerified, bots.Allow:
				if b.Verifiable() {
					if e.verifyBot(ctx, data, b, f.ip, f.asn.ASN) {
						return done(Admit, "bot-verified:"+b.Name)
					}
					if b.Action == bots.AllowVerified {
						failedVerified = true
					} else {
						failedAllow = true
					}
				} else if b.Action == bots.Allow && allowBot == nil {
					allowBot = b
				}
			case bots.Deny:
				if denyBot == nil {
					denyBot = b
				}
			}
		}
		seenCode := map[string]bool{}
		for _, b := range matched {
			if b.Action == bots.Score && b.Code != "" && !seenCode[b.Code] {
				seenCode[b.Code] = true
				scoreCodes = append(scoreCodes, b.Code)
			}
		}
		safe := r.Method == http.MethodGet || r.Method == http.MethodHead
		switch {
		case failedVerified:
			add("fake-goodbot")
		case denyBot != nil:
			add("ua-bot-deny")
			return done(Deny, "bot:"+denyBot.Name)
		case allowBot != nil && safe && !badIP(data, f) && s.UnverifiedBotRPM > 0 && e.botLim.Load().Allow("unverified-bots"):
			// UA-only identity (link previews, feed readers): anyone can
			// claim it, so only read-only requests from IPs without abuse,
			// proxy or Tor reputation are admitted.
			return done(Admit, "bot-allowed:"+allowBot.Name)
		case failedAllow:
			// Claims a bot whose network we can check (Meta, X, LinkedIn...)
			// from somewhere else. (A UA that also names an unverifiable
			// bot, like iMessage's "facebookexternalhit Twitterbot", took
			// the budget path above.)
			add("fake-goodbot")
		}
	}
	if pathExempt(r.URL.Path, rules.Exempt) {
		return done(Admit, "exempt-path")
	}

	// Passive network fingerprint.
	if f.tls == nil {
		add("no-tls-fp")
	}
	if f.http == nil {
		add("no-http-fp")
	} else {
		if f.http.partial {
			add("h2-partial")
		}
		if f.tls != nil && ((f.tls.ALPN == "h2") != (f.http.proto == "h2")) {
			add("alpn-mismatch")
		}
	}

	automation := false
	for _, m := range rules.Automation {
		if _, ok := m.Match(f.uaRaw); ok {
			automation = true
			add("ua-automation")
			break
		}
	}
	crawler := false
	if !automation {
		for _, code := range scoreCodes {
			add(code)
			if code == "ua-crawler" {
				crawler = true
			}
		}
	}
	if !crawler && !automation {
		for _, m := range rules.Crawler {
			if _, ok := m.Match(f.uaRaw); ok && (f.ua.Family == ua.Unknown || ua.LooksLikeCrawlerUA(f.uaRaw)) {
				crawler = true
				add("ua-crawler")
				break
			}
		}
	}
	if f.ua.Family == ua.Unknown && !automation && !crawler {
		add("ua-not-browser")
	}
	for _, m := range rules.Suspicious {
		if _, ok := m.Match(f.uaRaw); ok {
			add("ua-suspicious")
			break
		}
	}
	fired := map[string]bool{}
	for _, hr := range rules.Headers {
		if !fired[hr.Code] && hr.Hit(r.Header) {
			fired[hr.Code] = true
			add(hr.Code)
		}
	}
	if f.ua.Family != ua.Unknown && f.http != nil && f.http.proto == "h1" {
		add("http1")
	}

	// Allowlist, known fingerprints, cross-layer consistency.
	entry, match := e.Allow.Lookup(f.ja4, f.h2)
	netFamily := ua.Unknown
	trusted := match == allowlist.Exact
	switch match {
	case allowlist.Exact:
		netFamily = entry.Family
		if f.ua.Family != ua.Unknown && entry.Family != f.ua.Family {
			add("allowlist-ua-mismatch")
		}
	case allowlist.JA4Only:
		if f.h2 != "" {
			add("h2-mismatch")
		}
	}
	if data != nil && f.tls != nil {
		known := data.Known.Lookup(f.tls.JA4.Full, f.ja4)
		browser, tool, malware := false, false, false
		famMatch := f.ua.Family == ua.Unknown
		for _, k := range known {
			if k.Kind == "browser" {
				browser = true
				if k.Family == "" || ua.Family(k.Family) == f.ua.Family {
					famMatch = true
				}
			} else if k.Kind == "malware" {
				malware = true
			} else if k.Kind == "library" || k.Kind == "tool" {
				tool = true
			}
		}
		switch {
		case malware && !browser:
			add("ja4-known-malware")
		case tool && !browser:
			add("ja4-known-tool")
		}
		var j3browser, j3tool, j3malware bool
		for _, k := range data.Known.LookupJA3(f.tls.JA4.JA3) {
			switch k.Kind {
			case "browser":
				j3browser = true
			case "malware":
				j3malware = true
			case "tool", "library":
				j3tool = true
			}
		}
		switch {
		case j3malware && !j3browser:
			add("ja3-known-malware")
		case j3tool && !j3browser:
			add("ja3-known-tool")
		}
		if browser && !famMatch && match != allowlist.Exact {
			add("known-browser-mismatch")
		}
		if _, ok := data.Known.ToolTuple(f.ja4, f.h2); ok && match != allowlist.Exact {
			add("tuple-known-tool")
		}
		if kb, ok := data.Known.ExactBrowser(f.ja4, f.h2); ok && match == allowlist.None {
			netFamily = ua.Family(kb.Family)
			if s.TrustKnownBrowsers && (kb.Family == "" || ua.Family(kb.Family) == f.ua.Family) {
				trusted = true
			}
		}
	}
	if match == allowlist.None && !trusted && f.ja4 != "" {
		add("ja4-unknown")
		e.Allow.RecordUnknown(f.ja4, f.h2, f.ua.Family, f.ua.Label())
	}
	if netFamily == ua.Unknown && f.http != nil {
		netFamily = rules.H2Families[f.http.pseudo]
	}
	f.family = netFamily
	if netFamily != ua.Unknown && f.ua.Family != ua.Unknown && netFamily != f.ua.Family && match != allowlist.Exact {
		add("family-mismatch")
	}
	for _, code := range ua.CheckHeaders(f.ua, r.Header) {
		add(code)
	}
	// Header order (HTTP/2, first request on the connection) vs the
	// recorded orders of the claimed engine's real browsers.
	// Only judged when that first request was a navigation (or sent no
	// Sec-Fetch-* at all): fetch()/XHR use a different order in Chrome.
	if data != nil && f.http != nil && f.http.proto == "h2" && len(f.http.headerOrder) > 0 &&
		(f.http.fetchMode == "navigate" || f.http.fetchMode == "") &&
		(f.ua.Family == ua.Chromium || f.ua.Family == ua.Gecko) &&
		!knownfp.OrderConsistent(f.http.headerOrder, data.Known.HeaderOrders(string(f.ua.Family))) {
		add("hdr-order-mismatch")
	}

	// TCP vs TLS round trip: a SOCKS/CONNECT proxy (residential proxy pools)
	// terminates TCP near us while TLS goes on to the real client.
	if f.tls != nil && f.tls.TCPRTT > 0 {
		if extra := f.tls.Handshake - f.tls.TCPRTT; extra > 80*time.Millisecond && f.tls.Handshake > 3*f.tls.TCPRTT {
			add("rtt-proxy")
		}
	}

	// UA rotation: one client stack, many User-Agents (or two engines).
	if f.ja4 != "" && s.UARotationMax > 0 && s.UARotationWindow > 0 {
		key := clientKey(f.ip) + "|" + f.ja4 + "|" + f.h2
		if f.tcp != nil {
			key += "|" + f.tcp.JA4T
		}
		// Count distinct browser/OS identities, not raw strings: behind
		// CGNAT many real users share IP+JA4+h2 and differ only in version.
		ident := f.uaRaw
		if f.ua.Browser != "" {
			ident = f.ua.Browser + "|" + f.ua.OS + "|" + strconv.FormatBool(f.ua.Mobile)
		}
		n, fams := e.rot.observe(key, ident, f.ua.Family, s.UARotationWindow)
		switch {
		case fams > 1:
			add("ua-rotation-family")
		case n > s.UARotationMax:
			add("ua-rotation")
		}
	}
	// Learned / seeded JA4 -> browser version range.
	// Only for engines that bundle their own TLS library (Chromium:
	// BoringSSL, Gecko: NSS). Safari and every iOS browser use the OS TLS
	// stack, so their version and JA4 move independently.
	if f.ja4 != "" && f.ua.Browser != "" && f.ua.Major > 0 && (f.ua.Family == ua.Chromium || f.ua.Family == ua.Gecko) {
		// Feed seeds only widen ranges; enforcement needs learned passes
		// (seeds are sparse points, e.g. an ESR release may be missing).
		if vr, ok := e.Allow.VersionRangeFor(f.ja4, f.ua.Browser); ok {
			if vr.Passes >= s.VersionMinPasses && f.ua.Major < vr.Min-s.VersionTolerance {
				add("ua-version-mismatch")
			}
			// Stale TLS profile with an updated UA: the browser is known to
			// have moved to a newer TLS stack that covers the claimed version.
			// Learned evidence only: Chrome for Testing seeds differ from
			// branded Chrome (extra TLS extension from 151), so a seeded
			// "newer generation" would flag real users.
			if vr.Passes >= s.VersionMinPasses && f.ua.Major > vr.Max+s.VersionTolerance {
				if next, ok := e.Allow.NewerGeneration(f.ua.Browser, vr.Max, s.VersionMinPasses); ok && f.ua.Major >= next {
					add("ua-version-stale-tls")
				}
			}
		}
	}

	// TCP SYN: kernel-level OS and scanner signatures.
	if f.tcp != nil {
		if f.tcp.Tool {
			add("tcp-tool")
		}
		if data != nil {
			tool, other := false, false
			for _, k := range data.Known.LookupJA4T(f.tcp.JA4T) {
				switch k.Kind {
				case "tool", "library", "malware":
					tool = true
				default: // browser / unknown: an ordinary OS stack uses this JA4T too
					other = true
				}
			}
			if tool && !other {
				add("ja4t-known-tool")
			}
		}
		if uaOS := tcpfp.OSFamily(f.ua.OS); f.tcp.OS != "" && f.tcp.OS != "other" && uaOS != "" && uaOS != "other" && f.tcp.OS != uaOS {
			add("tcp-os-mismatch")
		}
	}

	// IP + ASN reputation: max per category, summed across categories.
	// Private/loopback sources skip it: bogon lists contain them, and they
	// mean a local test or a proxy in front (see the startup warning).
	if data != nil && publicIP(f.ip) {
		hits := data.IP.Lookup(f.ip)
		if f.asn.Score > 0 {
			hits = append(hits, iprep.Hit{Feed: "asn" + strconv.Itoa(f.asn.ASN), Category: f.asn.Category, Score: f.asn.Score})
		}
		sc, why := iprep.CategoryScore(hits)
		d.Score += sc
		d.Reasons = append(d.Reasons, why...)
	}

	// A client that solved the challenge with this exact stack is admitted
	// even if shared-network signals (rotation by NAT neighbours, relays)
	// piled up since: hard denies all returned earlier.
	if cleared {
		return done(Admit, "clearance")
	}
	if d.Score >= s.DenyAt && d.Score-softScore >= s.DenyAt {
		return done(Deny, "")
	}
	if s.AdmitOnFingerprint && trusted && d.Score < s.AdmitBelow {
		return done(Admit, "fingerprint")
	}
	return done(Challenge, "")
}

func pathExempt(p string, prefixes []string) bool {
	for _, x := range prefixes {
		if strings.HasPrefix(p, x) {
			return true
		}
	}
	return false
}

// ServeHTTP implements http.Handler.
func (e *Engine) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	rules := e.Store.Rules()
	e.Apply(rules)
	f := e.gather(r)
	e.warnPrivate(f.ip)

	if strings.HasPrefix(r.URL.Path, "/.antibot/") {
		e.serveInternal(w, r, rules, f)
		return
	}
	if r.URL.Path == "/robots.txt" && rules.Settings.RobotsTxt != "" {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		io.WriteString(w, rules.Settings.RobotsTxt)
		if hp := rules.Settings.HoneypotPath; hp != "" { // well-behaved crawlers never reach it
			io.WriteString(w, "\n\nUser-agent: *\nDisallow: "+hp+"\n")
		}
		return
	}

	d := e.decide(r.Context(), r, rules, &f)
	e.record(r, f, d, rules)

	if rules.Settings.Observe {
		e.forward(w, r, rules, f, d)
		return
	}
	switch d.Action {
	case Admit:
		e.forward(w, r, rules, f, d)
	case Challenge:
		e.serveChallenge(w, r, rules, f, d.Score)
	case RateLimit:
		w.Header().Set("Retry-After", "10")
		http.Error(w, "Too many requests", http.StatusTooManyRequests)
	default:
		http.Error(w, "Forbidden", http.StatusForbidden)
	}
}

var internalHeaderPrefixes = []string{"x-antibot-", "x-ja4", "x-ja3", "x-http2", "x-h2-"}

// isInternalHeader matches our header namespace case-insensitively and with
// "_" for "-" (CGI/PHP/WSGI backends merge X_Antibot_Action into the same
// variable as X-Antibot-Action).
func isInternalHeader(k string) bool {
	k = strings.ToLower(strings.ReplaceAll(k, "_", "-"))
	for _, p := range internalHeaderPrefixes {
		if strings.HasPrefix(k, p) {
			return true
		}
	}
	return false
}

// hasDotSegment reports "." or ".." path segments ("/" or "\" separated).
func hasDotSegment(p string) bool {
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool { return r == '/' || r == '\\' }) {
		if seg == "." || seg == ".." {
			return true
		}
	}
	return false
}

// statusWriter records the backend's status code.
type statusWriter struct {
	http.ResponseWriter
	code int
}

func (s *statusWriter) WriteHeader(c int) {
	if s.code == 0 {
		s.code = c
	}
	s.ResponseWriter.WriteHeader(c)
}

func (s *statusWriter) Write(b []byte) (int, error) {
	if s.code == 0 {
		s.code = http.StatusOK
	}
	return s.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach Flush/Hijack etc.
func (s *statusWriter) Unwrap() http.ResponseWriter { return s.ResponseWriter }

func setClearance(w http.ResponseWriter, val string, ttl time.Duration) {
	http.SetCookie(w, &http.Cookie{
		Name: challenge.CookieName, Value: val, Path: "/", MaxAge: int(ttl.Seconds()),
		HttpOnly: true, Secure: true, SameSite: http.SameSiteLaxMode,
	})
}

func (e *Engine) forward(w http.ResponseWriter, r *http.Request, rules *store.Rules, f facts, d Decision) {
	if d.refresh != "" {
		setClearance(w, d.refresh, e.Iss.Config().ClearanceTTL)
	}
	sw := &statusWriter{ResponseWriter: w}
	defer func() {
		s := rules.Settings
		// Broken images/scripts on a page are the site's bug, not the
		// visitor's: count navigations and non-browser requests only.
		if d.clearID != "" && isPageView(r, sw.code, sw.Header().Get("Content-Type")) {
			beaconMax := 0
			if e.BeaconEnforce {
				beaconMax = s.BeaconMissMax
			}
			if why := e.sess.pageView(d.clearID, time.Now(), beaconMax, s.PageViewsPerMin, s.Clearance); why != "" {
				e.Log.Info("clearance revoked", "ip", f.ip.String(), "reason", why)
				e.count("revoked-" + why)
				e.record(r, f, Decision{Action: "revoke", Reasons: []string{"revoked-" + why}}, rules)
			}
		}
		dest := r.Header.Get("Sec-Fetch-Dest")
		counts := dest == "" || dest == "document" || dest == "iframe" || dest == "empty"
		if counts && s.BadStatus[sw.code] && e.beh.Hit(clientKey(f.ip), s.BadStatusWindow, s.BadStatusMax) {
			e.Log.Info("behaviour ban", "ip", f.ip.String(), "reason", "bad-status-burst")
			e.count("behavior-ban")
			e.ban(f.ip, "behavior", "burst of "+strconv.Itoa(s.BadStatusMax)+" bad responses", s.BehaviorBan, s)
		}
	}()
	w = sw
	for k := range r.Header {
		if isInternalHeader(k) {
			delete(r.Header, k)
		}
	}
	// "Connection: X-Antibot-Action" would make the proxy drop our verdict
	// as a hop-by-hop header: remove such tokens.
	if conn := r.Header.Values("Connection"); len(conn) > 0 {
		var keep []string
		for _, v := range conn {
			for _, tok := range strings.Split(v, ",") {
				if tok = strings.TrimSpace(tok); tok != "" && !isInternalHeader(tok) {
					keep = append(keep, tok)
				}
			}
		}
		r.Header.Del("Connection")
		if len(keep) > 0 {
			r.Header.Set("Connection", strings.Join(keep, ", "))
		}
	}
	stripCookie(r, challenge.CookieName) // ours: the origin never needs it (and it would defeat caching)
	r.Header.Set("X-Antibot-Action", d.Action)
	r.Header.Set("X-Antibot-Score", strconv.Itoa(d.Score))
	if len(d.Reasons) > 0 {
		r.Header.Set("X-Antibot-Reasons", strings.Join(d.Reasons, ","))
	}
	if f.tls != nil {
		r.Header.Set("X-Antibot-Ja4", f.tls.JA4.Full)
	}
	if f.h2 != "" {
		r.Header.Set("X-Antibot-H2", f.h2)
		if f.tls != nil && f.tls.TCPRTT > 0 {
			r.Header.Set("X-Antibot-Rtt", "tcp="+strconv.FormatInt(f.tls.TCPRTT.Milliseconds(), 10)+"ms tls="+strconv.FormatInt(f.tls.Handshake.Milliseconds(), 10)+"ms")
		}
		if f.st != nil {
			if hf := f.st.HTTP(); hf != nil && hf.HeadersPrio != "" {
				r.Header.Set("X-Antibot-H2-Prio", hf.HeadersPrio)
			}
		}
	}
	if f.asn.ASN != 0 {
		r.Header.Set("X-Antibot-Asn", strconv.Itoa(f.asn.ASN))
	}
	if f.cc != "" {
		r.Header.Set("X-Antibot-Country", f.cc)
	}
	if f.tcp != nil {
		r.Header.Set("X-Antibot-Ja4t", f.tcp.JA4T)
		if f.tcp.OS != "" {
			r.Header.Set("X-Antibot-Tcp-Os", f.tcp.OS)
		}
	}
	e.Next.ServeHTTP(w, r)
}

func wantsHTML(r *http.Request) bool {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return false
	}
	if m := r.Header.Get("Sec-Fetch-Mode"); m != "" {
		return m == "navigate"
	}
	return strings.Contains(r.Header.Get("Accept"), "text/html")
}

func (e *Engine) serveChallenge(w http.ResponseWriter, r *http.Request, rules *store.Rules, f facts, score int) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "frame-ancestors 'none'")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Robots-Tag", "noindex")
	if !wantsHTML(r) {
		h.Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"error":"challenge_required"}`)
		return
	}
	// Escalation: one extra proof-of-work bit per challenge_bits_per points
	// of request risk, capped (lower on phones, whose CPUs are slow).
	s := rules.Settings
	extra := 0
	if s.ChallengeBitsPer > 0 {
		extra = min(score/s.ChallengeBitsPer, s.ChallengeExtraBitsMax)
		if f.ua.Mobile {
			extra = min(extra, s.ChallengeExtraBitsMax/2)
		}
	}
	tok, diff := e.Iss.IssueHarder(e.bind(f), r.URL.RequestURI(), extra)
	h.Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	if r.Method == http.MethodHead {
		return
	}
	if err := challenge.Render(w, challenge.PageData{Token: tok, Difficulty: diff, SiteName: rules.Settings.SiteName, Probe: e.Iss.ProbeJS(tok), Honeypot: s.HoneypotPath}); err != nil {
		e.Log.Error("render challenge", "err", err)
	}
}

func (e *Engine) serveInternal(w http.ResponseWriter, r *http.Request, rules *store.Rules, f facts) {
	switch {
	case r.URL.Path == BeaconPath && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		io.WriteString(w, beaconJS)
		return
	case r.URL.Path == strings.TrimSuffix(BeaconPath, ".js") && r.Method == http.MethodPost:
		if c, err := r.Cookie(challenge.CookieName); err == nil {
			if ok, _, id := e.Iss.CheckClearance(c.Value, e.Iss.FPBinding(f.ja4, f.h2, f.uaRaw), f.ip); ok {
				e.sess.beacon(id, time.Now())
			}
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.URL.Path != "/.antibot/verify" || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	writeJSON := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(10 * time.Second))
	key := clientKey(f.ip)
	pen := e.pen.Load()
	if rules.IPDeny.Contains(f.ip) || pen.Banned(key) {
		writeJSON(http.StatusForbidden, map[string]any{"ok": false})
		return
	}
	if !e.lim.Load().Allow(key) {
		writeJSON(http.StatusTooManyRequests, map[string]any{"ok": false})
		return
	}
	var sub challenge.Submission
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&sub); err != nil {
		writeJSON(http.StatusBadRequest, map[string]any{"ok": false})
		return
	}
	view := challenge.UAView{Family: string(f.ua.Family), EngineMajor: f.ua.EngineMajor, Mobile: f.ua.Mobile,
		OS: f.ua.OS, SecCHUA: r.Header.Get("Sec-CH-UA"), AcceptLang: r.Header.Get("Accept-Language")}
	res := e.Iss.Verify(sub, e.bind(f), f.uaRaw, view, rules.W)
	if d := e.Data(); d != nil && res.Fatal == "" && f.cc != "" && sub.Signals.TZ != "" && !challenge.PrivacyMode(sub.Signals, view) {
		if ccs := d.Geo.TZCountries(sub.Signals.TZ); len(ccs) > 0 && !slices.Contains(ccs, f.cc) {
			if w := rules.W("js-tz-country-mismatch"); w > 0 {
				res.Score += w
				res.Reasons = append(res.Reasons, "js-tz-country-mismatch")
				res.OK = res.Score < e.Iss.Config().SignalFailAt
			}
		}
	}

	// Pixel truth vs claimed GPU: a known software-rasteriser pixel hash
	// under a renderer string that names a real GPU means the string is
	// spoofed (a server browser dressed up as a desktop).
	if res.Fatal == "" {
		if kind := rules.RenderHashes[strings.ToLower(sub.Signals.GLHash)]; kind == "software" {
			code := "js-gl-software-pixels"
			if sub.Signals.GLRenderer != "" && !challenge.SoftwareRenderer(sub.Signals.GLRenderer) {
				code = "js-gl-software-spoofed"
			}
			if challenge.SoftwareRenderer(sub.Signals.GLRenderer) {
				code = "" // already js-software-gl
			}
			if w := rules.W(code); code != "" && w > 0 {
				res.Score += w
				res.Reasons = append(res.Reasons, code)
				res.OK = res.Score < e.Iss.Config().SignalFailAt
			}
		}
	}

	// Learned pixel truth: a hash established for another GPU vendor or OS.
	if res.Fatal == "" && e.GPU != nil && sub.Signals.GLX && !challenge.PrivacyMode(sub.Signals, view) {
		vm, om := e.GPU.Index().Verdict(sub.Signals.GLHash, gpu.Vendor(sub.Signals.GLRenderer), f.ua.OS)
		for code, hit := range map[string]bool{"js-gl-hash-vendor-mismatch": vm, "js-gl-hash-os-mismatch": om} {
			if w := rules.W(code); hit && w > 0 {
				res.Score += w
				res.Reasons = append(res.Reasons, code)
				res.OK = res.Score < e.Iss.Config().SignalFailAt
			}
		}
	}

	failed := func() {
		if !rules.Settings.Observe && pen.Fail(key) {
			e.ban(f.ip, "penalty", "challenge failures", rules.Settings.Penalty, rules.Settings)
		}
	}
	d := Decision{Score: res.Score, Reasons: res.Reasons}
	switch {
	case res.Fatal == "expired" || res.Fatal == "binding-mismatch":
		d.Action, d.Reasons = Fail, append(d.Reasons, res.Fatal)
		e.record(r, f, d, rules)
		writeJSON(http.StatusForbidden, map[string]any{"ok": false, "retry": true})
		return
	case res.Fatal != "":
		failed()
		d.Action, d.Reasons = Fail, append(d.Reasons, res.Fatal)
		e.record(r, f, d, rules)
		writeJSON(http.StatusForbidden, map[string]any{"ok": false})
		return
	case !res.OK && !hardReason(res.Reasons, rules) && res.Score < rules.Settings.ContinueMaxScore && !res.Button:
		// Gray zone: only soft signals (privacy tools, odd setups). A
		// person gets a "Continue" button instead of a dead end; no penalty.
		d.Action, d.Reasons = Fail, append(d.Reasons, "offer-continue")
		e.record(r, f, d, rules)
		writeJSON(http.StatusForbidden, map[string]any{"ok": false, "button": e.Iss.IssueButton(e.bind(f), res.Return)})
		return
	case !res.OK && !hardReason(res.Reasons, rules) && res.Score < rules.Settings.ContinueMaxScore && res.Button:
		res.OK = true // clicked through the gray zone: short clearance below
		d.Reasons = append(d.Reasons, "continue-click")
	case !res.OK:
		failed()
		d.Action = Fail
		e.record(r, f, d, rules)
		writeJSON(http.StatusForbidden, map[string]any{"ok": false})
		return
	}

	// Risk-scored clearance: a pass with any signal raised lasts shorter and
	// is re-checked sooner.
	var short time.Duration
	if res.Score > 0 {
		short = time.Duration(rules.Settings.ClearanceBorderlineMin) * time.Minute
	}
	val, ttl := e.Iss.ClearanceFor(e.Iss.FPBinding(f.ja4, f.h2, f.uaRaw), f.ip, short)
	setClearance(w, val, ttl)
	d.Action = Pass
	if s := sub.Signals; e.GPU != nil && res.Score == 0 && s.GLX && s.GLHash != "" && !challenge.PrivacyMode(s, view) {
		prefix := challenge.Prefix(f.ip, rules.Settings.BindV4, rules.Settings.BindV6)
		hash, vendor, os := strings.ToLower(s.GLHash), gpu.Vendor(s.GLRenderer), f.ua.OS
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := e.GPU.Record(ctx, hash, vendor, os, prefix); err != nil {
				e.Log.Error("gpu learner", "err", err)
			}
		}()
	}
	if f.tls != nil && f.ua.Family != ua.Unknown {
		if err := e.Allow.RecordVersion(r.Context(), f.ja4, f.ua); err != nil {
			e.Log.Error("version learner", "err", err)
		}
		prefix := challenge.Prefix(f.ip, rules.Settings.BindV4, rules.Settings.BindV6)
		after := rules.Settings.PromoteAfter
		if !e.learnable(f) {
			after = 0 // counted as a pass, never promoted
		}
		promoted, err := e.Allow.ChallengePassed(r.Context(), f.ja4, f.h2, f.ua.Family, f.ua.Label(), prefix, after)
		if err != nil {
			e.Log.Error("learner", "err", err)
		} else if promoted {
			d.Reasons = append(d.Reasons, "learned")
			e.Log.Info("allowlist learned tuple", "ja4", f.ja4, "h2", f.h2, "family", f.ua.Family, "label", f.ua.Label())
		}
	}
	e.record(r, f, d, rules)
	writeJSON(http.StatusOK, map[string]any{"ok": true, "return": res.Return})
}

func (e *Engine) count(action string) {
	v, _ := e.counts.LoadOrStore(action, new(atomic.Int64))
	v.(*atomic.Int64).Add(1)
}

// Counts returns in-memory decision counters since start.
func (e *Engine) Counts() map[string]int64 {
	out := map[string]int64{}
	e.counts.Range(func(k, v any) bool {
		out[k.(string)] = v.(*atomic.Int64).Load()
		return true
	})
	return out
}

func (e *Engine) record(r *http.Request, f facts, d Decision, rules *store.Rules) {
	e.count(d.Action)
	if d.Action == Admit && !rules.Settings.LogAdmits {
		return
	}
	ja4Full := ""
	if f.tls != nil {
		ja4Full = f.tls.JA4.Full
	}
	ev := store.Event{
		TS: time.Now(), IP: f.ip.String(), Method: r.Method, Host: r.Host, Path: r.URL.Path,
		Action: d.Action, Score: d.Score, Reasons: d.Reasons, JA4: ja4Full, H2: f.h2, UA: f.uaRaw,
		Observe: rules.Settings.Observe, ASN: f.asn.ASN, Org: f.asn.Org, CC: f.cc,
	}
	e.Store.LogEvent(ev)
	e.Log.Info("decision", "action", d.Action, "score", d.Score, "reasons", d.Reasons, "ip", ev.IP, "asn", ev.ASN,
		"method", r.Method, "path", r.URL.Path, "ja4", ja4Full, "ja3", ja3Of(f), "ja4_r", ja4rOf(f), "tcp", f.tcp, "h2", f.h2, "ua", f.uaRaw, "observe", ev.Observe)
}

// PenaltyCount is the number of IPs in the penalty box.
func (e *Engine) PenaltyCount() int {
	if p := e.pen.Load(); p != nil {
		return p.Count()
	}
	return 0
}

// Explain runs the decision pipeline for an arbitrary IP and User-Agent
// without side effects on counters (admin /lookup). Traps and rate limits
// are skipped.
func (e *Engine) Explain(ctx context.Context, ip netip.Addr, uaStr string) map[string]any {
	out := map[string]any{"ip": ip.String(), "ua": ua.Parse(uaStr)}
	d := e.Data()
	if d == nil {
		return out
	}
	out["asn"] = d.ASN.Lookup(ip)
	out["country"] = d.Geo.Country(ip)
	out["ip_hits"] = d.IP.Lookup(ip)
	sc, why := iprep.CategoryScore(d.IP.Lookup(ip))
	out["ip_score"], out["ip_reasons"] = sc, why
	var bs []map[string]any
	for _, b := range d.Bots.Match(uaStr) {
		item := map[string]any{"bot": b}
		if (b.Action == bots.AllowVerified || b.Action == bots.Allow) && b.Verifiable() {
			item["verified"] = e.verifyBot(ctx, d, b, ip, d.ASN.Lookup(ip).ASN)
		}
		bs = append(bs, item)
	}
	out["bots"] = bs
	rules := e.Store.Rules()
	out["ip_allow"], out["ip_deny"] = rules.IPAllow.Contains(ip), rules.IPDeny.Contains(ip)
	return out
}

func ja3Of(f facts) string {
	if f.tls == nil {
		return ""
	}
	return f.tls.JA4.JA3
}

func ja4rOf(f facts) string {
	if f.tls == nil {
		return ""
	}
	return f.tls.JA4.Raw
}

// badIP reports reputation categories that disqualify a UA-only bot claim.
func badIP(d *dataset.Data, f *facts) bool {
	if d == nil {
		return false
	}
	for _, h := range d.IP.Lookup(f.ip) {
		switch h.Category {
		case "drop", "malware", "abuse", "scanner", "proxy", "tor", "crowdsec":
			return true
		}
	}
	return f.asn.Category == "drop"
}

// publicIP reports whether ip is a routable internet address.
func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() &&
		!ip.IsUnspecified() && !ip.IsMulticast() && !(ip.Is4() && ip.As4()[0] == 100 && ip.As4()[1]&0xc0 == 64) // 100.64/10 CGNAT
}

var privateWarned atomic.Bool

// warnPrivate logs once when traffic arrives from non-public addresses:
// usually a proxy/load balancer in front, which hides real client IPs (and
// their TLS/TCP fingerprints) from antibot.
func (e *Engine) warnPrivate(ip netip.Addr) {
	if !publicIP(ip) && ip.IsValid() && !ip.IsLoopback() && privateWarned.CompareAndSwap(false, true) {
		e.Log.Warn("requests from a private address: is a proxy/load balancer in front of antibot? It must receive client connections directly", "ip", ip.String())
	}
}

// clientKey identifies a client for rate limits, the penalty box and bans:
// the address for IPv4, the /64 for IPv6 (one subscriber gets a whole /64,
// so per-address keys would let a single client rotate around every limit).
func clientKey(ip netip.Addr) string { return netx.ClientKey(ip) }

// AdmitConn is netx.Listener.Admit: before any TLS work, refuse banned
// clients (manual/persisted deny rules, penalty box) and clients over the
// per-client connection cap. Observe mode refuses nothing.
func (e *Engine) AdmitConn(ip netip.Addr, open int) bool {
	rules := e.Store.Rules()
	s := rules.Settings
	if s.Observe || rules.IPAllow.Contains(ip) {
		return true
	}
	if s.MaxConnsPerClient > 0 && open >= s.MaxConnsPerClient {
		e.count("conn-limit")
		return false
	}
	if rules.IPDeny.Contains(ip) || e.pen.Load().Banned(clientKey(ip)) {
		e.count("conn-refused")
		return false
	}
	return true
}

// learnable: tuples known as tools, libraries or malware (or HTTP/2 that only
// impersonators send) are never promoted to the allowlist, however many
// networks pass the challenge with them.
func (e *Engine) learnable(f facts) bool {
	d := e.Data()
	if d == nil || f.tls == nil {
		return true
	}
	if _, tool := d.Known.ToolTuple(f.ja4, f.h2); tool {
		return false
	}
	for _, k := range d.Known.Lookup(f.tls.JA4.Full, f.ja4) {
		switch k.Kind {
		case "tool", "library", "malware":
			return false
		}
	}
	return true
}

// stripCookie removes one cookie from the Cookie header(s) at the string
// level (re-serialising would drop cookies Go considers malformed).
func stripCookie(r *http.Request, name string) {
	vals := r.Header.Values("Cookie")
	if len(vals) == 0 {
		return
	}
	var keep []string
	for _, v := range vals {
		for _, part := range strings.Split(v, ";") {
			p := strings.TrimSpace(part)
			if p == "" {
				continue
			}
			if k, _, _ := strings.Cut(p, "="); strings.TrimSpace(k) == name {
				continue
			}
			keep = append(keep, p)
		}
	}
	r.Header.Del("Cookie")
	if len(keep) > 0 {
		r.Header.Set("Cookie", strings.Join(keep, "; "))
	}
}

// hardReason: any reason weighing at least 100 is a tell no real browser
// produces; those never get the click-to-continue round.
func hardReason(reasons []string, rules *store.Rules) bool {
	for _, r := range reasons {
		if rules.W(r) >= 100 {
			return true
		}
	}
	return false
}
