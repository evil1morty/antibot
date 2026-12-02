package engine

import (
	"context"
	"net/http"
	"net/netip"
	"strconv"
	"strings"
	"time"

	"github.com/evil1morty/antibot/internal/allowlist"
	"github.com/evil1morty/antibot/internal/bots"
	"github.com/evil1morty/antibot/internal/challenge"
	"github.com/evil1morty/antibot/internal/dataset"
	"github.com/evil1morty/antibot/internal/goodbots"
	"github.com/evil1morty/antibot/internal/iprep"
	"github.com/evil1morty/antibot/internal/knownfp"
	"github.com/evil1morty/antibot/internal/store"
	"github.com/evil1morty/antibot/internal/tcpfp"
	"github.com/evil1morty/antibot/internal/ua"
)

// evaluation is the state of one request's decision.
type evaluation struct {
	e     *Engine
	r     *http.Request
	rules *store.Rules
	s     store.Settings
	f     *facts
	data  *dataset.Data

	d          Decision
	soft       int  // part of d.Score from soft weights
	cleared    bool // valid, unrevoked clearance cookie
	trusted    bool // fingerprint alone may admit (admit_on_fingerprint)
	match      allowlist.Match
	scoreCodes []string // codes of bots whose policy is "score"
}

// decide runs the pipeline: hard gates and identity first (they may end
// the evaluation), then scoring stages, then the verdict.
func (e *Engine) decide(ctx context.Context, r *http.Request, rules *store.Rules, f *facts) Decision {
	v := &evaluation{e: e, r: r, rules: rules, s: rules.Settings, f: f, data: e.Data()}
	if v.gate() || v.identify(ctx) {
		return v.d
	}
	v.passive()
	v.fingerprints()
	v.consistency()
	v.reputation()
	return v.conclude()
}

func (v *evaluation) add(code string) {
	if w := v.rules.W(code); w > 0 {
		v.d.Score += w
		v.d.Reasons = append(v.d.Reasons, code)
		if v.rules.Soft[code] {
			v.soft += w
		}
	}
}

// end sets the action and reports true, so stages can `return v.end(...)`.
func (v *evaluation) end(action, why string) bool {
	v.d.Action = action
	if why != "" {
		v.d.Reasons = append(v.d.Reasons, why)
	}
	return true
}

// gate applies manual IP rules, the honeypot and traps, path checks, the
// penalty box, the clearance cookie, rate limits and country rules.
func (v *evaluation) gate() bool {
	e, r, f, s := v.e, v.r, v.f, v.s
	if v.rules.IPAllow.Contains(f.ip) {
		return v.end(Admit, "ip-allow")
	}
	if v.rules.IPDeny.Contains(f.ip) {
		v.add("ip-deny")
		return v.end(Deny, "")
	}
	if hp := s.HoneypotPath; hp != "" && strings.HasPrefix(r.URL.Path, hp) {
		v.add("honeypot")
		if mode := r.Header.Get("Sec-Fetch-Mode"); r.Header.Get("Sec-Purpose") != "" || (mode != "" && mode != "navigate") {
			return v.end(Deny, "honeypot-no-ban") // prefetchers and link checkers
		}
		e.ban(f.ip, "honeypot", hp, s.TrapBan, s)
		return v.end(Deny, "")
	}
	if s.TrapsEnabled {
		if t, hit := store.TrapHit(v.rules.Traps, r.URL.Path, r.RequestURI, f.uaRaw, r.Referer()); hit {
			v.add("trap")
			// A third-party page embedding <img src=".../.env"> makes its
			// visitors hit the trap: deny without banning them.
			if sfs := r.Header.Get("Sec-Fetch-Site"); sfs == "cross-site" || sfs == "same-site" {
				return v.end(Deny, "trap-cross-site-no-ban")
			}
			e.ban(f.ip, "trap", t.Match+":"+t.Pattern, s.TrapBan, s)
			return v.end(Deny, "")
		}
	}
	if len(r.Header.Values("User-Agent")) > 1 {
		v.add("hdr-dup-ua")
	}
	if hasDotSegment(r.URL.Path) {
		v.add("path-dot-segment")
		return v.end(Deny, "")
	}
	if e.pen.Load().Banned(clientKey(f.ip)) {
		return v.end(Deny, "penalty-box")
	}
	rlKey := clientKey(f.ip)
	if c, err := r.Cookie(challenge.CookieName); err == nil {
		if ok, refresh, id := e.Iss.CheckClearance(c.Value, e.Iss.FPBinding(f.ja4, f.h2, f.uaRaw), f.ip); ok {
			if e.sess.revoked(id, time.Now()) {
				v.d.Reasons = append(v.d.Reasons, "clearance-revoked")
			} else {
				v.cleared, v.d.refresh, v.d.clearID = true, refresh, id
				rlKey += "|c:" + id // NAT neighbours get their own buckets
			}
		}
	}
	if !e.lim.Load().Allow(rlKey) {
		return v.end(RateLimit, "rate-limit")
	}
	if cr, ok := v.rules.Countries[f.cc]; ok && f.cc != "" {
		if cr.Action == "deny" {
			return v.end(Deny, "geo-deny:"+f.cc)
		}
		if cr.Score != 0 {
			v.d.Score += cr.Score
			v.d.Reasons = append(v.d.Reasons, "geo:"+f.cc)
		}
	}
	return false
}

// identify applies User-Agent deny rules, the bot catalogue and exempt paths.
func (v *evaluation) identify(ctx context.Context) bool {
	r, f := v.r, v.f
	if f.uaRaw == "" {
		v.add("ua-empty")
		return v.end(Deny, "")
	}
	for _, m := range v.rules.Deny {
		if _, ok := m.Match(f.uaRaw); ok {
			return v.end(Deny, "ua-deny:"+m.Pattern)
		}
	}
	if v.data != nil && v.bots(ctx) {
		return true
	}
	if pathExempt(r.URL.Path, v.rules.Exempt) {
		return v.end(Admit, "exempt-path")
	}
	return false
}

func (v *evaluation) bots(ctx context.Context) bool {
	e, r, f, data := v.e, v.r, v.f, v.data
	matched := data.Bots.Match(f.uaRaw)
	// Operator overrides beat catalogue categories.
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
					return v.end(Admit, "bot-verified:"+b.Name)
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
	seen := map[string]bool{}
	for _, b := range matched {
		if b.Action == bots.Score && b.Code != "" && !seen[b.Code] {
			seen[b.Code] = true
			v.scoreCodes = append(v.scoreCodes, b.Code)
		}
	}
	safe := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case failedVerified:
		v.add("fake-goodbot")
	case denyBot != nil:
		v.add("ua-bot-deny")
		return v.end(Deny, "bot:"+denyBot.Name)
	case allowBot != nil && safe && !badIP(data, f) && v.s.UnverifiedBotRPM > 0 && e.botLim.Load().Allow("unverified-bots"):
		// Anyone can claim a UA-only identity (link previews, feed readers):
		// admit only reads from clean IPs, within a global budget.
		return v.end(Admit, "bot-allowed:"+allowBot.Name)
	case failedAllow:
		v.add("fake-goodbot")
	}
	return false
}

// passive scores what the connection and the UA string say on their own.
func (v *evaluation) passive() {
	r, f := v.r, v.f
	if f.tls == nil {
		v.add("no-tls-fp")
	}
	if f.http == nil {
		v.add("no-http-fp")
	} else {
		if f.http.partial {
			v.add("h2-partial")
		}
		if f.tls != nil && ((f.tls.ALPN == "h2") != (f.http.proto == "h2")) {
			v.add("alpn-mismatch")
		}
	}

	automation := false
	for _, m := range v.rules.Automation {
		if _, ok := m.Match(f.uaRaw); ok {
			automation = true
			v.add("ua-automation")
			break
		}
	}
	crawler := false
	if !automation {
		for _, code := range v.scoreCodes {
			v.add(code)
			crawler = crawler || code == "ua-crawler"
		}
	}
	if !crawler && !automation {
		for _, m := range v.rules.Crawler {
			if _, ok := m.Match(f.uaRaw); ok && (f.ua.Family == ua.Unknown || ua.LooksLikeCrawlerUA(f.uaRaw)) {
				crawler = true
				v.add("ua-crawler")
				break
			}
		}
	}
	if f.ua.Family == ua.Unknown && !automation && !crawler {
		v.add("ua-not-browser")
	}
	for _, m := range v.rules.Suspicious {
		if _, ok := m.Match(f.uaRaw); ok {
			v.add("ua-suspicious")
			break
		}
	}
	fired := map[string]bool{}
	for _, hr := range v.rules.Headers {
		if !fired[hr.Code] && hr.Hit(r.Header) {
			fired[hr.Code] = true
			v.add(hr.Code)
		}
	}
	if f.ua.Family != ua.Unknown && f.http != nil && f.http.proto == "h1" {
		v.add("http1")
	}
	// Safari's TLS stack never sends session_ticket (0x0023); impersonation
	// profiles that copy Safari often do. The stable JA4 hides it, JA4_r doesn't.
	if f.ua.Family == ua.WebKit && f.tls != nil && rawHasExt(f.tls.JA4.Raw, "0023") {
		v.add("webkit-session-ticket")
	}
}

// fingerprints scores the allowlist match, known fingerprints, the network's
// engine family against the UA's, and header consistency.
func (v *evaluation) fingerprints() {
	e, r, f, data := v.e, v.r, v.f, v.data
	entry, match := e.Allow.Lookup(f.ja4, f.h2)
	v.match, v.trusted = match, match == allowlist.Exact
	netFamily := ua.Unknown
	switch match {
	case allowlist.Exact:
		netFamily = entry.Family
		if f.ua.Family != ua.Unknown && entry.Family != f.ua.Family {
			v.add("allowlist-ua-mismatch")
		}
	case allowlist.JA4Only:
		if f.h2 != "" {
			v.add("h2-mismatch")
		}
	}
	if data != nil && f.tls != nil {
		if fam := v.known(); fam != "" {
			netFamily = fam
		}
	}
	if match == allowlist.None && !v.trusted && f.ja4 != "" {
		v.add("ja4-unknown")
		e.Allow.RecordUnknown(f.ja4, f.h2, f.ua.Family, f.ua.Label())
	}
	if netFamily == ua.Unknown && f.http != nil {
		netFamily = v.rules.H2Families[f.http.pseudo]
	}
	f.family = netFamily
	if netFamily != ua.Unknown && f.ua.Family != ua.Unknown && netFamily != f.ua.Family && match != allowlist.Exact {
		v.add("family-mismatch")
	}
	for _, code := range ua.CheckHeaders(f.ua, r.Header) {
		v.add(code)
	}
	// Only navigations are judged: Chrome orders fetch/XHR headers differently.
	if data != nil && f.http != nil && f.http.proto == "h2" && len(f.http.headerOrder) > 0 &&
		(f.http.fetchMode == "navigate" || f.http.fetchMode == "") &&
		(f.ua.Family == ua.Chromium || f.ua.Family == ua.Gecko) &&
		!knownfp.OrderConsistent(f.http.headerOrder, data.Known.HeaderOrders(string(f.ua.Family))) {
		v.add("hdr-order-mismatch")
	}
}

// known scores known JA4/JA3 fingerprints and returns the engine family of
// an exactly known browser tuple ("" if none).
func (v *evaluation) known() ua.Family {
	f, data := v.f, v.data
	browser, tool, malware := false, false, false
	famMatch := f.ua.Family == ua.Unknown
	for _, k := range data.Known.Lookup(f.tls.JA4.Full, f.ja4) {
		switch k.Kind {
		case "browser":
			browser = true
			famMatch = famMatch || k.Family == "" || ua.Family(k.Family) == f.ua.Family
		case "malware":
			malware = true
		case "library", "tool":
			tool = true
		}
	}
	switch {
	case malware && !browser:
		v.add("ja4-known-malware")
	case tool && !browser:
		v.add("ja4-known-tool")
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
		v.add("ja3-known-malware")
	case j3tool && !j3browser:
		v.add("ja3-known-tool")
	}
	if browser && !famMatch && v.match != allowlist.Exact {
		v.add("known-browser-mismatch")
	}
	if _, ok := data.Known.ToolTuple(f.ja4, f.h2); ok && v.match != allowlist.Exact {
		v.add("tuple-known-tool")
	}
	if kb, ok := data.Known.ExactBrowser(f.ja4, f.h2); ok && v.match == allowlist.None {
		if v.s.TrustKnownBrowsers && (kb.Family == "" || ua.Family(kb.Family) == f.ua.Family) {
			v.trusted = true
		}
		return ua.Family(kb.Family)
	}
	return ""
}

// consistency scores signals across requests and layers: proxy RTT, UA
// rotation, TLS version ranges and the TCP stack.
func (v *evaluation) consistency() {
	e, f, s := v.e, v.f, v.s
	// A SOCKS/CONNECT proxy ends TCP near us; TLS continues to the client.
	if f.tls != nil && f.tls.TCPRTT > 0 {
		if extra := f.tls.Handshake - f.tls.TCPRTT; extra > 80*time.Millisecond && f.tls.Handshake > 3*f.tls.TCPRTT {
			v.add("rtt-proxy")
		}
	}
	if f.ja4 != "" && s.UARotationMax > 0 && s.UARotationWindow > 0 {
		key := clientKey(f.ip) + "|" + f.ja4 + "|" + f.h2
		if f.tcp != nil {
			key += "|" + f.tcp.JA4T
		}
		// Count browser/OS identities, not strings: CGNAT neighbours differ
		// only in version.
		ident := f.uaRaw
		if f.ua.Browser != "" {
			ident = f.ua.Browser + "|" + f.ua.OS + "|" + strconv.FormatBool(f.ua.Mobile)
		}
		n, fams := e.rot.observe(key, ident, f.ua.Family, s.UARotationWindow)
		switch {
		case fams > 1:
			v.add("ua-rotation-family")
		case n > s.UARotationMax:
			v.add("ua-rotation")
		}
	}
	v.versions()
	v.tcp()
}

// versions compares the UA's major version with the range learned for its
// JA4. Only Chromium and Gecko ship their own TLS; Safari uses the OS's.
func (v *evaluation) versions() {
	e, f, s := v.e, v.f, v.s
	if f.ja4 == "" || f.ua.Browser == "" || f.ua.Major == 0 || (f.ua.Family != ua.Chromium && f.ua.Family != ua.Gecko) {
		return
	}
	vr, ok := e.Allow.VersionRangeFor(f.ja4, f.ua.Browser)
	if !ok || vr.Passes < s.VersionMinPasses {
		return
	}
	if f.ua.Major < vr.Min-s.VersionTolerance {
		v.add("ua-version-mismatch")
	}
	// A newer UA on a TLS stack the browser has since replaced.
	if f.ua.Major > vr.Max+s.VersionTolerance {
		if next, ok := e.Allow.NewerGeneration(f.ua.Browser, vr.Max, s.VersionMinPasses); ok && f.ua.Major >= next {
			v.add("ua-version-stale-tls")
		}
	}
}

// tcp scores OS and scanner signatures from the client's SYN (Linux only).
func (v *evaluation) tcp() {
	f, data := v.f, v.data
	if f.tcp == nil {
		return
	}
	if f.tcp.Tool {
		v.add("tcp-tool")
	}
	if data != nil {
		tool, other := false, false
		for _, k := range data.Known.LookupJA4T(f.tcp.JA4T) {
			switch k.Kind {
			case "tool", "library", "malware":
				tool = true
			default: // ordinary OS stacks share this JA4T
				other = true
			}
		}
		if tool && !other {
			v.add("ja4t-known-tool")
		}
	}
	if uaOS := tcpfp.OSFamily(v.f.ua.OS); f.tcp.OS != "" && f.tcp.OS != "other" && uaOS != "" && uaOS != "other" && f.tcp.OS != uaOS {
		v.add("tcp-os-mismatch")
	}
}

// reputation adds IP and ASN feed scores (highest per category, summed).
// Non-public addresses are skipped because bogon lists contain them.
func (v *evaluation) reputation() {
	f, data := v.f, v.data
	if data == nil || !publicIP(f.ip) {
		return
	}
	hits := data.IP.Lookup(f.ip)
	if f.asn.Score > 0 {
		hits = append(hits, iprep.Hit{Feed: "asn" + strconv.Itoa(f.asn.ASN), Category: f.asn.Category, Score: f.asn.Score})
	}
	sc, why := iprep.CategoryScore(hits)
	v.d.Score += sc
	v.d.Reasons = append(v.d.Reasons, why...)
}

// conclude picks the verdict. A cleared client is admitted even if
// shared-network signals piled up (hard denies have already returned); soft
// weights alone never deny.
func (v *evaluation) conclude() Decision {
	s := v.s
	switch {
	case v.cleared:
		v.end(Admit, "clearance")
	case v.d.Score >= s.DenyAt && v.d.Score-v.soft >= s.DenyAt:
		v.end(Deny, "")
	case s.AdmitOnFingerprint && v.trusted && v.d.Score < s.AdmitBelow:
		v.end(Admit, "fingerprint")
	default:
		v.end(Challenge, "")
	}
	return v.d
}

// verifyBot checks a bot's ASNs, published IP ranges, then reverse DNS.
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

func pathExempt(p string, prefixes []string) bool {
	for _, x := range prefixes {
		if strings.HasPrefix(p, x) {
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

// badIP reports whether the client's reputation disqualifies a UA-only bot
// claim.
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

// rawHasExt reports whether a JA4_r extension list contains ext (4 hex digits).
func rawHasExt(raw, ext string) bool {
	parts := strings.SplitN(raw, "_", 4)
	if len(parts) < 3 {
		return false
	}
	for _, e := range strings.Split(parts[2], ",") {
		if e == ext {
			return true
		}
	}
	return false
}
