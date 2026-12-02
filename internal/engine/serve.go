package engine

import (
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"antibot/internal/challenge"
	"antibot/internal/store"
)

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
