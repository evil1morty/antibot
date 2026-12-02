package engine

import (
	"html"
	"net/http"
	"strings"
	"sync"
	"time"
)

// sessions tracks behaviour after the challenge, per clearance (one solved
// challenge = one cookie id). A real browser runs the page beacon on every
// HTML page it renders; a cookie copied into an HTTP client (curl_cffi with
// the same TLS/h2/UA passes the cookie binding) never does. Crawlers also
// fetch pages faster than anyone reads them. Either revokes the clearance:
// the next request gets the invisible challenge again, which such clients
// can't pass.
type sessions struct {
	mu sync.Mutex
	m  map[string]*sess
}

type sess struct {
	navs     int // HTML page views since the last beacon
	winStart time.Time
	winNavs  int // HTML page views in the current minute
	revoked  time.Time
	last     time.Time
}

const maxSessions = 200000

func (s *sessions) get(id string, now time.Time) *sess {
	if s.m == nil {
		s.m = map[string]*sess{}
	}
	x := s.m[id]
	if x == nil {
		if len(s.m) >= maxSessions {
			return nil // bounded; untracked sessions are simply not judged
		}
		x = &sess{winStart: now}
		s.m[id] = x
	}
	x.last = now
	return x
}

// revoked reports whether the clearance id was revoked.
func (s *sessions) revoked(id string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.m[id]
	return x != nil && now.Before(x.revoked)
}

// beacon records that a page under this clearance ran our script.
func (s *sessions) beacon(id string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if x := s.get(id, now); x != nil {
		x.navs = 0
	}
}

// pageView counts an HTML page view and returns a reason when it revokes
// the clearance (for ttl).
func (s *sessions) pageView(id string, now time.Time, beaconMax, perMinute int, ttl time.Duration) string {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.get(id, now)
	if x == nil || now.Before(x.revoked) {
		return ""
	}
	x.navs++
	if now.Sub(x.winStart) > time.Minute {
		x.winStart, x.winNavs = now, 0
	}
	x.winNavs++
	switch {
	case beaconMax > 0 && x.navs > beaconMax:
		x.revoked = now.Add(ttl)
		return "no-beacon"
	case perMinute > 0 && x.winNavs > perMinute:
		x.revoked = now.Add(ttl)
		return "page-rate"
	}
	return ""
}

func (s *sessions) sweep(now time.Time, idle time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for k, x := range s.m {
		if now.Sub(x.last) > idle && now.After(x.revoked) {
			delete(s.m, k)
		}
	}
}

// isPageView: a top-level HTML document actually shown to the user (not a
// prefetch, not a subresource or fetch()).
func isPageView(r *http.Request, status int, ctype string) bool {
	if r.Method != http.MethodGet || status != http.StatusOK || !strings.HasPrefix(ctype, "text/html") {
		return false
	}
	if r.Header.Get("Sec-Purpose") != "" || r.Header.Get("Purpose") != "" {
		return false
	}
	dest := r.Header.Get("Sec-Fetch-Dest")
	return dest == "" || dest == "document"
}

// BeaconPath is the page script; the POST endpoint is BeaconPath without ".js".
const BeaconPath = "/.antibot/b.js"

// beaconJS reports that a page ran JavaScript. keepalive survives the page
// being left right away.
const beaconJS = `(function(){function s(){try{fetch("/.antibot/b",{method:"POST",keepalive:true,credentials:"same-origin",body:"1"})}catch(e){}}if(document.readyState==="loading"){document.addEventListener("DOMContentLoaded",s)}else{s()}})();`

// PageInject returns the snippets a static HTML page gets: the beacon
// script (head) and the honeypot link (end of body).
func (e *Engine) PageInject() (head, body string) {
	head = `<script src="` + BeaconPath + `" defer></script>`
	if hp := e.Store.Rules().Settings.HoneypotPath; hp != "" {
		body = honeypotLink(hp)
	}
	return head, body
}

// honeypotLink is invisible to people and screen readers, not focusable,
// nofollow, and disallowed in robots.txt: only link-harvesting crawlers
// follow it.
func honeypotLink(path string) string {
	return `<a href="` + html.EscapeString(path) + `" style="display:none" aria-hidden="true" tabindex="-1" rel="nofollow">archive</a>`
}
