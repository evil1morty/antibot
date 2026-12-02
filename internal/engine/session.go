package engine

import (
	"html"
	"net/http"
	"strings"
	"sync"
	"time"
)

// A clearance is revoked when its pages never run the beacon (a cookie copied
// into an HTTP client) or arrive faster than anyone reads them (a crawler).
type sessions struct {
	mu sync.Mutex
	m  map[string]*sess
}

type sess struct {
	navs     int
	winStart time.Time
	winNavs  int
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
			return nil // bounded: untracked sessions are not judged
		}
		x = &sess{winStart: now}
		s.m[id] = x
	}
	x.last = now
	return x
}

func (s *sessions) revoked(id string, now time.Time) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	x := s.m[id]
	return x != nil && now.Before(x.revoked)
}

func (s *sessions) beacon(id string, now time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if x := s.get(id, now); x != nil {
		x.navs = 0
	}
}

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

// The beacon script POSTs to BeaconPath without ".js".
const BeaconPath = "/.antibot/b.js"

// keepalive lets the request outlive a page the user leaves at once.
const beaconJS = `(function(){function s(){try{fetch("/.antibot/b",{method:"POST",keepalive:true,credentials:"same-origin",body:"1"})}catch(e){}}if(document.readyState==="loading"){document.addEventListener("DOMContentLoaded",s)}else{s()}})();`

func (e *Engine) PageInject() (head, body string) {
	head = `<script src="` + BeaconPath + `" defer></script>`
	if hp := e.Store.Rules().Settings.HoneypotPath; hp != "" {
		body = honeypotLink(hp)
	}
	return head, body
}

// honeypotLink is hidden, unfocusable, nofollow and disallowed in
// robots.txt, so only link-harvesting crawlers follow it.
func honeypotLink(path string) string {
	return `<a href="` + html.EscapeString(path) + `" style="display:none" aria-hidden="true" tabindex="-1" rel="nofollow">archive</a>`
}
