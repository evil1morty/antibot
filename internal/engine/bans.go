package engine

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"strconv"
	"sync"
	"time"

	"github.com/evil1morty/antibot/internal/store"
)

const maxStrikes = 200_000

type strike struct {
	n    int
	last time.Time
}

type strikes struct {
	mu sync.Mutex
	m  map[string]strike
}

func (s *strikes) get(key string, now time.Time, memory time.Duration) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	st, ok := s.m[key]
	if !ok || now.Sub(st.last) > memory {
		return 0
	}
	return st.n
}

func (s *strikes) set(key string, n int, at time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.m == nil {
		s.m = map[string]strike{}
	}
	if _, ok := s.m[key]; !ok && len(s.m) >= maxStrikes {
		return
	}
	s.m[key] = strike{n, at}
}

func (s *strikes) forget(keys ...string) {
	s.mu.Lock()
	for _, k := range keys {
		delete(s.m, k)
	}
	s.mu.Unlock()
}

func (s *strikes) sweep(now time.Time, memory time.Duration) {
	s.mu.Lock()
	for k, st := range s.m {
		if now.Sub(st.last) > memory {
			delete(s.m, k)
		}
	}
	s.mu.Unlock()
}

func escalate(ttl time.Duration, prior, factor int, max time.Duration) time.Duration {
	if factor <= 1 || ttl >= max {
		return ttl
	}
	for i := 0; i < prior && ttl < max; i++ {
		ttl *= time.Duration(factor)
	}
	return min(ttl, max)
}

func (e *Engine) LoadStrikes(ctx context.Context) error {
	s := e.Store.Rules().Settings
	now := time.Now()
	list, err := e.Store.LoadStrikes(ctx, now.Add(-s.StrikeMemory))
	for _, x := range list {
		e.strikes.set(x.Key, x.N, x.Last)
	}
	return err
}

// Observe mode only logs, so bans collected while testing never reach visitors later.
func (e *Engine) ban(ip netip.Addr, source, note string, ttl time.Duration, s store.Settings) {
	if s.Observe {
		e.Log.Info("would ban (observe mode)", "ip", ip.String(), "source", source, "note", note)
		return
	}
	key, now := clientKey(ip), time.Now()
	persist := s.PersistBans
	// Mobile carrier IPv4 is CGNAT: one bot's ban would lock out thousands
	// of phones. Ban briefly, in memory only, and never escalate.
	mobile := false
	if ip.Unmap().Is4() && s.MobileBanMinutes > 0 {
		if d := e.Data(); d != nil && d.ASN.Lookup(ip).Mobile {
			mobile = true
			ttl, persist = min(ttl, time.Duration(s.MobileBanMinutes)*time.Minute), false
		}
	}
	prior := 0
	if !mobile {
		prior = e.strikes.get(key, now, s.StrikeMemory)
		ttl = escalate(ttl, prior, s.BanEscalation, s.BanMax)
		if prior > 0 {
			note = fmt.Sprintf("%s (strike %d)", note, prior+1)
		}
	}
	if !e.pen.Load().BanFor(key, ttl) {
		return
	}
	e.count("ban")
	if !mobile {
		e.strikes.set(key, prior+1, now)
	}
	if !persist {
		return
	}
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := e.Store.AddIPRule(ctx, key, "deny", source, note, ttl); err != nil {
			e.Log.Error("persist ban", "err", err)
		}
		if !mobile {
			if err := e.Store.SaveStrike(ctx, key, prior+1, now); err != nil {
				e.Log.Error("persist strike", "err", err)
			}
		}
	}()
}

func (e *Engine) unban(ctx context.Context, keys ...string) {
	for _, k := range keys {
		e.pen.Load().Unban(k)
	}
	e.strikes.forget(keys...)
	if err := e.Store.ForgetStrikes(ctx, keys); err != nil {
		e.Log.Error("forget strikes", "err", err)
	}
}

// Catches scanners that never solve the check, which no other counter sees.
// Only navigations and API calls count: a broken image or script is the
// site's bug, not the visitor's.
func (e *Engine) probed(r *http.Request, f facts, s store.Settings) {
	dest := r.Header.Get("Sec-Fetch-Dest")
	if dest != "" && dest != "document" && dest != "iframe" && dest != "empty" {
		return
	}
	if e.probe.Add(clientKey(f.ip), r.URL.Path, s.ProbeMax, s.ProbeLeak) {
		e.Log.Info("behaviour ban", "ip", f.ip.String(), "reason", "probe-burst")
		e.count("behavior-ban")
		e.ban(f.ip, "behavior", "over "+strconv.Itoa(s.ProbeMax)+" refused or failed paths", s.BehaviorBan, s)
	}
}

// AdmitConn is the netx.Listener.Admit hook, called before any TLS work.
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
