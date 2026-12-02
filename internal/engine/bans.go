package engine

import (
	"context"
	"net/netip"
	"time"

	"antibot/internal/store"
)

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
