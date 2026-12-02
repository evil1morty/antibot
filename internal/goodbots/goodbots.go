// Package goodbots verifies search-engine crawlers by forward-confirmed
// reverse DNS, so real Googlebot gets through and fake "Googlebot" does not.
package goodbots

import (
	"context"
	"net"
	"net/netip"
	"strings"
	"sync"
	"time"

	lru "github.com/hashicorp/golang-lru/v2"
)

// Bot is a crawler identified by a UA token and verified by PTR suffix.
type Bot struct {
	Name     string   `json:"name"`
	UAToken  string   `json:"ua_token"`
	Suffixes []string `json:"suffixes"`
}

// Verifier checks claimed crawlers (bot list from the good_bots table) and
// caches verdicts.
type Verifier struct {
	resolver *net.Resolver
	ttl      time.Duration

	cache    *lru.Cache[string, verdict] // bounded; old entries age out
	mu       sync.Mutex
	inflight map[string]*call // one DNS check per key at a time
}

type call struct {
	done chan struct{}
	ok   bool
}

type verdict struct {
	ok  bool
	exp time.Time
}

// New returns a verifier.
func New() *Verifier {
	c, _ := lru.New[string, verdict](50000)
	return &Verifier{resolver: net.DefaultResolver, ttl: 24 * time.Hour, cache: c, inflight: map[string]*call{}}
}

// Claimed returns which of bots a User-Agent claims to be, if any.
func Claimed(bots []Bot, ua string) (Bot, bool) {
	low := strings.ToLower(ua)
	for _, b := range bots {
		if strings.Contains(low, strings.ToLower(b.UAToken)) {
			return b, true
		}
	}
	return Bot{}, false
}

// Verify reports whether ip really belongs to b.
func (v *Verifier) Verify(ctx context.Context, b Bot, ip netip.Addr) bool {
	key := b.Name + "|" + ip.String()
	if c, ok := v.cache.Get(key); ok && time.Now().Before(c.exp) {
		return c.ok
	}
	// Coalesce: a burst from one IP claiming Googlebot runs one lookup.
	v.mu.Lock()
	if c, ok := v.inflight[key]; ok {
		v.mu.Unlock()
		select {
		case <-c.done:
			return c.ok
		case <-ctx.Done():
			return false
		}
	}
	c := &call{done: make(chan struct{})}
	v.inflight[key] = c
	v.mu.Unlock()

	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 3*time.Second)
	defer cancel()
	c.ok = v.check(cctx, b, ip)
	ttl := v.ttl
	if !c.ok && cctx.Err() != nil {
		ttl = time.Minute // don't cache DNS timeouts for long
	}
	v.cache.Add(key, verdict{c.ok, time.Now().Add(ttl)})
	v.mu.Lock()
	delete(v.inflight, key)
	v.mu.Unlock()
	close(c.done)
	return c.ok
}

func (v *Verifier) check(ctx context.Context, b Bot, ip netip.Addr) bool {
	names, err := v.resolver.LookupAddr(ctx, ip.String())
	if err != nil {
		return false
	}
	for _, n := range names {
		host := strings.TrimSuffix(strings.ToLower(n), ".")
		if !hasSuffix(host, b.Suffixes) {
			continue
		}
		addrs, err := v.resolver.LookupNetIP(ctx, "ip", host)
		if err != nil {
			continue
		}
		for _, a := range addrs {
			if a.Unmap() == ip.Unmap() {
				return true
			}
		}
	}
	return false
}

func hasSuffix(host string, sfx []string) bool {
	for _, s := range sfx {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}
