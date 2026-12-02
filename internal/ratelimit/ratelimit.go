// Package ratelimit provides per-key token buckets and a penalty box.
package ratelimit

import (
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	last   time.Time
}

// Limiter is a token bucket per key.
type Limiter struct {
	rate, burst float64

	mu        sync.Mutex
	m         map[string]*bucket
	lastSweep time.Time // inline sweeps (map full) at most once a second
}

// New allows rate events/second with the given burst per key.
func New(rate float64, burst int) *Limiter {
	return &Limiter{rate: rate, burst: float64(burst), m: map[string]*bucket{}}
}

// Allow takes one token for key.
func (l *Limiter) Allow(key string) bool {
	if l.rate <= 0 {
		return true
	}
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.m[key]
	if b == nil {
		if len(l.m) >= maxKeys {
			if now.Sub(l.lastSweep) > time.Second {
				l.sweepLocked(now)
			}
			if len(l.m) >= maxKeys {
				// Bounded memory under a huge distributed flood: untracked
				// keys pass here and meet the other layers (score, PoW).
				return true
			}
		}
		b = &bucket{tokens: l.burst, last: now}
		l.m[key] = b
	}
	b.tokens = min(l.burst, b.tokens+now.Sub(b.last).Seconds()*l.rate)
	b.last = now
	if b.tokens < 1 {
		return false
	}
	b.tokens--
	return true
}

// maxKeys bounds the bucket map (~100 B each).
const maxKeys = 1 << 19

// Sweep drops buckets that have refilled completely.
func (l *Limiter) Sweep() {
	if l.rate <= 0 {
		return
	}
	l.mu.Lock()
	l.sweepLocked(time.Now())
	l.mu.Unlock()
}

func (l *Limiter) sweepLocked(now time.Time) {
	l.lastSweep = now
	full := time.Duration(l.burst/l.rate*float64(time.Second)) + time.Second
	cut := now.Add(-full)
	for k, b := range l.m {
		if b.last.Before(cut) {
			delete(l.m, k)
		}
	}
}

// Penalty counts failures per key and bans a key for a while after too many.
type Penalty struct {
	max int
	ban time.Duration

	mu    sync.Mutex
	fails map[string]int
	until map[string]time.Time
}

// NewPenalty bans a key for ban after max failures.
func NewPenalty(max int, ban time.Duration) *Penalty {
	return &Penalty{max: max, ban: ban, fails: map[string]int{}, until: map[string]time.Time{}}
}

// Fail records a failure; it returns true if the key is now banned.
func (p *Penalty) Fail(key string) bool {
	if p.max <= 0 {
		return false
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if _, ok := p.fails[key]; !ok && len(p.fails) >= maxKeys {
		return false
	}
	p.fails[key]++
	if p.fails[key] >= p.max {
		delete(p.fails, key)
		p.until[key] = time.Now().Add(p.ban)
		return true
	}
	return false
}

// Ban bans key for the default duration; see BanFor.
func (p *Penalty) Ban(key string) bool { return p.BanFor(key, 0) }

// BanFor bans key for ttl (0: the default). It reports whether the key was
// not already banned (callers persist only new bans: no write per repeated
// trap hit). An existing longer ban is kept.
func (p *Penalty) BanFor(key string, ttl time.Duration) bool {
	if ttl <= 0 {
		ttl = p.ban
	}
	now := time.Now()
	p.mu.Lock()
	defer p.mu.Unlock()
	t, ok := p.until[key]
	if !ok && len(p.until) >= maxKeys {
		return false
	}
	if until := now.Add(ttl); until.After(t) {
		p.until[key] = until
	}
	return !ok || now.After(t)
}

// Adopt copies o's active bans (settings reloads must not unban anyone).
func (p *Penalty) Adopt(o *Penalty) {
	if o == nil || o == p {
		return
	}
	now := time.Now()
	o.mu.Lock()
	snap := make(map[string]time.Time, len(o.until))
	for k, t := range o.until {
		if t.After(now) {
			snap[k] = t
		}
	}
	o.mu.Unlock()
	p.mu.Lock()
	for k, t := range snap {
		p.until[k] = t
	}
	p.mu.Unlock()
}

// Banned reports whether key is in the penalty box.
func (p *Penalty) Banned(key string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	t, ok := p.until[key]
	if !ok {
		return false
	}
	if time.Now().After(t) {
		delete(p.until, key)
		return false
	}
	return true
}

// Sweep clears expired bans and resets failure counts (call periodically).
func (p *Penalty) Sweep() {
	now := time.Now()
	p.mu.Lock()
	for k, t := range p.until {
		if now.After(t) {
			delete(p.until, k)
		}
	}
	clear(p.fails)
	p.mu.Unlock()
}

// Count returns the number of banned keys.
func (p *Penalty) Count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.until)
}

// Counter counts events per key in fixed windows (behaviour detection).
type Counter struct {
	mu sync.Mutex
	m  map[string]*window
}

type window struct {
	start time.Time
	n     int
}

// Hit records one event; it returns true exactly when the count within the
// current window reaches max.
func (c *Counter) Hit(key string, win time.Duration, max int) bool {
	if max <= 0 || win <= 0 {
		return false
	}
	now := time.Now()
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.m == nil {
		c.m = map[string]*window{}
	}
	w := c.m[key]
	if w == nil && len(c.m) >= maxKeys {
		return false
	}
	if w == nil || now.Sub(w.start) > win {
		w = &window{start: now}
		c.m[key] = w
	}
	w.n++
	return w.n == max
}

// Sweep drops windows older than win.
func (c *Counter) Sweep(win time.Duration) {
	cut := time.Now().Add(-win)
	c.mu.Lock()
	for k, w := range c.m {
		if w.start.Before(cut) {
			delete(c.m, k)
		}
	}
	c.mu.Unlock()
}

// Unban removes key from the penalty box.
func (p *Penalty) Unban(key string) {
	p.mu.Lock()
	delete(p.until, key)
	delete(p.fails, key)
	p.mu.Unlock()
}
