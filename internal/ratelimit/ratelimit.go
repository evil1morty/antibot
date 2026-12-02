package ratelimit

import (
	"sync"
	"time"
)

type bucket struct {
	tokens float64
	last   time.Time
}

type Limiter struct {
	rate, burst float64

	mu        sync.Mutex
	m         map[string]*bucket
	lastSweep time.Time // inline sweeps (map full) at most once a second
}

func New(rate float64, burst int) *Limiter {
	return &Limiter{rate: rate, burst: float64(burst), m: map[string]*bucket{}}
}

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

// Memory bound: ~100 B per bucket.
const maxKeys = 1 << 19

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

type Penalty struct {
	max int
	ban time.Duration

	mu    sync.Mutex
	fails map[string]int
	until map[string]time.Time
}

func NewPenalty(max int, ban time.Duration) *Penalty {
	return &Penalty{max: max, ban: ban, fails: map[string]int{}, until: map[string]time.Time{}}
}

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
		return true
	}
	return false
}

func (p *Penalty) Ban(key string) bool { return p.BanFor(key, 0) }

// Keeps any longer ban; reports whether the ban is new, so callers persist each ban only once.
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

// Settings reloads must not unban anyone.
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

func (p *Penalty) Count() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return len(p.until)
}

type Counter struct {
	mu sync.Mutex
	m  map[string]*window
}

type window struct {
	start time.Time
	n     int
}

// True exactly once per window, when the count reaches max.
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

func (p *Penalty) Clear() {
	p.mu.Lock()
	clear(p.until)
	clear(p.fails)
	p.mu.Unlock()
}

func (p *Penalty) Unban(key string) {
	p.mu.Lock()
	delete(p.until, key)
	delete(p.fails, key)
	p.mu.Unlock()
}

// Buckets are leaky buckets that count each distinct value once per fill,
// like CrowdSec's "distinct" scenarios.
type Buckets struct {
	mu sync.Mutex
	m  map[string]*leaky
}

type leaky struct {
	level float64
	at    time.Time
	seen  map[string]struct{}
}

// Add reports true once, when the bucket overflows; it then starts empty.
func (b *Buckets) Add(key, value string, capacity int, leak time.Duration) bool {
	if capacity <= 0 || leak <= 0 {
		return false
	}
	now := time.Now()
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.m == nil {
		b.m = map[string]*leaky{}
	}
	k := b.m[key]
	if k == nil {
		if len(b.m) >= maxKeys {
			return false
		}
		k = &leaky{at: now, seen: map[string]struct{}{}}
		b.m[key] = k
	}
	if k.level -= float64(now.Sub(k.at)) / float64(leak); k.level <= 0 {
		k.level = 0
		clear(k.seen)
	}
	k.at = now
	if _, dup := k.seen[value]; dup {
		return false
	}
	k.seen[value] = struct{}{}
	if k.level++; k.level > float64(capacity) {
		delete(b.m, key)
		return true
	}
	return false
}

func (b *Buckets) Reset(key string) {
	b.mu.Lock()
	delete(b.m, key)
	b.mu.Unlock()
}

func (b *Buckets) Sweep(leak time.Duration) {
	now := time.Now()
	b.mu.Lock()
	for key, k := range b.m {
		if leak <= 0 || float64(now.Sub(k.at))/float64(leak) >= k.level {
			delete(b.m, key)
		}
	}
	b.mu.Unlock()
}
