package engine

import (
	"hash/fnv"
	"sync"
	"time"

	"antibot/internal/ua"
)

// rotation tracks how many distinct User-Agents (and browser engines) one
// client stack presents within a window. A real browser never changes its
// UA mid-session; scrapers rotate UA strings while their TLS stack, HTTP/2
// settings and kernel stay the same.
type rotation struct {
	mu sync.Mutex
	m  map[string]*rotEntry
}

type rotEntry struct {
	start    time.Time
	uas      map[uint64]struct{}
	families map[ua.Family]struct{}
}

const (
	rotMaxKeys = 200000
	rotMaxUAs  = 64
)

// observe records ua for key and returns the distinct UA and engine-family
// counts in the current window.
func (r *rotation) observe(key, uaStr string, fam ua.Family, win time.Duration) (uas, families int) {
	h := fnv.New64a()
	h.Write([]byte(uaStr))
	sum := h.Sum64()
	now := time.Now()
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.m == nil {
		r.m = map[string]*rotEntry{}
	}
	e := r.m[key]
	if e == nil || now.Sub(e.start) > win {
		if e == nil && len(r.m) >= rotMaxKeys {
			return 1, 1 // under memory pressure: don't track new keys
		}
		e = &rotEntry{start: now, uas: map[uint64]struct{}{}, families: map[ua.Family]struct{}{}}
		r.m[key] = e
	}
	if len(e.uas) < rotMaxUAs {
		e.uas[sum] = struct{}{}
	}
	if fam != ua.Unknown {
		e.families[fam] = struct{}{}
	}
	return len(e.uas), len(e.families)
}

func (r *rotation) sweep(win time.Duration) {
	cut := time.Now().Add(-win)
	r.mu.Lock()
	for k, e := range r.m {
		if e.start.Before(cut) {
			delete(r.m, k)
		}
	}
	r.mu.Unlock()
}
