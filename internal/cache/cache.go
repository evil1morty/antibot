// Package cache is a small shared HTTP cache in front of the upstream.
//
// It is conservative on purpose: only responses the origin explicitly marks
// cacheable (s-maxage, max-age or Expires) are stored; never private,
// no-store, no-cache, Set-Cookie, Authorization or "Vary: *" responses.
// Requests that carry cookies only get entries marked public / s-maxage.
// Concurrent misses for a key are coalesced into one origin fetch (no
// thundering herd), and stale-while-revalidate serves the old copy while one
// background refresh runs. Request Cache-Control is ignored, like most
// shared caches, so clients can't force origin load.
package cache

import (
	"context"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// MaxObject is the largest body stored; bigger responses stream through.
const MaxObject = 2 << 20

var cacheableStatus = map[int]bool{200: true, 203: true, 204: true, 300: true, 301: true, 308: true, 404: true, 405: true, 410: true, 414: true, 501: true}

type item struct {
	status     int
	header     http.Header
	body       []byte
	stored     time.Time
	age0       time.Duration // Age the origin reported
	ttl        time.Duration
	swr, sie   time.Duration // stale-while-revalidate, stale-if-error
	public     bool          // may serve requests that carry cookies
	refreshing bool
}

func (it *item) size() int64 { return int64(len(it.body)) + 512 }

// Cache wraps an upstream handler. Safe for concurrent use.
type Cache struct {
	next   http.Handler
	budget int64
	now    func() time.Time

	mu       sync.Mutex
	items    map[string]*item
	vary     map[string][]string // base key -> header names the origin varies on
	used     int64
	inflight map[string]chan struct{}
}

// New caches next's responses within budget bytes (<= 0 disables caching).
func New(next http.Handler, budget int64) *Cache {
	return &Cache{next: next, budget: budget, now: time.Now,
		items: map[string]*item{}, vary: map[string][]string{}, inflight: map[string]chan struct{}{}}
}

func (c *Cache) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if c.budget <= 0 || (r.Method != http.MethodGet && r.Method != http.MethodHead) ||
		r.Header.Get("Authorization") != "" || r.Header.Get("Range") != "" || r.Header.Get("Upgrade") != "" {
		w.Header().Set("X-Cache", "BYPASS")
		c.next.ServeHTTP(w, r)
		return
	}
	creds := r.Header.Get("Cookie") != ""
	base := r.Host + " " + r.URL.RequestURI()
	key := c.key(base, r)
	if c.tryServe(w, r, key, base, creds) {
		return
	}
	if !creds { // coalesce credential-less misses: one fetch, the rest wait
		c.mu.Lock()
		if ch, ok := c.inflight[key]; ok {
			c.mu.Unlock()
			t := time.NewTimer(10 * time.Second)
			select {
			case <-ch:
			case <-t.C:
			case <-r.Context().Done():
				t.Stop()
				return
			}
			t.Stop()
			if c.tryServe(w, r, c.key(base, r), base, creds) {
				return
			}
		} else {
			ch := make(chan struct{})
			c.inflight[key] = ch
			c.mu.Unlock()
			defer func() {
				c.mu.Lock()
				delete(c.inflight, key)
				c.mu.Unlock()
				close(ch)
			}()
		}
	}
	w.Header().Set("X-Cache", "MISS")
	tw := &tee{ResponseWriter: w, capture: r.Method == http.MethodGet}
	c.next.ServeHTTP(tw, r)
	if tw.capture && tw.status != 0 {
		c.store(base, r, tw.status, tw.header, tw.body, creds)
	}
}

// tryServe answers from the cache when possible (fresh, or stale within
// stale-while-revalidate, which also starts one background refresh).
func (c *Cache) tryServe(w http.ResponseWriter, r *http.Request, key, base string, creds bool) bool {
	now := c.now()
	c.mu.Lock()
	it := c.items[key]
	c.mu.Unlock()
	if it == nil || (creds && !it.public) {
		return false
	}
	age := now.Sub(it.stored) + it.age0
	switch {
	case age < it.ttl:
		c.serve(w, r, it, age, "HIT")
	case age < it.ttl+it.swr:
		c.serve(w, r, it, age, "STALE")
		c.refresh(key, base, r, it)
	default:
		return false
	}
	return true
}

func (c *Cache) serve(w http.ResponseWriter, r *http.Request, it *item, age time.Duration, how string) {
	h := w.Header()
	for k, v := range it.header {
		h[k] = slices.Clone(v)
	}
	h.Set("Age", strconv.Itoa(int(age/time.Second)))
	h.Set("X-Cache", how)
	if et := it.header.Get("ETag"); et != "" && it.status == http.StatusOK && etagMatch(r.Header.Get("If-None-Match"), et) {
		h.Del("Content-Length")
		w.WriteHeader(http.StatusNotModified)
		return
	}
	h.Set("Content-Length", strconv.Itoa(len(it.body)))
	w.WriteHeader(it.status)
	if r.Method != http.MethodHead {
		w.Write(it.body)
	}
}

func etagMatch(inm, et string) bool {
	if inm == "" {
		return false
	}
	weak := func(s string) string { return strings.TrimPrefix(strings.TrimSpace(s), "W/") }
	for _, t := range strings.Split(inm, ",") {
		if t = strings.TrimSpace(t); t == "*" || weak(t) == weak(et) {
			return true
		}
	}
	return false
}

// refresh revalidates a stale entry once, in the background. A 5xx within
// stale-if-error keeps the old copy.
func (c *Cache) refresh(key, base string, r *http.Request, it *item) {
	c.mu.Lock()
	if it.refreshing {
		c.mu.Unlock()
		return
	}
	it.refreshing = true
	c.mu.Unlock()
	ctx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 30*time.Second)
	req := r.Clone(ctx)
	req.Method = http.MethodGet
	for _, h := range []string{"If-None-Match", "If-Modified-Since", "Range", "Cookie", "Authorization"} {
		req.Header.Del(h)
	}
	go func() {
		defer cancel()
		rec := &tee{ResponseWriter: discard{h: http.Header{}}, capture: true}
		c.next.ServeHTTP(rec, req)
		age := c.now().Sub(it.stored) + it.age0
		if rec.status == 0 || (rec.status >= 500 && age < it.ttl+it.sie) {
			c.mu.Lock()
			it.refreshing = false
			c.mu.Unlock()
			return
		}
		c.store(base, req, rec.status, rec.header, rec.body, false)
		c.mu.Lock()
		it.refreshing = false
		c.mu.Unlock()
	}()
}

// key is the base key plus the request's values of the headers the origin
// said it varies on.
func (c *Cache) key(base string, r *http.Request) string {
	c.mu.Lock()
	names := c.vary[base]
	c.mu.Unlock()
	return varyKey(base, names, r)
}

func varyKey(base string, names []string, r *http.Request) string {
	if len(names) == 0 {
		return base
	}
	var b strings.Builder
	b.WriteString(base)
	for _, n := range names {
		v := strings.Join(r.Header.Values(n), ",")
		if n == "Accept-Encoding" {
			v = normAE(v)
		}
		b.WriteString("\x00" + n + "=" + v)
	}
	return b.String()
}

// normAE reduces Accept-Encoding to the sorted set of codings that matter,
// so spacing and q-value differences don't fragment the cache.
func normAE(v string) string {
	var out []string
	for _, part := range strings.Split(strings.ToLower(v), ",") {
		coding, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if strings.ReplaceAll(params, " ", "") == "q=0" {
			continue
		}
		switch coding = strings.TrimSpace(coding); coding {
		case "br", "gzip", "zstd", "deflate":
			out = append(out, coding)
		}
	}
	slices.Sort(out)
	return strings.Join(slices.Compact(out), ",")
}

// directives parses Cache-Control into name -> value.
func directives(cc string) map[string]string {
	d := map[string]string{}
	for _, part := range strings.Split(cc, ",") {
		k, v, _ := strings.Cut(strings.TrimSpace(part), "=")
		if k = strings.ToLower(strings.TrimSpace(k)); k != "" {
			d[k] = strings.Trim(strings.TrimSpace(v), `"`)
		}
	}
	return d
}

func seconds(d map[string]string, k string) (time.Duration, bool) {
	v, ok := d[k]
	if !ok {
		return 0, false
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, false
	}
	return time.Duration(n) * time.Second, true
}

var hopByHop = []string{"Connection", "Keep-Alive", "Proxy-Connection", "Proxy-Authenticate", "Proxy-Authorization",
	"Te", "Trailer", "Transfer-Encoding", "Upgrade", "Age", "X-Cache"}

func (c *Cache) store(base string, r *http.Request, status int, h http.Header, body []byte, creds bool) {
	if !cacheableStatus[status] || body == nil && status != http.StatusNoContent || len(h.Values("Set-Cookie")) > 0 {
		return
	}
	d := directives(strings.Join(h.Values("Cache-Control"), ","))
	for _, k := range []string{"no-store", "private", "no-cache"} {
		if _, ok := d[k]; ok {
			return
		}
	}
	ttl, ok := seconds(d, "s-maxage")
	_, sm := d["s-maxage"]
	if !ok {
		ttl, ok = seconds(d, "max-age")
	}
	if !ok {
		if exp, err := http.ParseTime(h.Get("Expires")); err == nil {
			date, err := http.ParseTime(h.Get("Date"))
			if err != nil {
				date = c.now()
			}
			ttl = exp.Sub(date)
		}
	}
	if ttl <= 0 {
		return
	}
	_, pub := d["public"]
	public := pub || sm
	if creds && !public {
		return // personalised unless the origin says otherwise
	}
	var names []string
	for _, v := range h.Values("Vary") {
		for _, n := range strings.Split(v, ",") {
			if n = http.CanonicalHeaderKey(strings.TrimSpace(n)); n == "*" {
				return
			} else if n != "" {
				names = append(names, n)
			}
		}
	}
	slices.Sort(names)
	names = slices.Compact(names)
	swr, _ := seconds(d, "stale-while-revalidate")
	sie, _ := seconds(d, "stale-if-error")
	age0, _ := strconv.Atoi(h.Get("Age"))
	hdr := h.Clone()
	for _, k := range hopByHop {
		hdr.Del(k)
	}
	it := &item{status: status, header: hdr, body: body, stored: c.now(), age0: time.Duration(max(age0, 0)) * time.Second,
		ttl: ttl, swr: swr, sie: sie, public: public}
	if it.size() > c.budget {
		return
	}
	key := varyKey(base, names, r)
	c.mu.Lock()
	defer c.mu.Unlock()
	if !slices.Equal(c.vary[base], names) {
		c.vary[base] = names
	}
	if old, ok := c.items[key]; ok {
		c.used -= old.size()
		delete(c.items, key)
	}
	for k, v := range c.items { // random eviction until it fits
		if c.used+it.size() <= c.budget {
			break
		}
		c.used -= v.size()
		delete(c.items, k)
	}
	c.items[key] = it
	c.used += it.size()
}

// tee passes a response through while keeping a copy (up to MaxObject).
type tee struct {
	http.ResponseWriter
	capture bool
	status  int
	header  http.Header
	body    []byte
}

func (t *tee) WriteHeader(code int) {
	if t.status == 0 {
		t.status = code
		t.header = t.ResponseWriter.Header().Clone()
		if n, err := strconv.Atoi(t.header.Get("Content-Length")); err == nil && n > MaxObject {
			t.capture = false
		}
		if t.capture {
			t.body = []byte{}
		}
	}
	t.ResponseWriter.WriteHeader(code)
}

func (t *tee) Write(b []byte) (int, error) {
	if t.status == 0 {
		t.WriteHeader(http.StatusOK)
	}
	if t.capture {
		if len(t.body)+len(b) > MaxObject {
			t.capture, t.body = false, nil
		} else {
			t.body = append(t.body, b...)
		}
	}
	return t.ResponseWriter.Write(b)
}

// Unwrap lets http.ResponseController reach Flush etc.
func (t *tee) Unwrap() http.ResponseWriter { return t.ResponseWriter }

type discard struct{ h http.Header }

func (d discard) Header() http.Header         { return d.h }
func (d discard) Write(b []byte) (int, error) { return len(b), nil }
func (d discard) WriteHeader(int)             {}
