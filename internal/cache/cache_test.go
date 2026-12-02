package cache

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type origin struct {
	hits atomic.Int64
	fn   func(w http.ResponseWriter, r *http.Request)
}

func (o *origin) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	o.hits.Add(1)
	o.fn(w, r)
}

func req(c http.Handler, path string, hdr ...string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, "https://site.test"+path, nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	c.ServeHTTP(w, r)
	return w
}

func TestCachePolicy(t *testing.T) {
	cc := map[string]string{
		"/fresh": "max-age=60", "/private": "private, max-age=60", "/nostore": "no-store",
		"/none": "", "/public": "public, max-age=60", "/cookie": "max-age=60",
	}
	o := &origin{fn: func(w http.ResponseWriter, r *http.Request) {
		if v := cc[r.URL.Path]; v != "" {
			w.Header().Set("Cache-Control", v)
		}
		if r.URL.Path == "/cookie" {
			w.Header().Set("Set-Cookie", "s=1")
		}
		w.Header().Set("ETag", `"v1"`)
		fmt.Fprintf(w, "body %s", r.URL.Path)
	}}
	c := New(o, 1<<20)
	for path, want := range map[string]int64{"/fresh": 1, "/private": 3, "/nostore": 3, "/none": 3, "/public": 1, "/cookie": 3} {
		o.hits.Store(0)
		for i := 0; i < 3; i++ {
			if w := req(c, path); w.Body.String() != "body "+path {
				t.Fatalf("%s: body %q", path, w.Body.String())
			}
		}
		if got := o.hits.Load(); got != want {
			t.Errorf("%s: origin hits %d want %d", path, got, want)
		}
	}
	if w := req(c, "/fresh"); w.Header().Get("X-Cache") != "HIT" || w.Header().Get("Age") == "" {
		t.Fatalf("hit headers: %v", w.Header())
	}
	if w := req(c, "/fresh", "If-None-Match", `"v1"`); w.Code != 304 {
		t.Fatalf("conditional hit: %d", w.Code)
	}
	// Requests with cookies: never served a non-public entry...
	o.hits.Store(0)
	req(c, "/fresh", "Cookie", "session=abc")
	if o.hits.Load() != 1 {
		t.Fatal("cookie request served a non-public cached entry")
	}
	// ...but public ones are fine.
	o.hits.Store(0)
	req(c, "/public", "Cookie", "session=abc")
	if o.hits.Load() != 0 {
		t.Fatal("public entry not served to cookie request")
	}
	// Authorization bypasses entirely.
	if w := req(c, "/fresh", "Authorization", "Bearer x"); w.Header().Get("X-Cache") != "BYPASS" {
		t.Fatal("authorization not bypassed")
	}
}

func TestCacheVaryAndHead(t *testing.T) {
	o := &origin{fn: func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=60")
		w.Header().Set("Vary", "Accept-Language")
		fmt.Fprint(w, "lang="+r.Header.Get("Accept-Language"))
	}}
	c := New(o, 1<<20)
	req(c, "/", "Accept-Language", "en")
	req(c, "/", "Accept-Language", "fr")
	if w := req(c, "/", "Accept-Language", "en"); w.Body.String() != "lang=en" || w.Header().Get("X-Cache") != "HIT" {
		t.Fatalf("vary en: %q %v", w.Body.String(), w.Header().Get("X-Cache"))
	}
	if w := req(c, "/", "Accept-Language", "fr"); w.Body.String() != "lang=fr" {
		t.Fatalf("vary fr: %q", w.Body.String())
	}
	if o.hits.Load() != 2 {
		t.Fatalf("origin hits %d", o.hits.Load())
	}
	r := httptest.NewRequest(http.MethodHead, "https://site.test/", nil)
	r.Header.Set("Accept-Language", "en")
	w := httptest.NewRecorder()
	c.ServeHTTP(w, r)
	if w.Body.Len() != 0 || w.Header().Get("X-Cache") != "HIT" {
		t.Fatal("HEAD from GET entry")
	}
	if normAE("gzip, deflate, br;q=1.0") != normAE("br,gzip,deflate") || normAE("br;q=0, gzip") != "gzip" {
		t.Fatal("normAE")
	}
}

func TestCacheCoalescesMisses(t *testing.T) {
	gate := make(chan struct{})
	o := &origin{fn: func(w http.ResponseWriter, r *http.Request) {
		<-gate
		w.Header().Set("Cache-Control", "max-age=60")
		fmt.Fprint(w, "slow")
	}}
	c := New(o, 1<<20)
	var wg sync.WaitGroup
	bodies := make([]string, 20)
	for i := range bodies {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			bodies[i] = req(c, "/slow").Body.String()
		}(i)
	}
	time.Sleep(100 * time.Millisecond)
	close(gate)
	wg.Wait()
	if o.hits.Load() != 1 {
		t.Fatalf("thundering herd: %d origin hits", o.hits.Load())
	}
	for _, b := range bodies {
		if b != "slow" {
			t.Fatalf("waiter got %q", b)
		}
	}
}

func TestCacheStaleWhileRevalidate(t *testing.T) {
	var version atomic.Int64
	o := &origin{fn: func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=10, stale-while-revalidate=60, stale-if-error=600")
		if version.Load() == 2 {
			w.WriteHeader(503)
			return
		}
		fmt.Fprintf(w, "v%d", version.Load())
	}}
	c := New(o, 1<<20)
	now := time.Now()
	c.now = func() time.Time { return now }
	req(c, "/")
	version.Store(1)
	now = now.Add(15 * time.Second) // stale, within swr
	if w := req(c, "/"); w.Body.String() != "v0" || w.Header().Get("X-Cache") != "STALE" {
		t.Fatalf("stale: %q %s", w.Body.String(), w.Header().Get("X-Cache"))
	}
	deadline := time.Now().Add(2 * time.Second)
	for req(c, "/").Body.String() != "v1" {
		if time.Now().After(deadline) {
			t.Fatal("background refresh never stored v1")
		}
		time.Sleep(10 * time.Millisecond)
	}
	// Origin down: stale copy survives the failed refresh.
	version.Store(2)
	now = now.Add(15 * time.Second)
	req(c, "/")
	time.Sleep(100 * time.Millisecond)
	if w := req(c, "/"); w.Body.String() != "v1" {
		t.Fatalf("stale-if-error: %q", w.Body.String())
	}
}

func TestCacheBudgetAndBigBodies(t *testing.T) {
	o := &origin{fn: func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Cache-Control", "max-age=60")
		n := 1000
		if r.URL.Path == "/big" {
			n = MaxObject + 1
		}
		w.Write([]byte(strings.Repeat("x", n)))
	}}
	c := New(o, 10_000)
	for i := 0; i < 50; i++ {
		req(c, fmt.Sprintf("/p%d", i))
	}
	if c.used > c.budget {
		t.Fatalf("budget exceeded: %d", c.used)
	}
	req(c, "/big")
	o.hits.Store(0)
	if w := req(c, "/big"); w.Body.Len() != MaxObject+1 || o.hits.Load() != 1 {
		t.Fatal("oversized body must stream and not be cached")
	}
}
