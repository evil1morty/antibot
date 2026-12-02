package main

import (
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"sync"
	"time"

	"github.com/evil1morty/antibot/internal/cache"
	"github.com/evil1morty/antibot/internal/static"
)

func backend(cfg *Config, inject func() (string, string)) (http.Handler, error) {
	if cfg.StaticDir != "" {
		return securityHeaders(static.New(cfg.StaticDir, int64(cfg.StaticCacheMB)<<20, static.Options{Inject: inject}), !cfg.TLS.SelfSigned), nil
	}
	u, err := url.Parse(cfg.Upstream)
	if err != nil {
		return nil, err
	}
	// Go's default transport keeps 2 idle connections per host and has no
	// response-header timeout: under load most requests would dial anew,
	// and a hung backend would hold requests forever.
	tr := &http.Transport{
		DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          256,
		MaxIdleConnsPerHost:   64,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   5 * time.Second,
		ResponseHeaderTimeout: 60 * time.Second,
		ExpectContinueTimeout: time.Second,
	}
	rp := &httputil.ReverseProxy{
		Transport:  tr,
		BufferPool: bufPool{},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			http.Error(w, "Bad Gateway", http.StatusBadGateway)
		},
		Rewrite: func(pr *httputil.ProxyRequest) {
			pr.SetURL(u)
			pr.SetXForwarded()
			pr.Out.Header.Set("X-Forwarded-Proto", "https")
			pr.Out.Host = pr.In.Host
		},
		ModifyResponse: func(r *http.Response) error {
			r.Header.Del("Alt-Svc") // keep clients on TCP, where we fingerprint them
			return nil
		},
	}
	if cfg.CacheMB > 0 {
		return cache.New(rp, int64(cfg.CacheMB)<<20), nil
	}
	return rp, nil
}

// bufPool reuses ReverseProxy copy buffers.
type bufPool struct{}

var bufs = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

func (bufPool) Get() []byte { return *(bufs.Get().(*[]byte)) }

func (bufPool) Put(b []byte) { bufs.Put(&b) }

// securityHeaders adds safe defaults for a static site (an upstream app
// sets its own). HSTS is skipped for self-signed development certificates.
func securityHeaders(next http.Handler, hsts bool) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "strict-origin-when-cross-origin")
		h.Set("X-Frame-Options", "SAMEORIGIN")
		h.Set("Permissions-Policy", "camera=(), microphone=(), geolocation=(), payment=(), usb=()")
		if hsts {
			h.Set("Strict-Transport-Security", "max-age=31536000")
		}
		next.ServeHTTP(w, r)
	})
}
