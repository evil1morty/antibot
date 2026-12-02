// Command antibot is a TLS-terminating reverse proxy that admits genuine
// browsers and challenges or declines automated clients. Rules and data
// live in SQLite (see internal/store/migrations); this binary only needs a
// small JSON file for listeners, TLS and the backend.
package main

import (
	"antibot/internal/cache"
	"antibot/internal/static"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"net/http/httputil"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"text/tabwriter"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"antibot/internal/allowlist"
	"antibot/internal/challenge"
	"antibot/internal/dataset"
	"antibot/internal/engine"
	"antibot/internal/feeds"
	"antibot/internal/goodbots"
	"antibot/internal/gpu"
	"antibot/internal/netx"
	"antibot/internal/store"
)

// Config is the bootstrap file. Everything tunable at runtime is in SQLite.
type Config struct {
	Listen      string `json:"listen"`       // ":443"
	HTTPListen  string `json:"http_listen"`  // ":80" (redirect + ACME); "" = off
	AdminListen string `json:"admin_listen"` // "127.0.0.1:9090"; "" = off
	AdminToken  string `json:"admin_token"`

	Upstream      string `json:"upstream"`        // backend URL, or
	StaticDir     string `json:"static_dir"`      // serve files directly
	StaticCacheMB int    `json:"static_cache_mb"` // compressed-asset memory budget (default 64)
	CacheMB       int    `json:"cache_mb"`        // upstream response cache (default 64, -1 = off)
	Beacon        bool   `json:"beacon"`          // upstream pages include <script src="/.antibot/b.js" defer> (static_dir: automatic)

	DataDir string `json:"data_dir"` // db, secret, caches
	TLS     struct {
		CertFile      string   `json:"cert_file"`
		KeyFile       string   `json:"key_file"`
		AutocertHosts []string `json:"autocert_hosts"`
		AutocertEmail string   `json:"autocert_email"`
		SelfSigned    bool     `json:"self_signed"` // dev only
	} `json:"tls"`
}

func main() {
	cfgPath := flag.String("config", "antibot.json", "config file")
	flag.Usage = func() {
		fmt.Fprintln(os.Stderr, `usage:
  antibot [-config antibot.json]                      run the proxy
  antibot [-config antibot.json] feeds list           show feed status
  antibot [-config antibot.json] feeds update [-force] [name...]
                                                      download feeds now`)
	}
	flag.Parse()

	log := slog.New(slog.NewJSONHandler(os.Stdout, nil))
	var err error
	switch args := flag.Args(); {
	case len(args) == 0 || args[0] == "serve":
		err = run(*cfgPath, log)
	case args[0] == "feeds":
		err = feedsCmd(*cfgPath, log, args[1:])
	default:
		flag.Usage()
		os.Exit(2)
	}
	if err != nil {
		log.Error("fatal", "err", err)
		os.Exit(1)
	}
}

func openStore(ctx context.Context, cfg *Config) (*store.Store, error) {
	if err := os.MkdirAll(cfg.DataDir, 0o700); err != nil {
		return nil, err
	}
	return store.Open(ctx, filepath.Join(cfg.DataDir, "antibot.db"))
}

func feedsCmd(cfgPath string, log *slog.Logger, args []string) error {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	runner := &feeds.Runner{DB: st.DB, Fetch: feeds.NewFetcher(), Log: log}
	if len(args) == 0 {
		args = []string{"list"}
	}
	switch args[0] {
	case "list":
		list, err := runner.List(ctx)
		if err != nil {
			return err
		}
		tw := tabwriter.NewWriter(os.Stdout, 0, 2, 2, ' ', 0)
		fmt.Fprintln(tw, "NAME\tKIND\tON\tCATEGORY\tSCORE\tRECORDS\tLAST OK\tERROR")
		total := 0
		for _, f := range list {
			on := "-"
			if f.Enabled {
				on = "y"
			}
			total += f.LastCount
			fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%d\t%d\t%s\t%.60s\n", f.Name, f.Kind, on, f.Category, f.Score, f.LastCount, f.LastSuccess, f.LastError)
		}
		tw.Flush()
		fmt.Printf("%d feeds, %d records\n", len(list), total)
		return nil
	case "update":
		fs := flag.NewFlagSet("update", flag.ExitOnError)
		force := fs.Bool("force", false, "ignore refresh interval and ETags")
		fs.Parse(args[1:])
		start := time.Now()
		n, err := runner.Update(ctx, fs.Args(), *force)
		log.Info("feeds updated", "changed", n, "took", time.Since(start).String())
		return err
	}
	return fmt.Errorf("unknown feeds command %q", args[0])
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.Listen == "" {
		c.Listen = ":443"
	}
	if c.DataDir == "" {
		c.DataDir = "data"
	}
	if c.StaticCacheMB == 0 {
		c.StaticCacheMB = 64
	}
	if c.CacheMB == 0 {
		c.CacheMB = 64
	}
	if (c.Upstream == "") == (c.StaticDir == "") {
		return nil, errors.New("set exactly one of upstream or static_dir")
	}
	return &c, nil
}

func run(cfgPath string, log *slog.Logger) error {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	st, err := openStore(ctx, cfg)
	if err != nil {
		return err
	}
	defer st.Close()
	al, err := allowlist.New(ctx, st.DB)
	if err != nil {
		return err
	}
	secret, err := loadSecret(filepath.Join(cfg.DataDir, "secret.key"))
	if err != nil {
		return err
	}
	iss, err := challenge.NewIssuer(secret, challenge.Config{})
	if err != nil {
		return err
	}
	var eng *engine.Engine // pages get the beacon + honeypot from the engine's live rules
	next, err := backend(cfg, func() (string, string) { return eng.PageInject() })
	if err != nil {
		return err
	}
	runner := &feeds.Runner{DB: st.DB, Fetch: feeds.NewFetcher(), Log: log}
	eng = &engine.Engine{Store: st, Allow: al, DNS: goodbots.New(), Iss: iss, Feeds: runner, Next: next, Log: log,
		BeaconEnforce: cfg.StaticDir != "" || cfg.Beacon, GPU: gpu.NewStore(st.DB)}
	if err := eng.GPU.Reload(ctx, st.Rules().Settings.GPUMinSources); err != nil {
		return err
	}
	eng.Apply(st.Rules())
	data, err := dataset.Load(ctx, st.DB, st.Rules().Settings.BotCacheSize)
	if err != nil {
		return err
	}
	eng.SetData(data)
	debug.FreeOSMemory() // return the load-time peak right away
	log.Info("datasets loaded", "summary", data.Summary())

	onErr := func(what string) func(error) {
		return func(err error) { log.Error(what, "err", err) }
	}
	go st.RunEventWriter(ctx, onErr("events"))
	go al.RunFlusher(ctx, 10*time.Second, onErr("observed"))
	go rulesLoop(ctx, st, al, eng, log)
	go runner.Run(ctx, 15*time.Minute, func() bool { return st.Rules().Settings.FeedsEnabled })

	tlsCfg, httpHandler, err := tlsConfig(cfg)
	if err != nil {
		return err
	}
	lc := net.ListenConfig{Control: netx.ListenControl} // TCP_SAVE_SYN on Linux
	ln, err := lc.Listen(ctx, "tcp", cfg.Listen)
	if err != nil {
		return err
	}
	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true) // TLS is terminated by netx; h2 arrives decrypted
	srv := &http.Server{
		Handler:           eng,
		Protocols:         &protos,
		ConnContext:       netx.WithState,
		ReadHeaderTimeout: 10 * time.Second,
		ReadTimeout:       2 * time.Minute, // whole request incl. body (per stream on h2)
		IdleTimeout:       120 * time.Second,
		MaxHeaderBytes:    64 << 10,
		ErrorLog:          slog.NewLogLogger(log.Handler(), slog.LevelDebug),
	}
	servers := []*http.Server{srv}
	nl := netx.NewListener(ln, tlsCfg)
	nl.Admit = eng.AdmitConn
	go rotateTicketKeys(ctx, nl, secret)
	go serve(log, "https", func() error { return srv.Serve(nl) })

	if cfg.HTTPListen != "" {
		hs := &http.Server{Addr: cfg.HTTPListen, Handler: httpHandler, ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, hs)
		go serve(log, "http", hs.ListenAndServe)
	}
	if cfg.AdminListen != "" {
		if cfg.AdminToken == "" && !isLoopback(cfg.AdminListen) {
			return errors.New("admin_listen is not loopback: set admin_token")
		}
		as := &http.Server{Addr: cfg.AdminListen, Handler: eng.AdminHandler(cfg.AdminToken), ReadHeaderTimeout: 10 * time.Second}
		servers = append(servers, as)
		go serve(log, "admin", as.ListenAndServe)
	}
	log.Info("antibot started", "listen", cfg.Listen, "mode", modeName(st.Rules()), "admin", cfg.AdminListen)

	<-ctx.Done()
	log.Info("shutting down")
	sctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	for _, s := range servers {
		_ = s.Shutdown(sctx)
	}
	return nil
}

func serve(log *slog.Logger, name string, fn func() error) {
	if err := fn(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("server stopped", "server", name, "err", err)
		os.Exit(1)
	}
}

// rulesLoop reloads rule tables, swaps in new datasets when feeds changed
// them, prunes expired IP rules and sweeps expired state.
func rulesLoop(ctx context.Context, st *store.Store, al *allowlist.Store, eng *engine.Engine, log *slog.Logger) {
	var loading atomic.Bool
	reload := time.NewTicker(5 * time.Second)
	sweep := time.NewTicker(time.Minute)
	prune := time.NewTicker(time.Hour)
	defer reload.Stop()
	defer sweep.Stop()
	defer prune.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-reload.C:
			rules, err := st.Reload(ctx)
			if err != nil {
				log.Error("rules reload (keeping previous rules)", "err", err)
				continue
			}
			if err := al.Reload(ctx); err != nil {
				log.Error("allowlist reload", "err", err)
			}
			if err := eng.GPU.Reload(ctx, rules.Settings.GPUMinSources); err != nil {
				log.Error("gpu reload", "err", err)
			}
			eng.Apply(rules)
			v, err := feeds.DataVersion(ctx, st.DB)
			if err != nil || eng.Data() == nil || v == eng.Data().Version || !loading.CompareAndSwap(false, true) {
				continue
			}
			go func() {
				defer loading.Store(false)
				d, err := dataset.Load(ctx, st.DB, rules.Settings.BotCacheSize)
				if err != nil {
					log.Error("dataset reload (keeping previous data)", "err", err)
					return
				}
				eng.SetData(d)
				debug.FreeOSMemory() // drop the previous bundle's pages now
				log.Info("datasets reloaded", "summary", d.Summary())
			}()
		case <-sweep.C:
			eng.Sweep()
		case <-prune.C:
			if err := eng.GPU.Prune(ctx); err != nil {
				log.Error("prune gpu", "err", err)
			}
			if n, err := st.PruneObserved(ctx); err != nil {
				log.Error("prune observed", "err", err)
			} else if n > 0 {
				log.Info("stale observed tuples pruned", "count", n)
			}
			if n, err := st.PruneIPRules(ctx); err != nil {
				log.Error("prune ip_rules", "err", err)
			} else if n > 0 {
				log.Info("expired ip rules pruned", "count", n)
			}
		}
	}
}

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

func tlsConfig(cfg *Config) (*tls.Config, http.Handler, error) {
	redirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusMovedPermanently)
	})
	base := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
	switch {
	case len(cfg.TLS.AutocertHosts) > 0:
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(cfg.TLS.AutocertHosts...),
			Cache:      autocert.DirCache(filepath.Join(cfg.DataDir, "certs")),
			Email:      cfg.TLS.AutocertEmail,
		}
		base.GetCertificate = m.GetCertificate
		base.NextProtos = append(base.NextProtos, "acme-tls/1")
		return base, m.HTTPHandler(redirect), nil
	case cfg.TLS.CertFile != "":
		c, err := tls.LoadX509KeyPair(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		if err != nil {
			return nil, nil, err
		}
		base.Certificates = []tls.Certificate{c}
		return base, redirect, nil
	case cfg.TLS.SelfSigned:
		c, err := selfSigned()
		if err != nil {
			return nil, nil, err
		}
		base.Certificates = []tls.Certificate{c}
		return base, redirect, nil
	}
	return nil, nil, errors.New("tls: set cert_file/key_file, autocert_hosts, or self_signed")
}

func loadSecret(path string) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil {
		k, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(k) < 32 {
			return nil, fmt.Errorf("%s: need >= 32 hex-encoded bytes", path)
		}
		return k, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, os.WriteFile(path, []byte(hex.EncodeToString(k)), 0o600)
}

func isLoopback(addr string) bool {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

func modeName(r *store.Rules) string {
	if r.Settings.Observe {
		return "observe"
	}
	return "enforce"
}

// bufPool reuses ReverseProxy copy buffers.
type bufPool struct{}

var bufs = sync.Pool{New: func() any { b := make([]byte, 32<<10); return &b }}

func (bufPool) Get() []byte  { return *(bufs.Get().(*[]byte)) }
func (bufPool) Put(b []byte) { bufs.Put(&b) }

// rotateTicketKeys derives TLS session ticket keys from the persistent
// secret, one per UTC day (today's encrypts; yesterday's still decrypts).
// Resumption then survives restarts: returning visitors skip the full
// handshake. JA4 is unaffected (the stable JA4 ignores the PSK extension).
func rotateTicketKeys(ctx context.Context, l *netx.Listener, secret []byte) {
	key := func(day int64) [32]byte {
		m := hmac.New(sha256.New, secret)
		fmt.Fprintf(m, "tls-ticket\x00%d", day)
		var k [32]byte
		copy(k[:], m.Sum(nil))
		return k
	}
	set := func() int64 {
		d := time.Now().UTC().Unix() / 86400
		l.SetSessionTicketKeys([][32]byte{key(d), key(d - 1)})
		return d
	}
	cur := set()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if time.Now().UTC().Unix()/86400 != cur {
				cur = set()
			}
		}
	}
}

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
