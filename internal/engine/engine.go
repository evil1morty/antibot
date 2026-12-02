// Package engine decides whether each request is admitted, challenged or
// denied, combining fingerprints, User-Agent consistency, bot catalogues, IP
// reputation and rate limits under rules stored in SQLite.
package engine

import (
	"log/slog"
	"net/http"
	"sync"
	"sync/atomic"
	"time"

	"github.com/evil1morty/antibot/internal/allowlist"
	"github.com/evil1morty/antibot/internal/challenge"
	"github.com/evil1morty/antibot/internal/dataset"
	"github.com/evil1morty/antibot/internal/feeds"
	"github.com/evil1morty/antibot/internal/goodbots"
	"github.com/evil1morty/antibot/internal/gpu"
	"github.com/evil1morty/antibot/internal/ratelimit"
	"github.com/evil1morty/antibot/internal/store"
)

// Decision actions.
const (
	Admit     = "admit"
	Challenge = "challenge"
	Deny      = "deny"
	RateLimit = "ratelimit"
	Pass      = "challenge-pass"
	Fail      = "challenge-fail"
)

// Decision is the outcome for one request.
type Decision struct {
	Action  string   `json:"action"`
	Score   int      `json:"score"`
	Reasons []string `json:"reasons"`
	// refresh is a clearance cookie value to send back (dual-stack slot fill).
	refresh string
	// clearID identifies the clearance that admitted the request.
	clearID string
}

// Engine is an http.Handler that guards Next.
type Engine struct {
	Store *store.Store
	Allow *allowlist.Store
	DNS   *goodbots.Verifier
	Iss   *challenge.Issuer
	Feeds *feeds.Runner // optional (admin endpoints)
	Next  http.Handler
	Log   *slog.Logger

	data atomic.Pointer[dataset.Data]

	mu      sync.Mutex
	applied *store.Rules
	lim     atomic.Pointer[ratelimit.Limiter]
	botLim  atomic.Pointer[ratelimit.Limiter] // global budget, unverifiable bots
	sess    sessions                          // behaviour per clearance

	// GPU learns pixel hash -> GPU vendor/OS from clean passes (optional).
	GPU *gpu.Store

	// BeaconEnforce revokes a clearance whose HTML page views send no beacon.
	// Enable it only when every page loads the beacon script.
	BeaconEnforce bool
	pen           atomic.Pointer[ratelimit.Penalty]
	beh           ratelimit.Counter // bad backend statuses per IP
	rot           rotation          // UAs per client stack

	counts sync.Map // action -> *atomic.Int64
}

// SetData installs a freshly loaded dataset bundle.
func (e *Engine) SetData(d *dataset.Data) { e.data.Store(d) }

// Data returns the active dataset bundle (may be nil before the first load).
func (e *Engine) Data() *dataset.Data { return e.data.Load() }

// Apply pushes a rule snapshot's settings into the live components.
func (e *Engine) Apply(r *store.Rules) {
	e.mu.Lock()
	defer e.mu.Unlock()
	if e.applied == r {
		return
	}
	s := r.Settings
	old := e.applied
	if old == nil || old.Settings.RateRPS != s.RateRPS || old.Settings.RateBurst != s.RateBurst {
		e.lim.Store(ratelimit.New(s.RateRPS, s.RateBurst))
	}
	if old == nil || old.Settings.UnverifiedBotRPM != s.UnverifiedBotRPM {
		e.botLim.Store(ratelimit.New(float64(s.UnverifiedBotRPM)/60, s.UnverifiedBotRPM))
	}
	if old == nil || old.Settings.MaxFailures != s.MaxFailures || old.Settings.Penalty != s.Penalty {
		np := ratelimit.NewPenalty(s.MaxFailures, s.Penalty)
		np.Adopt(e.pen.Load()) // keep current bans
		e.pen.Store(np)
	}
	e.Iss.SetConfig(challenge.Config{
		Difficulty: s.Difficulty, TokenTTL: s.TokenTTL, ClearanceTTL: s.Clearance,
		BindV4Bits: s.BindV4, BindV6Bits: s.BindV6, SignalFailAt: s.SignalFailAt, MinSolveMillis: s.MinSolveMillis,
	})
	e.applied = r
}

// Sweep drops expired rate-limit, penalty, nonce and session state.
func (e *Engine) Sweep() {
	if l := e.lim.Load(); l != nil {
		l.Sweep()
	}
	if p := e.pen.Load(); p != nil {
		p.Sweep()
	}
	e.Iss.Sweep()
	e.sess.sweep(time.Now(), 24*time.Hour)
	if r := e.Store.Rules(); r != nil {
		e.beh.Sweep(r.Settings.BadStatusWindow)
		e.rot.sweep(r.Settings.UARotationWindow)
	}
}

func (e *Engine) count(action string) {
	v, _ := e.counts.LoadOrStore(action, new(atomic.Int64))
	v.(*atomic.Int64).Add(1)
}

// Counts returns in-memory decision counters since start.
func (e *Engine) Counts() map[string]int64 {
	out := map[string]int64{}
	e.counts.Range(func(k, v any) bool {
		out[k.(string)] = v.(*atomic.Int64).Load()
		return true
	})
	return out
}

func (e *Engine) record(r *http.Request, f facts, d Decision, rules *store.Rules) {
	e.count(d.Action)
	if d.Action == Admit && !rules.Settings.LogAdmits {
		return
	}
	ja4Full := ""
	if f.tls != nil {
		ja4Full = f.tls.JA4.Full
	}
	ev := store.Event{
		TS: time.Now(), IP: f.ip.String(), Method: r.Method, Host: r.Host, Path: r.URL.Path,
		Action: d.Action, Score: d.Score, Reasons: d.Reasons, JA4: ja4Full, H2: f.h2, UA: f.uaRaw,
		Observe: rules.Settings.Observe, ASN: f.asn.ASN, Org: f.asn.Org, CC: f.cc,
	}
	e.Store.LogEvent(ev)
	e.Log.Info("decision", "action", d.Action, "score", d.Score, "reasons", d.Reasons, "ip", ev.IP, "asn", ev.ASN,
		"method", r.Method, "path", r.URL.Path, "ja4", ja4Full, "ja3", ja3Of(f), "ja4_r", ja4rOf(f), "tcp", f.tcp, "h2", f.h2, "ua", f.uaRaw, "observe", ev.Observe)
}

// PenaltyCount is the number of IPs in the penalty box.
func (e *Engine) PenaltyCount() int {
	if p := e.pen.Load(); p != nil {
		return p.Count()
	}
	return 0
}
