package engine

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"slices"
	"strings"
	"time"

	"antibot/internal/challenge"
	"antibot/internal/gpu"
	"antibot/internal/store"
	"antibot/internal/ua"
)

func (e *Engine) bind(f facts) string { return e.Iss.Binding(f.ip, f.ja4, f.h2, f.uaRaw) }

func (e *Engine) serveChallenge(w http.ResponseWriter, r *http.Request, rules *store.Rules, f facts, score int) {
	h := w.Header()
	h.Set("Cache-Control", "no-store")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("X-Frame-Options", "DENY")
	h.Set("Content-Security-Policy", "frame-ancestors 'none'")
	h.Set("Referrer-Policy", "same-origin")
	h.Set("X-Robots-Tag", "noindex")
	if !wantsHTML(r) {
		h.Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusForbidden)
		io.WriteString(w, `{"error":"challenge_required"}`)
		return
	}
	// Escalation: one extra proof-of-work bit per challenge_bits_per points
	// of request risk, capped (lower on phones, whose CPUs are slow).
	s := rules.Settings
	extra := 0
	if s.ChallengeBitsPer > 0 {
		extra = min(score/s.ChallengeBitsPer, s.ChallengeExtraBitsMax)
		if f.ua.Mobile {
			extra = min(extra, s.ChallengeExtraBitsMax/2)
		}
	}
	tok, diff := e.Iss.IssueHarder(e.bind(f), r.URL.RequestURI(), extra)
	h.Set("Content-Type", "text/html; charset=utf-8")
	w.WriteHeader(http.StatusForbidden)
	if r.Method == http.MethodHead {
		return
	}
	if err := challenge.Render(w, challenge.PageData{Token: tok, Difficulty: diff, SiteName: rules.Settings.SiteName, Probe: e.Iss.ProbeJS(tok), Honeypot: s.HoneypotPath}); err != nil {
		e.Log.Error("render challenge", "err", err)
	}
}

func (e *Engine) serveInternal(w http.ResponseWriter, r *http.Request, rules *store.Rules, f facts) {
	switch {
	case r.URL.Path == BeaconPath && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		w.Header().Set("Content-Type", "text/javascript; charset=utf-8")
		w.Header().Set("Cache-Control", "public, max-age=3600")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		io.WriteString(w, beaconJS)
		return
	case r.URL.Path == strings.TrimSuffix(BeaconPath, ".js") && r.Method == http.MethodPost:
		if c, err := r.Cookie(challenge.CookieName); err == nil {
			if ok, _, id := e.Iss.CheckClearance(c.Value, e.Iss.FPBinding(f.ja4, f.h2, f.uaRaw), f.ip); ok {
				e.sess.beacon(id, time.Now())
			}
		}
		w.WriteHeader(http.StatusNoContent)
		return
	}
	if r.URL.Path != "/.antibot/verify" || r.Method != http.MethodPost {
		http.NotFound(w, r)
		return
	}
	writeJSON := func(code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(code)
		json.NewEncoder(w).Encode(v)
	}
	_ = http.NewResponseController(w).SetReadDeadline(time.Now().Add(10 * time.Second))
	key := clientKey(f.ip)
	pen := e.pen.Load()
	if rules.IPDeny.Contains(f.ip) || pen.Banned(key) {
		writeJSON(http.StatusForbidden, map[string]any{"ok": false})
		return
	}
	if !e.lim.Load().Allow(key) {
		writeJSON(http.StatusTooManyRequests, map[string]any{"ok": false})
		return
	}
	var sub challenge.Submission
	if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&sub); err != nil {
		writeJSON(http.StatusBadRequest, map[string]any{"ok": false})
		return
	}
	view := challenge.UAView{Family: string(f.ua.Family), EngineMajor: f.ua.EngineMajor, Mobile: f.ua.Mobile,
		OS: f.ua.OS, SecCHUA: r.Header.Get("Sec-CH-UA"), AcceptLang: r.Header.Get("Accept-Language")}
	res := e.Iss.Verify(sub, e.bind(f), f.uaRaw, view, rules.W)
	if d := e.Data(); d != nil && res.Fatal == "" && f.cc != "" && sub.Signals.TZ != "" && !challenge.PrivacyMode(sub.Signals, view) {
		if ccs := d.Geo.TZCountries(sub.Signals.TZ); len(ccs) > 0 && !slices.Contains(ccs, f.cc) {
			if w := rules.W("js-tz-country-mismatch"); w > 0 {
				res.Score += w
				res.Reasons = append(res.Reasons, "js-tz-country-mismatch")
				res.OK = res.Score < e.Iss.Config().SignalFailAt
			}
		}
	}

	// Pixel truth vs claimed GPU: a known software-rasteriser pixel hash
	// under a renderer string that names a real GPU means the string is
	// spoofed (a server browser dressed up as a desktop).
	if res.Fatal == "" {
		if kind := rules.RenderHashes[strings.ToLower(sub.Signals.GLHash)]; kind == "software" {
			code := "js-gl-software-pixels"
			if sub.Signals.GLRenderer != "" && !challenge.SoftwareRenderer(sub.Signals.GLRenderer) {
				code = "js-gl-software-spoofed"
			}
			if challenge.SoftwareRenderer(sub.Signals.GLRenderer) {
				code = "" // already js-software-gl
			}
			if w := rules.W(code); code != "" && w > 0 {
				res.Score += w
				res.Reasons = append(res.Reasons, code)
				res.OK = res.Score < e.Iss.Config().SignalFailAt
			}
		}
	}

	// Learned pixel truth: a hash established for another GPU vendor or OS.
	if res.Fatal == "" && e.GPU != nil && sub.Signals.GLX && !challenge.PrivacyMode(sub.Signals, view) {
		vm, om := e.GPU.Index().Verdict(sub.Signals.GLHash, gpu.Vendor(sub.Signals.GLRenderer), f.ua.OS)
		for code, hit := range map[string]bool{"js-gl-hash-vendor-mismatch": vm, "js-gl-hash-os-mismatch": om} {
			if w := rules.W(code); hit && w > 0 {
				res.Score += w
				res.Reasons = append(res.Reasons, code)
				res.OK = res.Score < e.Iss.Config().SignalFailAt
			}
		}
	}

	failed := func() {
		if !rules.Settings.Observe && pen.Fail(key) {
			e.ban(f.ip, "penalty", "challenge failures", rules.Settings.Penalty, rules.Settings)
		}
	}
	d := Decision{Score: res.Score, Reasons: res.Reasons}
	switch {
	case res.Fatal == "expired" || res.Fatal == "binding-mismatch":
		d.Action, d.Reasons = Fail, append(d.Reasons, res.Fatal)
		e.record(r, f, d, rules)
		writeJSON(http.StatusForbidden, map[string]any{"ok": false, "retry": true})
		return
	case res.Fatal != "":
		failed()
		d.Action, d.Reasons = Fail, append(d.Reasons, res.Fatal)
		e.record(r, f, d, rules)
		writeJSON(http.StatusForbidden, map[string]any{"ok": false})
		return
	case !res.OK && !hardReason(res.Reasons, rules) && res.Score < rules.Settings.ContinueMaxScore && !res.Button:
		// Gray zone: only soft signals (privacy tools, odd setups). A
		// person gets a "Continue" button instead of a dead end; no penalty.
		d.Action, d.Reasons = Fail, append(d.Reasons, "offer-continue")
		e.record(r, f, d, rules)
		writeJSON(http.StatusForbidden, map[string]any{"ok": false, "button": e.Iss.IssueButton(e.bind(f), res.Return)})
		return
	case !res.OK && !hardReason(res.Reasons, rules) && res.Score < rules.Settings.ContinueMaxScore && res.Button:
		res.OK = true // clicked through the gray zone: short clearance below
		d.Reasons = append(d.Reasons, "continue-click")
	case !res.OK:
		failed()
		d.Action = Fail
		e.record(r, f, d, rules)
		writeJSON(http.StatusForbidden, map[string]any{"ok": false})
		return
	}

	// Risk-scored clearance: a pass with any signal raised lasts shorter and
	// is re-checked sooner.
	var short time.Duration
	if res.Score > 0 {
		short = time.Duration(rules.Settings.ClearanceBorderlineMin) * time.Minute
	}
	val, ttl := e.Iss.ClearanceFor(e.Iss.FPBinding(f.ja4, f.h2, f.uaRaw), f.ip, short)
	setClearance(w, val, ttl)
	d.Action = Pass
	if s := sub.Signals; e.GPU != nil && res.Score == 0 && s.GLX && s.GLHash != "" && !challenge.PrivacyMode(s, view) {
		prefix := challenge.Prefix(f.ip, rules.Settings.BindV4, rules.Settings.BindV6)
		hash, vendor, os := strings.ToLower(s.GLHash), gpu.Vendor(s.GLRenderer), f.ua.OS
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := e.GPU.Record(ctx, hash, vendor, os, prefix); err != nil {
				e.Log.Error("gpu learner", "err", err)
			}
		}()
	}
	if f.tls != nil && f.ua.Family != ua.Unknown {
		if err := e.Allow.RecordVersion(r.Context(), f.ja4, f.ua); err != nil {
			e.Log.Error("version learner", "err", err)
		}
		prefix := challenge.Prefix(f.ip, rules.Settings.BindV4, rules.Settings.BindV6)
		after := rules.Settings.PromoteAfter
		if !e.learnable(f) {
			after = 0 // counted as a pass, never promoted
		}
		promoted, err := e.Allow.ChallengePassed(r.Context(), f.ja4, f.h2, f.ua.Family, f.ua.Label(), prefix, after)
		if err != nil {
			e.Log.Error("learner", "err", err)
		} else if promoted {
			d.Reasons = append(d.Reasons, "learned")
			e.Log.Info("allowlist learned tuple", "ja4", f.ja4, "h2", f.h2, "family", f.ua.Family, "label", f.ua.Label())
		}
	}
	e.record(r, f, d, rules)
	writeJSON(http.StatusOK, map[string]any{"ok": true, "return": res.Return})
}

// learnable: tuples known as tools, libraries or malware (or HTTP/2 that only
// impersonators send) are never promoted to the allowlist, however many
// networks pass the challenge with them.
func (e *Engine) learnable(f facts) bool {
	d := e.Data()
	if d == nil || f.tls == nil {
		return true
	}
	if _, tool := d.Known.ToolTuple(f.ja4, f.h2); tool {
		return false
	}
	for _, k := range d.Known.Lookup(f.tls.JA4.Full, f.ja4) {
		switch k.Kind {
		case "tool", "library", "malware":
			return false
		}
	}
	return true
}

// hardReason: any reason weighing at least 100 is a tell no real browser
// produces; those never get the click-to-continue round.
func hardReason(reasons []string, rules *store.Rules) bool {
	for _, r := range reasons {
		if rules.W(r) >= 100 {
			return true
		}
	}
	return false
}
