package engine

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"strconv"
	"time"

	"antibot/internal/bots"
	"antibot/internal/iprep"
	"antibot/internal/store"
	"antibot/internal/ua"
)

// AdminHandler serves the management API. Bind it to localhost; if token is
// set, requests need "Authorization: Bearer <token>".
//
//	GET  /stats                         counters, list sizes, 24h totals
//	GET  /events?action=&ip=&limit=     decision log
//	GET  /settings                      current settings rows
//	PUT  /settings/{key}                body = new value (validated)
//	GET  /allowlist                     entries
//	GET  /unlisted?limit=               most seen tuples not on the allowlist
//	POST /allowlist/promote             {"ja4","h2","label"}
//	POST /allowlist/remove              {"ja4","h2"}
//	POST /reload                        reload rules from the database now
//	GET  /feeds                         feed status
//	POST /feeds/update?name=&force=1    refresh feeds now (async)
//	GET  /lookup?ip=&ua=                explain IP/ASN/bot classification
//	GET  /export/blocklist.txt          our own deny list (traps, penalties, manual)
//
// Every other rule table (ua_rules, good_bots, ip_sources, ip_rules,
// weights, h2_families, exempt_paths) is edited directly in SQLite and is
// picked up by the periodic reload.
func (e *Engine) AdminHandler(token string) http.Handler {
	mux := http.NewServeMux()
	j := func(w http.ResponseWriter, code int, v any) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(code)
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.Encode(v)
	}
	fail := func(w http.ResponseWriter, code int, err error) { j(w, code, map[string]string{"error": err.Error()}) }

	mux.HandleFunc("GET /gpu", func(w http.ResponseWriter, r *http.Request) {
		if e.GPU == nil {
			j(w, 200, []any{})
			return
		}
		top, err := e.GPU.Top(r.Context(), 200)
		if err != nil {
			fail(w, 500, err)
			return
		}
		j(w, 200, top)
	})
	mux.HandleFunc("GET /stats", func(w http.ResponseWriter, r *http.Request) {
		day, err := e.Store.ActionCounts(r.Context(), time.Now().Add(-24*time.Hour))
		if err != nil {
			fail(w, 500, err)
			return
		}
		rules := e.Store.Rules()
		j(w, 200, map[string]any{
			"mode":            map[bool]string{true: "observe", false: "enforce"}[rules.Settings.Observe],
			"since_start":     e.Counts(),
			"last_24h_logged": day,
			"allowlist":       len(e.Allow.Entries()),
			"data":            e.Data().Summary(),
			"penalty_box":     e.PenaltyCount(),
			"dropped_events":  store.DroppedEvents(),
			"rules_loaded":    rules.Loaded,
		})
	})
	mux.HandleFunc("GET /events", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 || limit > 1000 {
			limit = 100
		}
		evs, err := e.Store.RecentEvents(r.Context(), r.URL.Query().Get("action"), r.URL.Query().Get("ip"), limit)
		if err != nil {
			fail(w, 500, err)
			return
		}
		j(w, 200, evs)
	})
	mux.HandleFunc("GET /settings", func(w http.ResponseWriter, r *http.Request) {
		rs, err := e.Store.DB.QueryContext(r.Context(), "SELECT key, value, note FROM settings ORDER BY key")
		if err != nil {
			fail(w, 500, err)
			return
		}
		defer rs.Close()
		type row struct{ Key, Value, Note string }
		var out []row
		for rs.Next() {
			var x row
			if err := rs.Scan(&x.Key, &x.Value, &x.Note); err != nil {
				fail(w, 500, err)
				return
			}
			out = append(out, x)
		}
		j(w, 200, out)
	})
	mux.HandleFunc("PUT /settings/{key}", func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
		if err != nil {
			fail(w, 400, err)
			return
		}
		if err := e.Store.SetSetting(r.Context(), r.PathValue("key"), string(b)); err != nil {
			fail(w, 400, err)
			return
		}
		j(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /allowlist", func(w http.ResponseWriter, r *http.Request) {
		j(w, 200, e.Allow.Entries())
	})
	mux.HandleFunc("GET /unlisted", func(w http.ResponseWriter, r *http.Request) {
		limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
		if limit <= 0 || limit > 1000 {
			limit = 50
		}
		_ = e.Allow.Flush(r.Context())
		out, err := e.Allow.Unlisted(r.Context(), limit)
		if err != nil {
			fail(w, 500, err)
			return
		}
		j(w, 200, out)
	})
	type tuple struct {
		JA4   string `json:"ja4"`
		H2    string `json:"h2"`
		Label string `json:"label"`
	}
	mux.HandleFunc("POST /allowlist/promote", func(w http.ResponseWriter, r *http.Request) {
		var t tuple
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&t); err != nil {
			fail(w, 400, err)
			return
		}
		_ = e.Allow.Flush(r.Context())
		if err := e.Allow.Promote(r.Context(), t.JA4, t.H2, t.Label); err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				fail(w, 404, errors.New("tuple not observed (or no UA family) / already listed"))
				return
			}
			fail(w, 500, err)
			return
		}
		j(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /allowlist/remove", func(w http.ResponseWriter, r *http.Request) {
		var t tuple
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&t); err != nil {
			fail(w, 400, err)
			return
		}
		if err := e.Allow.Remove(r.Context(), t.JA4, t.H2); err != nil {
			fail(w, 500, err)
			return
		}
		j(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /feeds", func(w http.ResponseWriter, r *http.Request) {
		if e.Feeds == nil {
			fail(w, 404, errors.New("feeds disabled"))
			return
		}
		out, err := e.Feeds.List(r.Context())
		if err != nil {
			fail(w, 500, err)
			return
		}
		j(w, 200, out)
	})
	mux.HandleFunc("POST /feeds/update", func(w http.ResponseWriter, r *http.Request) {
		if e.Feeds == nil {
			fail(w, 404, errors.New("feeds disabled"))
			return
		}
		names := r.URL.Query()["name"]
		force := r.URL.Query().Get("force") == "1"
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Minute)
			defer cancel()
			n, err := e.Feeds.Update(ctx, names, force)
			e.Log.Info("admin feed update", "changed", n, "err", err)
		}()
		j(w, 202, map[string]any{"started": true, "names": names, "force": force})
	})
	type ipRule struct {
		CIDR   string  `json:"cidr"`
		Action string  `json:"action"`
		Note   string  `json:"note"`
		Hours  float64 `json:"hours"`
	}
	mux.HandleFunc("POST /ip-rules", func(w http.ResponseWriter, r *http.Request) {
		var x ipRule
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&x); err != nil {
			fail(w, 400, err)
			return
		}
		if x.Action != "allow" && x.Action != "deny" {
			fail(w, 400, errors.New(`action must be "allow" or "deny"`))
			return
		}
		if _, err := e.Store.DB.ExecContext(r.Context(), `INSERT INTO ip_rules (cidr, action, note, expires, source)
			VALUES (?,?,?,?, 'manual') ON CONFLICT (cidr) DO UPDATE SET action = excluded.action, note = excluded.note,
			expires = excluded.expires, source = 'manual'`, x.CIDR, x.Action, x.Note, expiry(x.Hours)); err != nil {
			fail(w, 400, err)
			return
		}
		e.reloadNow(r.Context())
		j(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("POST /ip-rules/remove", func(w http.ResponseWriter, r *http.Request) {
		var x ipRule
		if err := json.NewDecoder(io.LimitReader(r.Body, 64<<10)).Decode(&x); err != nil {
			fail(w, 400, err)
			return
		}
		if _, err := e.Store.DB.ExecContext(r.Context(), "DELETE FROM ip_rules WHERE cidr = ?", x.CIDR); err != nil {
			fail(w, 500, err)
			return
		}
		if ip, err := netip.ParseAddr(x.CIDR); err == nil {
			e.pen.Load().Unban(clientKey(ip))
		} else if p, err := netip.ParsePrefix(x.CIDR); err == nil {
			e.pen.Load().Unban(clientKey(p.Addr()))
		}
		e.reloadNow(r.Context())
		j(w, 200, map[string]bool{"ok": true})
	})
	mux.HandleFunc("GET /lookup", func(w http.ResponseWriter, r *http.Request) {
		ip, err := netip.ParseAddr(r.URL.Query().Get("ip"))
		if err != nil {
			fail(w, 400, errors.New("ip parameter required"))
			return
		}
		j(w, 200, e.Explain(r.Context(), ip, r.URL.Query().Get("ua")))
	})
	mux.HandleFunc("GET /export/blocklist.txt", func(w http.ResponseWriter, r *http.Request) {
		rs, err := e.Store.DB.QueryContext(r.Context(), `SELECT cidr, source, COALESCE(expires,'') FROM ip_rules
			WHERE action = 'deny' AND (expires IS NULL OR expires = '' OR expires > ?) ORDER BY source, cidr`,
			time.Now().UTC().Format(time.RFC3339))
		if err != nil {
			fail(w, 500, err)
			return
		}
		defer rs.Close()
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "# antibot blocklist generated %s\n", time.Now().UTC().Format(time.RFC3339))
		for rs.Next() {
			var c, src, exp string
			if err := rs.Scan(&c, &src, &exp); err != nil {
				return
			}
			fmt.Fprintf(w, "%s # %s %s\n", c, src, exp)
		}
	})
	mux.HandleFunc("POST /reload", func(w http.ResponseWriter, r *http.Request) {
		rules, err := e.Store.Reload(r.Context())
		if err == nil {
			err = e.Allow.Reload(r.Context())
		}
		if err != nil {
			fail(w, 400, err)
			return
		}
		e.Apply(rules)
		j(w, 200, map[string]any{"ok": true, "loaded": rules.Loaded})
	})

	if token == "" {
		return mux
	}
	want := []byte("Bearer " + token)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if subtle.ConstantTimeCompare([]byte(r.Header.Get("Authorization")), want) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func expiry(hours float64) any {
	if hours <= 0 {
		return nil
	}
	return time.Now().Add(time.Duration(hours * float64(time.Hour))).UTC().Format(time.RFC3339)
}

func (e *Engine) reloadNow(ctx context.Context) {
	if rules, err := e.Store.Reload(ctx); err == nil {
		e.Apply(rules)
	} else {
		e.Log.Error("reload", "err", err)
	}
}

// Explain runs the decision pipeline for an arbitrary IP and User-Agent
// without side effects on counters (admin /lookup). Traps and rate limits
// are skipped.
func (e *Engine) Explain(ctx context.Context, ip netip.Addr, uaStr string) map[string]any {
	out := map[string]any{"ip": ip.String(), "ua": ua.Parse(uaStr)}
	d := e.Data()
	if d == nil {
		return out
	}
	out["asn"] = d.ASN.Lookup(ip)
	out["country"] = d.Geo.Country(ip)
	out["ip_hits"] = d.IP.Lookup(ip)
	sc, why := iprep.CategoryScore(d.IP.Lookup(ip))
	out["ip_score"], out["ip_reasons"] = sc, why
	var bs []map[string]any
	for _, b := range d.Bots.Match(uaStr) {
		item := map[string]any{"bot": b}
		if (b.Action == bots.AllowVerified || b.Action == bots.Allow) && b.Verifiable() {
			item["verified"] = e.verifyBot(ctx, d, b, ip, d.ASN.Lookup(ip).ASN)
		}
		bs = append(bs, item)
	}
	out["bots"] = bs
	rules := e.Store.Rules()
	out["ip_allow"], out["ip_deny"] = rules.IPAllow.Contains(ip), rules.IPDeny.Contains(ip)
	return out
}
