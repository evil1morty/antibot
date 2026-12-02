package feeds

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"runtime/debug"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Runner refreshes due feeds and writes them to the database.
type Runner struct {
	DB    *sql.DB
	Fetch *Fetcher
	Log   *slog.Logger

	mu sync.Mutex // one update run at a time
}

// Status is a feed row with its bookkeeping, for listings.
type Status struct {
	Name         string `json:"name"`
	Kind         string `json:"kind"`
	Enabled      bool   `json:"enabled"`
	Category     string `json:"category"`
	Score        int    `json:"score"`
	Origin       string `json:"origin"`
	RefreshHours int    `json:"refresh_hours"`
	LastSuccess  string `json:"last_success"`
	LastCount    int    `json:"last_count"`
	LastError    string `json:"last_error"`
	URL          string `json:"url"`
}

// List returns every feed's status.
func (r *Runner) List(ctx context.Context) ([]Status, error) {
	rs, err := r.DB.QueryContext(ctx, `SELECT name, kind, enabled, category, score, origin, refresh_hours,
		COALESCE(last_success,''), last_count, last_error, url FROM feeds ORDER BY kind, name`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []Status
	for rs.Next() {
		var s Status
		if err := rs.Scan(&s.Name, &s.Kind, &s.Enabled, &s.Category, &s.Score, &s.Origin, &s.RefreshHours,
			&s.LastSuccess, &s.LastCount, &s.LastError, &s.URL); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, rs.Err()
}

func (r *Runner) load(ctx context.Context, names []string, force bool) ([]Feed, error) {
	rs, err := r.DB.QueryContext(ctx, `SELECT name, kind, format, url, category, param, origin, score, refresh_hours,
		enabled, COALESCE(last_success,''), etag, last_modified FROM feeds ORDER BY kind = 'bots' DESC, name`)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	now := time.Now()
	var out []Feed
	for rs.Next() {
		var f Feed
		if err := rs.Scan(&f.Name, &f.Kind, &f.Format, &f.URL, &f.Category, &f.Param, &f.Origin, &f.Score,
			&f.RefreshHours, &f.Enabled, &f.LastSuccess, &f.ETag, &f.LastModified); err != nil {
			return nil, err
		}
		if len(names) > 0 {
			if want[f.Name] {
				out = append(out, f)
			}
			continue
		}
		if !f.Enabled || f.Format == "child" {
			continue
		}
		if !force && f.LastSuccess != "" {
			if t, err := time.Parse(time.RFC3339, f.LastSuccess); err == nil &&
				now.Sub(t) < time.Duration(max(f.RefreshHours, 1))*time.Hour {
				continue
			}
		}
		out = append(out, f)
	}
	return out, rs.Err()
}

func (r *Runner) setting(ctx context.Context, key string) string {
	var v string
	_ = r.DB.QueryRowContext(ctx, "SELECT value FROM settings WHERE key = ?", key).Scan(&v)
	return v
}

// Update refreshes the named feeds (all due feeds when names is empty;
// force ignores refresh_hours). It returns how many feeds changed data.
func (r *Runner) Update(ctx context.Context, names []string, force bool) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	env := Env{Ctx: ctx, Fetch: r.Fetch}
	for _, s := range strings.Split(r.setting(ctx, "bot_verify_exclude"), ",") {
		if s = strings.TrimSpace(s); s != "" {
			env.VerifyExclude = append(env.VerifyExclude, s)
		}
	}
	changed := 0
	var errs []string
	done := map[string]bool{}
	// Two passes: bot catalogues can create new verification feeds.
	for pass := 0; pass < 2; pass++ {
		list, err := r.load(ctx, names, force)
		if err != nil {
			return changed, err
		}
		for _, f := range list {
			if done[f.Name] || ctx.Err() != nil {
				continue
			}
			done[f.Name] = true
			n, ch, err := r.one(ctx, env, f, force)
			if err != nil {
				errs = append(errs, f.Name+": "+err.Error())
				r.Log.Warn("feed failed", "feed", f.Name, "err", err)
				continue
			}
			if ch {
				changed++
				r.Log.Info("feed updated", "feed", f.Name, "records", n)
			}
		}
		if len(names) > 0 {
			break
		}
	}
	if len(names) == 0 && len(errs) == 0 {
		// Full, clean run: drop data of feeds that were deleted from the
		// feeds table, so retired sources don't linger.
		n, err := r.PruneOrphans(ctx)
		if err != nil {
			return changed, err
		}
		if n > 0 {
			r.Log.Info("pruned data of removed feeds", "rows", n)
			changed++
		}
	}
	debug.FreeOSMemory() // large downloads/parses are garbage now
	if changed > 0 {
		if _, err := r.DB.ExecContext(ctx, "UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'data_version'"); err != nil {
			return changed, err
		}
	}
	if len(errs) > 0 {
		return changed, errors.New(strings.Join(errs, "; "))
	}
	return changed, ctx.Err()
}

func (r *Runner) one(ctx context.Context, env Env, f Feed, force bool) (int, bool, error) {
	now := time.Now().UTC().Format(time.RFC3339)
	_, _ = r.DB.ExecContext(ctx, "UPDATE feeds SET last_attempt = ? WHERE name = ?", now, f.Name)
	fail := func(err error) (int, bool, error) {
		_, _ = r.DB.ExecContext(ctx, "UPDATE feeds SET last_error = ? WHERE name = ?", err.Error(), f.Name)
		return 0, false, err
	}
	etag, lm := f.ETag, f.LastModified
	if force {
		etag, lm = "", ""
	}
	hk, hv := "", ""
	if p, ok := strings.CutPrefix(f.Param, "header:"); ok {
		name, src, _ := strings.Cut(p, "=")
		if v, ok := strings.CutPrefix(src, "env:"); ok {
			src = os.Getenv(v)
		}
		hk, hv = name, src
		if hv == "" {
			return fail(fmt.Errorf("feed param %q: value is empty", f.Param))
		}
	}
	got, err := r.Fetch.GetWithHeader(ctx, f.URL, etag, lm, hk, hv)
	if err != nil {
		return fail(err)
	}
	if got.NotModified {
		_, err := r.DB.ExecContext(ctx, "UPDATE feeds SET last_success = ?, last_error = '' WHERE name = ?", now, f.Name)
		return 0, false, err
	}
	res, err := Parse(env, f, got.Body)
	if err != nil {
		return fail(fmt.Errorf("parse: %w", err))
	}
	if res.Count() == 0 {
		if f.Origin != "seed" && f.Origin != "manual" {
			// Auto-discovered source that isn't a list we can read.
			_, _ = r.DB.ExecContext(ctx, "UPDATE feeds SET enabled = 0 WHERE name = ?", f.Name)
			return fail(errors.New("no records parsed; auto-discovered feed disabled"))
		}
		return fail(errors.New("no records parsed; keeping previous data"))
	}
	var prev int
	_ = r.DB.QueryRowContext(ctx, "SELECT last_count FROM feeds WHERE name = ?", f.Name).Scan(&prev)
	if !force && prev >= 1000 && res.Count() < prev/10 {
		// A truncated download or a broken mirror must not wipe good data.
		return fail(fmt.Errorf("only %d records (previously %d); keeping previous data, run with -force to accept", res.Count(), prev))
	}
	n, err := r.write(ctx, f, res)
	if err != nil {
		return fail(fmt.Errorf("write: %w", err))
	}
	_, err = r.DB.ExecContext(ctx, `UPDATE feeds SET last_success = ?, last_error = '', last_count = ?,
		etag = ?, last_modified = ? WHERE name = ?`, now, n, got.ETag, got.LastModified, f.Name)
	return n, true, err
}

// DataVersion reads the counter bumped after every data change.
func DataVersion(ctx context.Context, db *sql.DB) (int64, error) {
	var v string
	if err := db.QueryRowContext(ctx, "SELECT value FROM meta WHERE key = 'data_version'").Scan(&v); err != nil {
		return 0, err
	}
	return strconv.ParseInt(v, 10, 64)
}

// BumpDataVersion marks data as changed (e.g. after manual edits).
func BumpDataVersion(ctx context.Context, db *sql.DB) error {
	_, err := db.ExecContext(ctx, "UPDATE meta SET value = CAST(value AS INTEGER) + 1 WHERE key = 'data_version'")
	return err
}

// Run updates due feeds every interval while enabled() is true.
func (r *Runner) Run(ctx context.Context, every time.Duration, enabled func() bool) {
	tick := func() {
		if enabled != nil && !enabled() {
			return
		}
		if _, err := r.Update(ctx, nil, false); err != nil && ctx.Err() == nil {
			r.Log.Warn("feed update finished with errors", "err", err)
		}
	}
	tick()
	t := time.NewTicker(every)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			tick()
		}
	}
}
