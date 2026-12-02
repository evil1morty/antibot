package main

import (
	"context"
	"errors"
	"log/slog"
	"net/http"
	"os"
	"runtime/debug"
	"sync/atomic"
	"time"

	"github.com/evil1morty/antibot/internal/allowlist"
	"github.com/evil1morty/antibot/internal/dataset"
	"github.com/evil1morty/antibot/internal/engine"
	"github.com/evil1morty/antibot/internal/feeds"
	"github.com/evil1morty/antibot/internal/store"
)

func serve(log *slog.Logger, name string, fn func() error) {
	if err := fn(); err != nil && !errors.Is(err, http.ErrServerClosed) {
		log.Error("server stopped", "server", name, "err", err)
		os.Exit(1)
	}
}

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
			if _, err := st.PruneStrikes(ctx, time.Now().Add(-st.Rules().Settings.StrikeMemory)); err != nil {
				log.Error("prune strikes", "err", err)
			}
			if n, err := st.PruneIPRules(ctx); err != nil {
				log.Error("prune ip_rules", "err", err)
			} else if n > 0 {
				log.Info("expired ip rules pruned", "count", n)
			}
		}
	}
}

func modeName(r *store.Rules) string {
	if r.Settings.Observe {
		return "observe"
	}
	return "enforce"
}
