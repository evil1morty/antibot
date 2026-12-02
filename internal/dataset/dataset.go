// Package dataset loads every large in-memory index from SQLite as one
// immutable bundle, so the engine can swap it atomically after feeds change.
package dataset

import (
	"context"
	"database/sql"
	"time"

	"github.com/evil1morty/antibot/internal/asn"
	"github.com/evil1morty/antibot/internal/bots"
	"github.com/evil1morty/antibot/internal/feeds"
	"github.com/evil1morty/antibot/internal/geo"
	"github.com/evil1morty/antibot/internal/iprep"
	"github.com/evil1morty/antibot/internal/knownfp"
	"github.com/evil1morty/antibot/internal/tcpfp"
)

// Data is the bundle.
type Data struct {
	IP      *iprep.Index
	ASN     *asn.Index
	Bots    *bots.Matcher
	Known   *knownfp.Index
	TCP     *tcpfp.Index
	Geo     *geo.Index
	Version int64
	Loaded  time.Time
	Took    time.Duration
}

// Load builds all indexes.
func Load(ctx context.Context, db *sql.DB, botCache int) (*Data, error) {
	start := time.Now()
	v, err := feeds.DataVersion(ctx, db)
	if err != nil {
		return nil, err
	}
	d := &Data{Version: v}
	if d.IP, err = iprep.Load(ctx, db); err != nil {
		return nil, err
	}
	if d.ASN, err = asn.Load(ctx, db); err != nil {
		return nil, err
	}
	if d.Bots, err = bots.Load(ctx, db, botCache); err != nil {
		return nil, err
	}
	if d.Known, err = knownfp.Load(ctx, db); err != nil {
		return nil, err
	}
	if d.TCP, err = tcpfp.Load(ctx, db); err != nil {
		return nil, err
	}
	if d.Geo, err = geo.Load(ctx, db); err != nil {
		return nil, err
	}
	d.Loaded, d.Took = time.Now(), time.Since(start)
	return d, nil
}

// Summary is a small description for logs and /stats.
func (d *Data) Summary() map[string]any {
	if d == nil {
		return nil
	}
	return map[string]any{
		"version":            d.Version,
		"ip_ranges":          d.IP.Total(),
		"ip_feeds":           len(d.IP.Sizes()),
		"asn_ranges":         d.ASN.Len(),
		"bots":               d.Bots.Stats,
		"known_fingerprints": d.Known.Len(),
		"tcp_signatures":     d.TCP.Len(),
		"country_ranges":     d.Geo.Len(),
		"loaded":             d.Loaded,
		"load_ms":            d.Took.Milliseconds(),
	}
}
