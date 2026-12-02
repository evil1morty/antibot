package feeds

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/evil1morty/antibot/internal/ipset"
)

func (r *Runner) write(ctx context.Context, f Feed, res Result) (int, error) {
	tx, err := r.DB.BeginTx(ctx, nil)
	if err != nil {
		return 0, err
	}
	defer tx.Rollback()
	n := 0
	switch f.Kind {
	case "ip", "bot_ip":
		var b ipset.Builder
		for _, x := range res.Ranges {
			b.Add(x)
		}
		set := b.Build()
		if _, err := tx.ExecContext(ctx, "DELETE FROM ip_ranges WHERE feed = ?", f.Name); err != nil {
			return 0, err
		}
		st, err := tx.PrepareContext(ctx, "INSERT INTO ip_ranges (feed, lo, hi) VALUES (?,?,?)")
		if err != nil {
			return 0, err
		}
		defer st.Close()
		for _, x := range set.Ranges() {
			if _, err := st.ExecContext(ctx, f.Name, x.Lo.Bytes(), x.Hi.Bytes()); err != nil {
				return 0, err
			}
		}
		n = set.Len()
	case "asn_db":
		if _, err := tx.ExecContext(ctx, "DELETE FROM asn_ranges WHERE feed = ?", f.Name); err != nil {
			return 0, err
		}
		st, err := tx.PrepareContext(ctx, "INSERT INTO asn_ranges (feed, lo, hi, asn, cc, org) VALUES (?,?,?,?,?,?)")
		if err != nil {
			return 0, err
		}
		defer st.Close()
		for _, x := range res.ASNRanges {
			if _, err := st.ExecContext(ctx, f.Name, x.R.Lo.Bytes(), x.R.Hi.Bytes(), x.ASN, x.CC, x.Org); err != nil {
				return 0, err
			}
		}
		n = len(res.ASNRanges)
	case "asn_list":
		if _, err := tx.ExecContext(ctx, "DELETE FROM asn_scores WHERE feed = ?", f.Name); err != nil {
			return 0, err
		}
		for _, x := range res.ASNs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO asn_scores (asn, feed, category, score, note) VALUES (?,?,?,?,?)
				ON CONFLICT DO NOTHING`, x.ASN, f.Name, f.Category, f.Score, x.Note); err != nil {
				return 0, err
			}
		}
		n = len(res.ASNs)
	case "bots":
		if err := writeBots(ctx, tx, f, res); err != nil {
			return 0, err
		}
		if err := writeChildren(ctx, tx, f, res.ChildRanges); err != nil {
			return 0, err
		}
		n = len(res.Bots)
	case "fingerprints":
		if _, err := tx.ExecContext(ctx, "DELETE FROM known_fingerprints WHERE feed = ?", f.Name); err != nil {
			return 0, err
		}
		for _, x := range res.Fingerprints {
			if _, err := tx.ExecContext(ctx, `INSERT INTO known_fingerprints
				(ja4, ja4_stable, ja3, ja4t, h2, client, family, kind, user_agent, feed, note, header_order) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)`,
				x.JA4, x.JA4Stable, x.JA3, x.JA4T, x.H2, x.Client, x.Family, x.Kind, x.UserAgent, f.Name, x.Note, x.HeaderOrder); err != nil {
				return 0, err
			}
			if x.Allow && x.JA4Stable != "" && x.Family != "" {
				if _, err := tx.ExecContext(ctx, `INSERT INTO allowlist (ja4, h2, family, label, source, added)
					VALUES (?,?,?,?, 'recorded', ?) ON CONFLICT DO NOTHING`,
					x.JA4Stable, x.H2, x.Family, x.Client, time.Now().UTC().Format(time.RFC3339)); err != nil {
					return 0, err
				}
			}
			if x.UserAgent != "" && x.Kind == "browser" {
				if _, err := tx.ExecContext(ctx, `INSERT INTO ua_canaries (ua, note) VALUES (?, ?) ON CONFLICT DO NOTHING`,
					x.UserAgent, "from "+f.Name); err != nil {
					return 0, err
				}
			}
		}
		n = len(res.Fingerprints)
	case "geo":
		if _, err := tx.ExecContext(ctx, "DELETE FROM country_ranges WHERE feed = ?", f.Name); err != nil {
			return 0, err
		}
		st, err := tx.PrepareContext(ctx, "INSERT INTO country_ranges (feed, lo, hi, cc) VALUES (?,?,?,?)")
		if err != nil {
			return 0, err
		}
		defer st.Close()
		for _, g := range res.Geo {
			if _, err := st.ExecContext(ctx, f.Name, g.R.Lo.Bytes(), g.R.Hi.Bytes(), g.CC); err != nil {
				return 0, err
			}
		}
		n = len(res.Geo)
	case "tz":
		if _, err := tx.ExecContext(ctx, "DELETE FROM tz_countries WHERE feed = ?", f.Name); err != nil {
			return 0, err
		}
		for _, z := range res.TZ {
			if _, err := tx.ExecContext(ctx, "INSERT INTO tz_countries (feed, tz, cc) VALUES (?,?,?)", f.Name, z.TZ, z.CC); err != nil {
				return 0, err
			}
		}
		n = len(res.TZ)
	case "traps":
		if _, err := tx.ExecContext(ctx, "DELETE FROM trap_paths WHERE feed = ?", f.Name); err != nil {
			return 0, err
		}
		for _, t := range res.Traps {
			if _, err := tx.ExecContext(ctx, `INSERT INTO trap_paths (prefix, match, feed, note) VALUES (?,?,?,?)
				ON CONFLICT DO NOTHING`, t.Pattern, t.Match, f.Name, ""); err != nil {
				return 0, err
			}
		}
		n = len(res.Traps)
	case "tcp":
		if _, err := tx.ExecContext(ctx, "DELETE FROM tcp_signatures WHERE feed = ?", f.Name); err != nil {
			return 0, err
		}
		for _, x := range res.TCPSigs {
			if _, err := tx.ExecContext(ctx, `INSERT INTO tcp_signatures (feed, engine, sig, label, os, tool, specific)
				VALUES (?,?,?,?,?,?,?)`, f.Name, x.Engine, x.Sig, x.Label, x.OS, x.Tool, x.Specific); err != nil {
				return 0, err
			}
		}
		n = len(res.TCPSigs)
	default:
		return 0, fmt.Errorf("unknown kind %q", f.Kind)
	}
	return n, tx.Commit()
}

func writeBots(ctx context.Context, tx *sql.Tx, f Feed, res Result) error {
	if _, err := tx.ExecContext(ctx, "DELETE FROM bots WHERE feed = ?", f.Name); err != nil {
		return err
	}
	ins, err := tx.PrepareContext(ctx, `INSERT INTO bots (feed, ext_id, name, categories, verify_feeds, verify_dns, url)
		VALUES (?,?,?,?,?,?,?) ON CONFLICT (feed, ext_id) DO NOTHING RETURNING id`)
	if err != nil {
		return err
	}
	defer ins.Close()
	pat, err := tx.PrepareContext(ctx, "INSERT INTO bot_patterns (bot_id, pattern, negate) VALUES (?,?,?)")
	if err != nil {
		return err
	}
	defer pat.Close()
	for _, b := range res.Bots {
		var id int64
		err := ins.QueryRowContext(ctx, f.Name, b.ExtID, b.Name, strings.Join(dedupe(b.Categories), ","),
			strings.Join(dedupe(b.VerifyFeeds), ","), strings.Join(dedupe(b.VerifyDNS), ","), b.URL).Scan(&id)
		if errors.Is(err, sql.ErrNoRows) {
			continue // duplicate ext_id in the source
		}
		if err != nil {
			return err
		}
		for _, p := range b.Patterns {
			if _, err := pat.ExecContext(ctx, id, p, 0); err != nil {
				return err
			}
		}
		for _, p := range b.Negate {
			if _, err := pat.ExecContext(ctx, id, p, 1); err != nil {
				return err
			}
		}
	}
	// Verification feeds discovered in the catalogue (arcjet).
	keep := map[string]bool{}
	for _, nf := range res.BotFeeds {
		keep[nf.Name] = true
		if _, err := tx.ExecContext(ctx, `INSERT INTO feeds (name, kind, format, url, refresh_hours, origin, note)
			VALUES (?,?,?,?,?,?,?) ON CONFLICT (name) DO UPDATE SET url = excluded.url WHERE feeds.origin = excluded.origin`,
			nf.Name, nf.Kind, nf.Format, nf.URL, nf.RefreshHours, f.Name, "verification source"); err != nil {
			return err
		}
	}
	rs, err := tx.QueryContext(ctx, "SELECT name FROM feeds WHERE origin = ?", f.Name)
	if err != nil {
		return err
	}
	var stale []string
	for rs.Next() {
		var n string
		if err := rs.Scan(&n); err != nil {
			rs.Close()
			return err
		}
		if !keep[n] {
			stale = append(stale, n)
		}
	}
	rs.Close()
	for _, n := range stale {
		if _, err := tx.ExecContext(ctx, "UPDATE feeds SET enabled = 0 WHERE name = ?", n); err != nil {
			return err
		}
	}
	return nil
}

func dedupe(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if s = strings.TrimSpace(s); s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// writeChildren stores inline verification lists as child bot_ip feeds
// (format "child": filled by their parent, never fetched).
func writeChildren(ctx context.Context, tx *sql.Tx, parent Feed, children map[string][]ipset.Range) error {
	keep := map[string]bool{}
	for name, ranges := range children {
		keep[name] = true
		if _, err := tx.ExecContext(ctx, `INSERT INTO feeds (name, kind, format, url, refresh_hours, origin, note)
			VALUES (?, 'bot_ip', 'child', ?, ?, ?, 'verification list carried by parent feed')
			ON CONFLICT (name) DO UPDATE SET enabled = 1 WHERE feeds.origin = excluded.origin`,
			name, parent.URL, parent.RefreshHours, parent.Name); err != nil {
			return err
		}
		var b ipset.Builder
		for _, r := range ranges {
			b.Add(r)
		}
		set := b.Build()
		if _, err := tx.ExecContext(ctx, "DELETE FROM ip_ranges WHERE feed = ?", name); err != nil {
			return err
		}
		for _, r := range set.Ranges() {
			if _, err := tx.ExecContext(ctx, "INSERT INTO ip_ranges (feed, lo, hi) VALUES (?,?,?)", name, r.Lo.Bytes(), r.Hi.Bytes()); err != nil {
				return err
			}
		}
		if _, err := tx.ExecContext(ctx, "UPDATE feeds SET last_success = ?, last_count = ? WHERE name = ?",
			time.Now().UTC().Format(time.RFC3339), set.Len(), name); err != nil {
			return err
		}
	}
	if children == nil {
		return nil
	}
	rs, err := tx.QueryContext(ctx, "SELECT name FROM feeds WHERE origin = ? AND format = 'child'", parent.Name)
	if err != nil {
		return err
	}
	var stale []string
	for rs.Next() {
		var n string
		if rs.Scan(&n) == nil && !keep[n] {
			stale = append(stale, n)
		}
	}
	rs.Close()
	for _, n := range stale {
		if _, err := tx.ExecContext(ctx, "UPDATE feeds SET enabled = 0 WHERE name = ?", n); err != nil {
			return err
		}
	}
	return nil
}

// PruneOrphans deletes rows whose feed no longer exists in the feeds table
// (manual rows are kept). It returns the number of rows removed.
func (r *Runner) PruneOrphans(ctx context.Context) (int64, error) {
	var total int64
	for _, q := range []string{
		"DELETE FROM ip_ranges WHERE feed NOT IN (SELECT name FROM feeds)",
		"DELETE FROM asn_ranges WHERE feed NOT IN (SELECT name FROM feeds)",
		"DELETE FROM asn_scores WHERE feed <> 'manual' AND feed NOT IN (SELECT name FROM feeds)",
		"DELETE FROM bots WHERE feed <> 'manual' AND feed NOT IN (SELECT name FROM feeds)",
		"DELETE FROM known_fingerprints WHERE feed NOT IN (SELECT name FROM feeds)",
		"DELETE FROM tcp_signatures WHERE feed NOT IN (SELECT name FROM feeds)",
		"DELETE FROM country_ranges WHERE feed NOT IN (SELECT name FROM feeds)",
		"DELETE FROM tz_countries WHERE feed NOT IN (SELECT name FROM feeds)",
		"DELETE FROM trap_paths WHERE feed <> 'manual' AND feed NOT IN (SELECT name FROM feeds)",
	} {
		res, err := r.DB.ExecContext(ctx, q)
		if err != nil {
			return total, err
		}
		n, _ := res.RowsAffected()
		total += n
	}
	return total, nil
}
