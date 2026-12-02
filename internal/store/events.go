package store

import (
	"context"
	"strings"
	"sync/atomic"
	"time"
)

// Event is one logged decision.
type Event struct {
	TS      time.Time `json:"ts"`
	IP      string    `json:"ip"`
	Method  string    `json:"method"`
	Host    string    `json:"host"`
	Path    string    `json:"path"`
	Action  string    `json:"action"`
	Score   int       `json:"score"`
	Reasons []string  `json:"reasons"`
	JA4     string    `json:"ja4"`
	H2      string    `json:"h2"`
	UA      string    `json:"ua"`
	Observe bool      `json:"observe"`
	ASN     int       `json:"asn"`
	Org     string    `json:"org"`
	CC      string    `json:"cc"`
}

var dropped atomic.Int64

// LogEvent queues an event without blocking the request path.
func (s *Store) LogEvent(e Event) {
	select {
	case s.evq <- e:
	default:
		dropped.Add(1)
	}
}

// DroppedEvents is the number of events dropped because the queue was full.
func DroppedEvents() int64 { return dropped.Load() }

// RunEventWriter batches queued events into SQLite and prunes old ones.
func (s *Store) RunEventWriter(ctx context.Context, onErr func(error)) {
	flush := time.NewTicker(time.Second)
	prune := time.NewTicker(time.Hour)
	defer flush.Stop()
	defer prune.Stop()
	var batch []Event
	write := func() {
		if len(batch) == 0 {
			return
		}
		if err := s.insertEvents(context.Background(), batch); err != nil && onErr != nil {
			onErr(err)
		}
		batch = batch[:0]
	}
	for {
		select {
		case <-ctx.Done():
			for {
				select {
				case e := <-s.evq:
					batch = append(batch, e)
				default:
					write()
					return
				}
			}
		case e := <-s.evq:
			batch = append(batch, e)
			if len(batch) >= 500 {
				write()
			}
		case <-flush.C:
			write()
		case <-prune.C:
			if r := s.Rules(); r != nil && r.Settings.EventRetention > 0 {
				cut := time.Now().Add(-r.Settings.EventRetention).UTC().Format(time.RFC3339Nano)
				if _, err := s.DB.ExecContext(ctx, "DELETE FROM events WHERE ts < ?", cut); err != nil && onErr != nil {
					onErr(err)
				}
			}
		}
	}
}

func (s *Store) insertEvents(ctx context.Context, evs []Event) error {
	tx, err := s.DB.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	st, err := tx.PrepareContext(ctx, `INSERT INTO events
		(ts, ip, method, host, path, action, score, reasons, ja4, h2, ua, observe, asn, org, cc)
		VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
	if err != nil {
		return err
	}
	defer st.Close()
	for _, e := range evs {
		obs := 0
		if e.Observe {
			obs = 1
		}
		if _, err := st.ExecContext(ctx, e.TS.UTC().Format(time.RFC3339Nano), e.IP, e.Method, trunc(e.Host, 255),
			trunc(e.Path, 1024), e.Action, e.Score, strings.Join(e.Reasons, ","), e.JA4, e.H2, trunc(e.UA, 512), obs, e.ASN, trunc(e.Org, 255), e.CC); err != nil {
			return err
		}
	}
	return tx.Commit()
}

// RecentEvents returns the newest events, optionally filtered by action/IP.
func (s *Store) RecentEvents(ctx context.Context, action, ip string, limit int) ([]Event, error) {
	q := "SELECT ts, ip, method, host, path, action, score, reasons, ja4, h2, ua, observe, asn, org, cc FROM events WHERE 1=1"
	var args []any
	if action != "" {
		q += " AND action = ?"
		args = append(args, action)
	}
	if ip != "" {
		q += " AND ip = ?"
		args = append(args, ip)
	}
	q += " ORDER BY id DESC LIMIT ?"
	args = append(args, limit)
	rs, err := s.DB.QueryContext(ctx, q, args...)
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	var out []Event
	for rs.Next() {
		var e Event
		var ts, reasons string
		var obs int
		if err := rs.Scan(&ts, &e.IP, &e.Method, &e.Host, &e.Path, &e.Action, &e.Score, &reasons, &e.JA4, &e.H2, &e.UA, &obs, &e.ASN, &e.Org, &e.CC); err != nil {
			return nil, err
		}
		e.TS, _ = time.Parse(time.RFC3339Nano, ts)
		if reasons != "" {
			e.Reasons = strings.Split(reasons, ",")
		}
		e.Observe = obs == 1
		out = append(out, e)
	}
	return out, rs.Err()
}

// ActionCounts summarises events since t.
func (s *Store) ActionCounts(ctx context.Context, since time.Time) (map[string]int, error) {
	rs, err := s.DB.QueryContext(ctx, "SELECT action, COUNT(*) FROM events WHERE ts >= ? GROUP BY action",
		since.UTC().Format(time.RFC3339Nano))
	if err != nil {
		return nil, err
	}
	defer rs.Close()
	out := map[string]int{}
	for rs.Next() {
		var a string
		var n int
		if err := rs.Scan(&a, &n); err != nil {
			return nil, err
		}
		out[a] = n
	}
	return out, rs.Err()
}

func trunc(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
