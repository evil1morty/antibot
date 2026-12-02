package engine

import (
	_ "embed"
	"fmt"
	"html/template"
	"net/http"
	"strconv"
	"time"

	"github.com/evil1morty/antibot/internal/store"
)

//go:embed dashboard.html
var dashboardHTML string

var dashboardTmpl = template.Must(template.New("d").Parse(dashboardHTML))

type series struct{ Key, Label, Var, Class string }

var chartSeries = []series{
	{Challenge, "Checked", "--s1", "c1"},
	{Pass, "Passed", "--s2", "c2"},
	{Fail, "Failed check", "--s3", "c3"},
	{Deny, "Blocked", "--s4", "c4"},
}

type tile struct {
	N     string
	Label string
}

type tableRow struct {
	store.Tally
	Pct int
}

type table struct {
	Title string
	Rows  []tableRow
}

type seg struct{ D, Var string }

type bar struct {
	SlotX, SlotW float64
	Title        string
	Segs         []seg
}

type tick struct {
	Y, TextY float64
	Label    string
}

type xLabel struct {
	X     float64
	Label string
}

type chart struct {
	W, H, Left, Base, LabelX, LabelY float64
	Bars                             []bar
	Ticks                            []tick
	XLabels                          []xLabel
}

func (e *Engine) serveDashboard(w http.ResponseWriter, r *http.Request) {
	hours := 24
	if h, _ := strconv.Atoi(r.URL.Query().Get("hours")); h == 168 {
		hours = h
	}
	o, err := e.Store.Overview(r.Context(), time.Now().Add(-time.Duration(hours-1)*time.Hour), 10)
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	var bans int
	_ = e.Store.DB.QueryRowContext(r.Context(), `SELECT COUNT(*) FROM ip_rules WHERE action = 'deny' AND source <> 'manual'
		AND (expires IS NULL OR expires = '' OR expires > ?)`, time.Now().UTC().Format(time.RFC3339)).Scan(&bans)

	a := o.Actions
	tiles := []tile{
		{num(a[Challenge]), "checks shown"},
		{num(a[Pass]), "checks passed"},
		{num(a[Fail]), "checks failed"},
		{num(a[Deny] + a[RateLimit]), "blocked or rate-limited"},
		{num(a["revoke"]), "clearances revoked"},
		{num(max(bans, e.PenaltyCount())), "clients banned now"},
	}
	tables := []table{
		{"Top reasons", rows(o.Reasons)},
		{"Top clients", rows(o.IPs)},
		{"Top networks", rows(o.ASNs)},
		{"Top paths", rows(o.Paths)},
		{"Top countries", rows(o.Countries)},
		{"Top TLS fingerprints (JA4)", rows(o.JA4s)},
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	err = dashboardTmpl.Execute(w, map[string]any{
		"Observe": e.Store.Rules().Settings.Observe, "Hours": hours, "Now": time.Now().UTC().Format("15:04"),
		"Tiles": tiles, "Series": chartSeries, "Chart": buildChart(o.Hours, hours > 24), "Tables": tables, "Recent": o.Recent,
	})
	if err != nil {
		e.Log.Error("render dashboard", "err", err)
	}
}

func num(n int) string {
	switch {
	case n >= 1_000_000:
		return fmt.Sprintf("%.1fM", float64(n)/1e6)
	case n >= 10_000:
		return fmt.Sprintf("%.1fK", float64(n)/1e3)
	}
	return strconv.Itoa(n)
}

func rows(ts []store.Tally) []tableRow {
	out := make([]tableRow, len(ts))
	for i, t := range ts {
		out[i] = tableRow{t, t.N * 100 / max(ts[0].N, 1)}
	}
	return out
}

func buildChart(hours []store.Hour, week bool) chart {
	c := chart{W: 960, H: 220, Left: 40, Base: 196, LabelX: 32, LabelY: 214}
	peak := 1
	for _, h := range hours {
		t := 0
		for _, s := range chartSeries {
			t += h.N[s.Key]
		}
		peak = max(peak, t)
	}
	step := niceStep(peak)
	top := ((peak + step - 1) / step) * step
	scale := (c.Base - 8) / float64(top)
	for v := 0; v <= top; v += step {
		y := c.Base - float64(v)*scale
		c.Ticks = append(c.Ticks, tick{Y: y, TextY: y + 4, Label: num(v)})
	}
	slot := (c.W - c.Left) / float64(max(len(hours), 1))
	bw := max(slot*0.62, 2)
	for i, h := range hours {
		x := c.Left + float64(i)*slot
		b := bar{SlotX: x, SlotW: slot, Title: h.Start.UTC().Format("Jan 02 15:00")}
		y := c.Base
		var drawn []int
		for j, s := range chartSeries {
			if n := h.N[s.Key]; n > 0 {
				b.Title += fmt.Sprintf("\n%s: %d", s.Label, n)
				drawn = append(drawn, j)
			}
		}
		for k, j := range drawn {
			s := chartSeries[j]
			hgt := float64(h.N[s.Key]) * scale
			gap := 0.0
			if k > 0 {
				gap = 2
			}
			bx := x + (slot-bw)/2
			b.Segs = append(b.Segs, seg{D: segPath(bx, y-gap-hgt, bw, max(hgt, 1), k == len(drawn)-1), Var: s.Var})
			y -= hgt + gap
		}
		c.Bars = append(c.Bars, b)
		every := 3
		if week {
			every = 24
		}
		if h.Start.UTC().Hour()%every == 0 {
			lbl := h.Start.UTC().Format("15:04")
			if week {
				lbl = h.Start.UTC().Format("Jan 02")
			}
			c.XLabels = append(c.XLabels, xLabel{X: x + slot/2, Label: lbl})
		}
	}
	return c
}

func niceStep(peak int) int {
	for _, s := range []int{1, 2, 5, 10, 20, 25, 50, 100, 200, 250, 500, 1000, 2000, 2500, 5000, 10000, 20000, 50000, 100000} {
		if peak/s <= 4 {
			return s
		}
	}
	return peak / 4
}

func segPath(x, y, w, h float64, roundTop bool) string {
	r := min(4, w/2, h)
	if !roundTop || r < 0.5 {
		return fmt.Sprintf("M%.1f %.1fh%.1fv%.1fh%.1fz", x, y, w, h, -w)
	}
	return fmt.Sprintf("M%.1f %.1fV%.1fQ%.1f %.1f %.1f %.1fH%.1fQ%.1f %.1f %.1f %.1fV%.1fZ",
		x, y+h, y+r, x, y, x+r, y, x+w-r, x+w, y, x+w, y+r, y+h)
}
