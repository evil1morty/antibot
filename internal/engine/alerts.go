package engine

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"time"
)

const alertWindow = 10

type alerter struct {
	snaps []map[string]int64
	last  map[string]time.Time
	post  func(url string, body []byte)
}

func (e *Engine) RunAlerts(ctx context.Context) {
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	a := alerter{post: e.postAlert}
	for {
		select {
		case <-ctx.Done():
			return
		case now := <-t.C:
			a.tick(e, now)
		}
	}
}

func (a *alerter) tick(e *Engine, now time.Time) {
	s := e.Store.Rules().Settings
	cur := e.Counts()
	a.snaps = append(a.snaps, cur)
	if len(a.snaps) > alertWindow+1 {
		a.snaps = a.snaps[1:]
	}
	if s.AlertWebhook == "" || len(a.snaps) < 2 {
		return
	}
	old := a.snaps[0]
	delta := func(k string) int { return int(cur[k] - old[k]) }
	site := s.SiteName
	if fails, passes := delta(Fail), delta(Pass); s.AlertFailMin > 0 && fails >= s.AlertFailMin && fails > passes {
		a.send(s.AlertWebhook, "fails", now, fmt.Sprintf("antibot on %s: %d browser checks failed and %d passed in the last %d minutes. "+
			"If these are real visitors, a browser update may be tripping a check: see the top reasons on the dashboard.", site, fails, passes, alertWindow))
	}
	if bans := delta("ban"); s.AlertBanMin > 0 && bans >= s.AlertBanMin {
		a.send(s.AlertWebhook, "bans", now, fmt.Sprintf("antibot on %s: %d clients banned in the last %d minutes.", site, bans, alertWindow))
	}
}

func (a *alerter) send(url, kind string, now time.Time, msg string) {
	if a.last == nil {
		a.last = map[string]time.Time{}
	}
	if now.Sub(a.last[kind]) < time.Hour {
		return
	}
	a.last[kind] = now
	// "text" for Slack and Mattermost, "content" for Discord.
	body, _ := json.Marshal(map[string]string{"text": msg, "content": msg})
	go a.post(url, body)
}

func (e *Engine) postAlert(url string, body []byte) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		e.Log.Error("alert webhook", "err", err)
		return
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.Log.Error("alert webhook", "err", err)
		return
	}
	resp.Body.Close()
	if resp.StatusCode >= 300 {
		e.Log.Error("alert webhook", "status", resp.StatusCode)
	}
}
