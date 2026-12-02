package engine

import (
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/evil1morty/antibot/internal/store"
)

func TestAlertsFireOncePerHour(t *testing.T) {
	ctx := context.Background()
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "a.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	st.SetSetting(ctx, "alert_webhook", "https://hooks.example/x")
	st.SetSetting(ctx, "alert_fail_min", "5")
	st.Reload(ctx)
	e := &Engine{Store: st, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	sent := make(chan string, 4)
	a := alerter{post: func(url string, body []byte) {
		var m map[string]string
		json.Unmarshal(body, &m)
		sent <- m["text"] + "|" + m["content"]
	}}
	now := time.Now()
	a.tick(e, now)
	for i := 0; i < 6; i++ {
		e.count(Fail)
	}
	e.count(Pass)
	a.tick(e, now.Add(time.Minute))
	select {
	case msg := <-sent:
		if !strings.Contains(msg, "6 browser checks failed and 1 passed") || !strings.Contains(msg, "|antibot") {
			t.Fatalf("alert text: %q", msg)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no alert")
	}
	for i := 0; i < 6; i++ {
		e.count(Fail)
	}
	a.tick(e, now.Add(2*time.Minute))
	select {
	case <-sent:
		t.Fatal("second alert within the hour")
	case <-time.After(200 * time.Millisecond):
	}
}

func TestEscalate(t *testing.T) {
	h := time.Hour
	for _, c := range []struct {
		ttl       time.Duration
		prior, f  int
		max, want time.Duration
	}{
		{h, 0, 3, 168 * h, h},
		{h, 1, 3, 168 * h, 3 * h},
		{h, 3, 3, 168 * h, 27 * h},
		{h, 9, 3, 168 * h, 168 * h},
		{h, 5, 1, 168 * h, h},
		{300 * h, 2, 3, 168 * h, 300 * h},
	} {
		if got := escalate(c.ttl, c.prior, c.f, c.max); got != c.want {
			t.Errorf("escalate(%v, %d, %d, %v) = %v, want %v", c.ttl, c.prior, c.f, c.max, got, c.want)
		}
	}
}
