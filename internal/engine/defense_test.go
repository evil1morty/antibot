package engine_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/evil1morty/antibot/internal/challenge"
	"github.com/evil1morty/antibot/internal/store"
)

func waitFor(t *testing.T, what string, ok func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !ok() {
		if time.Now().After(deadline) {
			t.Fatal(what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func (h *harness) admin(method, path, body string, hdr ...string) (int, string) {
	r := httptest.NewRequest(method, "http://127.0.0.1:9090"+path, strings.NewReader(body))
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	w := httptest.NewRecorder()
	h.eng.AdminHandler("").ServeHTTP(w, r)
	return w.Code, w.Body.String()
}

func TestNeverSolvingScannerBanned(t *testing.T) {
	h := newHarness(t)
	h.st.SetSetting(context.Background(), "probe_max", "5")
	h.st.Reload(context.Background())
	c := h.client(true)
	for i := 0; i < 4; i++ {
		do(t, c, browserReq("GET", h.url+fmt.Sprint("/scan", i), ""))
	}
	if h.eng.PenaltyCount() != 0 {
		t.Fatal("banned before the bucket overflowed")
	}
	// The check page fetched next is the fifth path.
	// Attempting the check empties the bucket: a real browser always does.
	h.verify(c, h.getChallenge(c), cleanSignals())
	c = h.client(true)
	for i := 0; i < 5; i++ {
		do(t, c, browserReq("GET", h.url+fmt.Sprint("/again", i), ""))
	}
	if h.eng.PenaltyCount() != 0 {
		t.Fatal("verify attempt did not reset the probe bucket")
	}
	do(t, c, browserReq("GET", h.url+"/again5", ""))
	do(t, c, browserReq("GET", h.url+"/again6", ""))
	if h.eng.PenaltyCount() != 1 {
		t.Fatal("client that never solves the check was not banned")
	}
}

func TestPenaltyBanPersistedAndEscalates(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.st.SetSetting(ctx, "max_failures", "2")
	h.st.Reload(ctx)
	h.eng.Apply(h.st.Rules())
	fail := func() {
		c := h.client(true)
		sig := cleanSignals()
		sig.Webdriver = true
		for i := 0; i < 2; i++ {
			h.verify(c, h.getChallenge(c), sig)
		}
	}
	expires := func() time.Time {
		var e string
		h.st.DB.QueryRow("SELECT COALESCE(expires,'') FROM ip_rules WHERE cidr = '127.0.0.1' AND source = 'penalty'").Scan(&e)
		ts, _ := time.Parse(time.RFC3339, e)
		return ts
	}
	fail()
	waitFor(t, "penalty ban not persisted", func() bool { return !expires().IsZero() })
	first := time.Until(expires())

	code, out := h.admin("POST", "/bans/clear", `{"source":"penalty"}`)
	if code != 200 || !strings.Contains(out, `"lifted": 1`) || h.eng.PenaltyCount() != 0 {
		t.Fatalf("bulk unban: %d %s (box %d)", code, out, h.eng.PenaltyCount())
	}
	h.st.DB.Exec("DELETE FROM ip_rules")

	// Lifting a ban forgives the strike; a fresh offence starts at strike 1.
	fail()
	waitFor(t, "second ban not persisted", func() bool { return !expires().IsZero() })
	if d := time.Until(expires()); d > first+time.Minute {
		t.Fatalf("strike survived an unban: %v vs %v", d, first)
	}
}

func TestEscalationFromStoredStrikes(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.st.SaveStrike(ctx, "127.0.0.1", 1, time.Now().Add(-time.Hour))
	if err := h.eng.LoadStrikes(ctx); err != nil {
		t.Fatal(err)
	}
	do(t, h.client(true), browserReq("GET", h.url+"/.env", ""))
	var note, exp string
	waitFor(t, "trap ban not persisted", func() bool {
		return h.st.DB.QueryRow("SELECT note, expires FROM ip_rules WHERE cidr = '127.0.0.1'").Scan(&note, &exp) == nil
	})
	ts, _ := time.Parse(time.RFC3339, exp)
	// trap_ban_hours is 168, already the cap: a repeat must not shorten it.
	if !strings.Contains(note, "strike 2") || time.Until(ts) < 167*time.Hour {
		t.Fatalf("note %q expires in %v", note, time.Until(ts))
	}
}

var refRe = regexp.MustCompile(`<code>([0-9a-f]{12})</code>`)

func TestBlockPageReferenceAndAllow(t *testing.T) {
	h := newHarness(t)
	h.st.SetSetting(context.Background(), "deny_contact", "owner@example.com")
	h.st.Reload(context.Background())
	c := h.client(true)
	r := browserReq("GET", h.url+"/", "")
	r.Header.Set("User-Agent", "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)")
	resp, body := do(t, c, r)
	m := refRe.FindStringSubmatch(body)
	if resp.StatusCode != 403 || m == nil || !strings.Contains(body, `href="mailto:owner@example.com"`) {
		t.Fatalf("block page: %d %q", resp.StatusCode, body)
	}
	ref := m[1]

	r, _ = http.NewRequest("GET", h.url+"/api", nil)
	r.Header.Set("User-Agent", "curl/8.5.0")
	if _, body := do(t, c, r); !regexp.MustCompile(`^Forbidden \(ref [0-9a-f]{12}\)`).MatchString(body) {
		t.Fatalf("plain block body: %q", body)
	}

	waitFor(t, "event with ref not logged", func() bool {
		_, out := h.admin("GET", "/events?ref="+ref, "")
		return strings.Contains(out, ref)
	})
	if code, out := h.admin("POST", "/events/"+ref+"/allow", `{"what":"ip"}`); code != 200 {
		t.Fatalf("allow from event: %d %s", code, out)
	}
	if !h.st.Rules().IPAllow.Contains(mustAddr("127.0.0.1")) {
		t.Fatal("IP not allowed after allow-from-event")
	}
	if code, _ := h.admin("POST", "/events/ffffffffffff/allow", `{"what":"ip"}`); code != 404 {
		t.Fatal("unknown ref accepted")
	}
}

func TestFailedCheckShowsReference(t *testing.T) {
	h := newHarness(t)
	c := h.client(true)
	sig := cleanSignals()
	sig.Webdriver = true
	_, out := h.verify(c, h.getChallenge(c), sig)
	if ref, _ := out["ref"].(string); len(ref) != 12 {
		t.Fatalf("no reference in failed verify: %v", out)
	}
}

func TestAdminAuthAndCrossSite(t *testing.T) {
	h := newHarness(t)
	handler := h.eng.AdminHandler("s3cret")
	call := func(r *http.Request) int {
		w := httptest.NewRecorder()
		handler.ServeHTTP(w, r)
		return w.Code
	}
	r := httptest.NewRequest("GET", "/stats", nil)
	if call(r) != 401 {
		t.Fatal("no credentials accepted")
	}
	r.SetBasicAuth("admin", "s3cret")
	if call(r) != 200 {
		t.Fatal("basic auth rejected")
	}
	r = httptest.NewRequest("GET", "/stats", nil)
	r.Header.Set("Authorization", "Bearer s3cret")
	if call(r) != 200 {
		t.Fatal("bearer rejected")
	}
	r = httptest.NewRequest("POST", "/ip-rules", strings.NewReader(`{"cidr":"0.0.0.0/0","action":"allow"}`))
	r.Header.Set("Authorization", "Bearer s3cret")
	r.Header.Set("Origin", "https://evil.example")
	if call(r) != 403 {
		t.Fatal("cross-origin POST accepted")
	}
	r = httptest.NewRequest("POST", "/ip-rules", strings.NewReader(`{"cidr":"0.0.0.0/0","action":"allow"}`))
	r.Header.Set("Sec-Fetch-Site", "cross-site")
	r.SetBasicAuth("", "s3cret")
	if call(r) != 403 {
		t.Fatal("cross-site POST accepted")
	}
}

func TestDashboard(t *testing.T) {
	h := newHarness(t)
	do(t, h.client(true), browserReq("GET", h.url+"/", ""))
	waitFor(t, "event not logged", func() bool {
		evs, _ := h.st.RecentEvents(context.Background(), store.EventFilter{Limit: 1})
		return len(evs) == 1
	})
	code, body := h.admin("GET", "/", "")
	if code != 200 || !strings.Contains(body, "Decisions per hour") || !strings.Contains(body, "<path d=\"M") {
		t.Fatalf("dashboard: %d %.200q", code, body)
	}
	if code, body := h.admin("GET", "/?hours=168", ""); code != 200 || !strings.Contains(body, "7 days") {
		t.Fatalf("week view: %d", code)
	}
}

func TestPayloadTrapNeedsTwoHits(t *testing.T) {
	h := newHarness(t)
	h.st.DB.Exec(`INSERT INTO trap_paths (prefix, match, feed) VALUES ('union select', 'contains', 'manual')`)
	h.st.Reload(context.Background())
	c := h.client(true)
	if resp, _ := do(t, c, browserReq("GET", h.url+"/search?q=union+select+tutorial", "")); resp.StatusCode != 403 {
		t.Fatal("payload not denied")
	}
	if h.eng.PenaltyCount() != 0 {
		t.Fatal("one payload hit banned the client")
	}
	do(t, c, browserReq("GET", h.url+"/?id=1%20union%20select%201", ""))
	if h.eng.PenaltyCount() != 1 {
		t.Fatal("second payload hit did not ban")
	}
}

func TestOpenProxyProbeBanned(t *testing.T) {
	h := newHarness(t)
	c := h.client(false)
	r, _ := http.NewRequest("GET", h.url+"/", nil)
	r.URL.Opaque = "http://example.com/"
	r.Header.Set("User-Agent", firefoxUA)
	if resp, _ := do(t, c, r); resp.StatusCode != 403 || h.eng.PenaltyCount() != 1 {
		t.Fatalf("absolute-form request: %d, box %d", resp.StatusCode, h.eng.PenaltyCount())
	}
}

func TestSegmentAndExactTraps(t *testing.T) {
	traps := []store.Trap{{Pattern: "/wp-login.php", Match: "segment"}, {Pattern: "/zipkin", Match: "exact"}}
	for path, want := range map[string]bool{
		"/blog/wp-login.php": true, "/wp-login.php": true, "/zipkin/": true, "/zipkin": true,
		"/zipkin-notes": false, "/projects/zipkin": false, "/notes/wp-login-tips": false,
	} {
		if _, got := store.TrapHit(traps, path, path, "", ""); got != want {
			t.Errorf("%s: got %v", path, got)
		}
	}
}

func TestMobileX86Signal(t *testing.T) {
	const iphone = "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/18.0 Mobile/15E148 Safari/604.1"
	view := challenge.UAView{Family: "safari", Mobile: true, OS: "iOS"}
	w := func(code string) int { return map[string]int{"js-mobile-x86": 60, "js-mobile-fine-hover": 20}[code] }
	for arch, want := range map[string]bool{"x86": true, "arm": false, "": false} {
		s := challenge.Signals{UA: iphone, MaxTouch: 5, Arch: arch}
		_, why := challenge.Score(s, iphone, view, w)
		if has(why, "js-mobile-x86") != want {
			t.Errorf("arch %q: %v", arch, why)
		}
	}
}

func mustAddr(s string) netip.Addr { return netip.MustParseAddr(s) }
