package engine_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"math/big"
	"net"
	"net/http"
	"net/http/cookiejar"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/evil1morty/antibot/internal/allowlist"
	"github.com/evil1morty/antibot/internal/challenge"
	"github.com/evil1morty/antibot/internal/dataset"
	"github.com/evil1morty/antibot/internal/engine"
	"github.com/evil1morty/antibot/internal/goodbots"
	"github.com/evil1morty/antibot/internal/gpu"
	"github.com/evil1morty/antibot/internal/netx"
	"github.com/evil1morty/antibot/internal/store"
)

const firefoxUA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:140.0) Gecko/20100101 Firefox/140.0"

type harness struct {
	t    *testing.T
	st   *store.Store
	al   *allowlist.Store
	eng  *engine.Engine
	url  string
	seen chan http.Header
}

func newHarness(t *testing.T) *harness {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	st, err := store.Open(ctx, filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	// No network in tests (feeds are never run); fast PoW; enforce.
	for k, v := range map[string]string{"mode": "enforce", "challenge_difficulty": "8", "min_solve_ms": "0"} {
		if err := st.SetSetting(ctx, k, v); err != nil {
			t.Fatal(err)
		}
	}
	al, err := allowlist.New(ctx, st.DB)
	if err != nil {
		t.Fatal(err)
	}
	iss, err := challenge.NewIssuer(make([]byte, 32), challenge.Config{})
	if err != nil {
		t.Fatal(err)
	}
	h := &harness{t: t, st: st, al: al, seen: make(chan http.Header, 16)}
	backend := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		select {
		case h.seen <- r.Header.Clone():
		default:
		}
		io.WriteString(w, "hello from backend")
	})
	h.eng = &engine.Engine{Store: st, Allow: al, DNS: goodbots.New(), GPU: gpu.NewStore(st.DB),
		Iss: iss, Next: backend, Log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	h.eng.Apply(st.Rules())
	h.reloadData()
	go st.RunEventWriter(ctx, nil)

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: h.eng, Protocols: &protos, ConnContext: netx.WithState, ReadHeaderTimeout: 5 * time.Second}
	go srv.Serve(netx.NewListener(ln, &tls.Config{Certificates: []tls.Certificate{testCert(t)}}))
	t.Cleanup(func() { srv.Close() })
	h.url = "https://" + ln.Addr().String()
	return h
}

func testCert(t *testing.T) tls.Certificate {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}
}

func (h *harness) client(h2 bool) *http.Client {
	jar, _ := cookiejar.New(nil)
	tr := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: h2}
	if !h2 {
		tr.TLSNextProto = map[string]func(string, *tls.Conn) http.RoundTripper{}
	}
	return &http.Client{Transport: tr, Jar: jar}
}

func browserReq(method, url, body string) *http.Request {
	var rd io.Reader
	if body != "" {
		rd = strings.NewReader(body)
	}
	r, _ := http.NewRequest(method, url, rd)
	r.Header.Set("User-Agent", firefoxUA)
	r.Header.Set("Accept", "text/html,application/xhtml+xml,*/*;q=0.8")
	r.Header.Set("Accept-Language", "en-US,en;q=0.5")
	r.Header.Set("Accept-Encoding", "gzip, deflate, br")
	if method == http.MethodGet {
		r.Header.Set("Sec-Fetch-Mode", "navigate")
		r.Header.Set("Sec-Fetch-Dest", "document")
	} else {
		r.Header.Set("Sec-Fetch-Mode", "cors")
		r.Header.Set("Content-Type", "application/json")
	}
	return r
}

func do(t *testing.T, c *http.Client, r *http.Request) (*http.Response, string) {
	t.Helper()
	resp, err := c.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp, string(b)
}

var tokRe = regexp.MustCompile(`name="ab-token" content="([^"]+)"`)

func solve(t *testing.T, tok string) string {
	payload := tok[:strings.LastIndexByte(tok, '.')]
	raw, _ := base64.RawURLEncoding.DecodeString(payload)
	var v struct {
		N string `json:"n"`
		D int    `json:"d"`
	}
	json.Unmarshal(raw, &v)
	for c := 0; ; c++ {
		s := strconv.Itoa(c)
		sum := sha256.Sum256([]byte(v.N + ":" + s))
		if challenge.LeadingZeroBits(sum[:]) >= v.D {
			return s
		}
	}
}

func cleanSignals() challenge.Signals {
	return challenge.Signals{
		UA: firefoxUA, Langs: []string{"en-US", "en"}, HWC: 8, TZ: "Europe/Paris",
		Outer: [2]int{1280, 800}, Screen: [2]int{1920, 1080}, GLRenderer: "ANGLE (NVIDIA)", EvalLen: 37,
		Worker: &challenge.Worker{UA: firefoxUA, Langs: []string{"en-US", "en"}, HWC: 8},
	}
}

func (h *harness) getChallenge(c *http.Client) string {
	resp, body := do(h.t, c, browserReq("GET", h.url+"/portfolio?x=1", ""))
	if resp.StatusCode != 403 {
		h.t.Fatalf("expected challenge 403, got %d %q", resp.StatusCode, body)
	}
	m := tokRe.FindStringSubmatch(body)
	if m == nil {
		h.t.Fatalf("no token in challenge page: %q", body)
	}
	return strings.ReplaceAll(m[1], "&#43;", "+")
}

func (h *harness) verify(c *http.Client, tok string, sig challenge.Signals) (int, map[string]any) {
	b, _ := json.Marshal(challenge.Submission{Token: tok, Counter: solve(h.t, tok), Signals: sig, Probe: h.eng.Iss.ProbeAnswer(tok)})
	resp, body := do(h.t, c, browserReq("POST", h.url+"/.antibot/verify", string(b)))
	var out map[string]any
	json.Unmarshal([]byte(body), &out)
	return resp.StatusCode, out
}

func TestToolingDenied(t *testing.T) {
	h := newHarness(t)
	r, _ := http.NewRequest("GET", h.url+"/", nil)
	r.Header.Set("User-Agent", "curl/8.5.0")
	if resp, _ := do(t, h.client(true), r); resp.StatusCode != 403 {
		t.Fatalf("curl: got %d", resp.StatusCode)
	}
	r, _ = http.NewRequest("GET", h.url+"/", nil)
	r.Header.Set("User-Agent", "Mozilla/5.0 (compatible; GPTBot/1.2; +https://openai.com/gptbot)")
	if resp, _ := do(t, h.client(true), r); resp.StatusCode != 403 {
		t.Fatalf("GPTBot: got %d", resp.StatusCode)
	}
}

func TestRobotsFromDB(t *testing.T) {
	h := newHarness(t)
	r, _ := http.NewRequest("GET", h.url+"/robots.txt", nil)
	r.Header.Set("User-Agent", "curl/8")
	resp, body := do(t, h.client(true), r)
	if resp.StatusCode != 200 || !strings.Contains(body, "GPTBot") {
		t.Fatalf("robots: %d %q", resp.StatusCode, body)
	}
}

func TestChallengeFlowAndLearning(t *testing.T) {
	h := newHarness(t)
	if err := h.st.SetSetting(context.Background(), "learn_promote_after", "1"); err != nil {
		t.Fatal(err)
	}
	c := h.client(true)
	tok := h.getChallenge(c)

	code, out := h.verify(c, tok, cleanSignals())
	if code != 200 || out["ok"] != true || out["return"] != "/portfolio?x=1" {
		t.Fatalf("verify: %d %v", code, out)
	}

	// Replay of a used token is refused.
	if code, _ := h.verify(c, tok, cleanSignals()); code != 403 {
		t.Fatalf("replay accepted: %d", code)
	}

	// Cookie admits; spoofed fingerprint headers never reach the backend.
	r := browserReq("GET", h.url+"/portfolio", "")
	r.Header.Set("X-Antibot-Ja4", "spoofed")
	r.Header.Set("X-Ja4-Fingerprint", "spoofed")
	resp, body := do(t, c, r)
	if resp.StatusCode != 200 || body != "hello from backend" {
		t.Fatalf("with clearance: %d %q", resp.StatusCode, body)
	}
	got := <-h.seen
	if got.Get("X-Ja4-Fingerprint") != "" || got.Get("X-Antibot-Ja4") == "spoofed" || !strings.HasPrefix(got.Get("X-Antibot-Ja4"), "t13i") /* IP, no SNI */ {
		t.Fatalf("header stripping failed: %v", got)
	}
	if got.Get("X-Antibot-Action") != "admit" || !strings.Contains(got.Get("X-Antibot-Reasons"), "clearance") {
		t.Fatalf("backend headers: %v", got)
	}
	if !strings.HasSuffix(got.Get("X-Antibot-H2"), "|a,m,p,s") {
		t.Fatalf("h2 fingerprint not captured: %q", got.Get("X-Antibot-H2"))
	}

	// The tuple was learned: a fresh client with the same stack is admitted
	// on fingerprint alone, without a cookie.
	if n := len(h.al.Entries()); n != 1 {
		t.Fatalf("allowlist size %d, want 1", n)
	}
	// Default (admit_on_fingerprint=0): still challenged without a cookie.
	resp, _ = do(t, h.client(true), browserReq("GET", h.url+"/", ""))
	if resp.StatusCode != 403 {
		t.Fatalf("admit_on_fingerprint=0 must challenge a cookieless client: %d", resp.StatusCode)
	}
	if err := h.st.SetSetting(context.Background(), "admit_on_fingerprint", "1"); err != nil {
		t.Fatal(err)
	}
	h.st.Reload(context.Background())
	resp, _ = do(t, h.client(true), browserReq("GET", h.url+"/", ""))
	if resp.StatusCode != 200 {
		t.Fatalf("learned fingerprint not admitted: %d", resp.StatusCode)
	}
}

func TestBadSignalsFail(t *testing.T) {
	h := newHarness(t)
	c := h.client(true)
	sig := cleanSignals()
	sig.Webdriver = true
	if code, out := h.verify(c, h.getChallenge(c), sig); code != 403 || out["ok"] != false {
		t.Fatalf("webdriver passed: %d %v", code, out)
	}
	sig = cleanSignals()
	sig.Worker.UA = "something else"
	if code, _ := h.verify(c, h.getChallenge(c), sig); code != 403 {
		t.Fatal("worker UA mismatch passed")
	}
	// Perfect signals and proof-of-work, but the page's probe never ran.
	tok := h.getChallenge(c)
	b, _ := json.Marshal(challenge.Submission{Token: tok, Counter: solve(t, tok), Signals: cleanSignals()})
	if resp, _ := do(t, c, browserReq("POST", h.url+"/.antibot/verify", string(b))); resp.StatusCode != 403 {
		t.Fatalf("canned submission without probe passed: %d", resp.StatusCode)
	}
}

func TestBindingStopsCookieReplay(t *testing.T) {
	h := newHarness(t)
	c := h.client(true)
	if code, _ := h.verify(c, h.getChallenge(c), cleanSignals()); code != 200 {
		t.Fatal("verify failed")
	}
	// Same cookie jar, but HTTP/1.1: different network stack => cookie invalid.
	h1 := h.client(false)
	h1.Jar = c.Jar
	resp, _ := do(t, h1, browserReq("GET", h.url+"/", ""))
	if resp.StatusCode != 403 {
		t.Fatalf("cookie replayed from another stack was accepted: %d", resp.StatusCode)
	}
}

func TestObserveModeAdmitsButLogs(t *testing.T) {
	h := newHarness(t)
	if err := h.st.SetSetting(context.Background(), "mode", "observe"); err != nil {
		t.Fatal(err)
	}
	r, _ := http.NewRequest("GET", h.url+"/", nil)
	r.Header.Set("User-Agent", "python-requests/2.32")
	if resp, _ := do(t, h.client(true), r); resp.StatusCode != 200 {
		t.Fatalf("observe mode blocked: %d", resp.StatusCode)
	}
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		evs, err := h.st.RecentEvents(context.Background(), "deny", "", 10)
		if err != nil {
			t.Fatal(err)
		}
		if len(evs) > 0 {
			if !evs[0].Observe || !strings.Contains(strings.Join(evs[0].Reasons, ","), "ua-automation") {
				t.Fatalf("event: %+v", evs[0])
			}
			return
		}
		time.Sleep(100 * time.Millisecond)
	}
	t.Fatal("deny event not logged")
}

func TestRulesEditedInDB(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	if _, err := h.st.DB.Exec(`INSERT INTO ua_rules (kind, match, pattern) VALUES ('deny','contains','Firefox/140')`); err != nil {
		t.Fatal(err)
	}
	if _, err := h.st.Reload(ctx); err != nil {
		t.Fatal(err)
	}
	if resp, _ := do(t, h.client(true), browserReq("GET", h.url+"/", "")); resp.StatusCode != 403 {
		t.Fatal("new deny rule not applied")
	}
	if _, err := h.st.DB.Exec(`INSERT INTO ip_rules (cidr, action) VALUES ('127.0.0.1','allow')`); err != nil {
		t.Fatal(err)
	}
	h.st.Reload(ctx)
	if resp, _ := do(t, h.client(true), browserReq("GET", h.url+"/", "")); resp.StatusCode != 200 {
		t.Fatal("ip allow rule not applied")
	}
}

func (h *harness) reloadData() {
	h.t.Helper()
	d, err := dataset.Load(context.Background(), h.st.DB, 100)
	if err != nil {
		h.t.Fatal(err)
	}
	h.eng.SetData(d)
}

func TestTrapBansAndPersists(t *testing.T) {
	h := newHarness(t)
	c := h.client(true)
	if resp, _ := do(t, c, browserReq("GET", h.url+"/wp-login.php", "")); resp.StatusCode != 403 {
		t.Fatalf("trap not denied: %d", resp.StatusCode)
	}
	// Banned now (penalty box), and persisted to ip_rules.
	if resp, _ := do(t, c, browserReq("GET", h.url+"/", "")); resp.StatusCode != 403 {
		t.Fatal("trap hit did not ban the IP")
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		var n int
		h.st.DB.QueryRow("SELECT COUNT(*) FROM ip_rules WHERE cidr = '127.0.0.1' AND source = 'trap' AND action = 'deny'").Scan(&n)
		if n == 1 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("trap ban not persisted")
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func TestBehaviourBan(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.st.SetSetting(ctx, "bad_status_max", "3")
	h.st.DB.Exec(`INSERT INTO ip_rules (cidr, action) VALUES ('127.0.0.1','allow')`) // admit everything...
	h.st.Reload(ctx)
	h.eng.Next = http.NotFoundHandler() // ...into 404s
	c := h.client(true)
	for i := 0; i < 3; i++ {
		do(t, c, browserReq("GET", h.url+"/missing", ""))
	}
	if h.eng.PenaltyCount() != 1 {
		t.Fatalf("expected behaviour ban, penalty box = %d", h.eng.PenaltyCount())
	}
}

func TestBotCatalogueAndOverrides(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := h.st.DB.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	addBot := func(feed, id, cats, pat string) {
		var bid int64
		if err := h.st.DB.QueryRow(`INSERT INTO bots (feed, ext_id, name, categories) VALUES (?,?,?,?) RETURNING id`, feed, id, id, cats).Scan(&bid); err != nil {
			t.Fatal(err)
		}
		exec(`INSERT INTO bot_patterns (bot_id, pattern) VALUES (?,?)`, bid, pat)
	}
	addBot("test", "evilbot", "ai", `EvilBot/`)
	addBot("test", "previewbot", "preview", `PreviewBot/`)
	addBot("test", "mixedbot", "ai,preview", `MixedBot/`)
	exec(`INSERT INTO bot_overrides (feed, ext_id, action) VALUES ('test','mixedbot','allow')`)
	h.reloadData()
	_ = ctx

	get := func(ua string) int {
		r, _ := http.NewRequest("GET", h.url+"/", nil)
		r.Header.Set("User-Agent", ua)
		resp, _ := do(t, h.client(true), r)
		return resp.StatusCode
	}
	if c := get("Mozilla/5.0 (compatible; EvilBot/1.0)"); c != 403 {
		t.Errorf("ai bot: %d", c)
	}
	if c := get("Mozilla/5.0 (compatible; PreviewBot/1.0)"); c != 200 {
		t.Errorf("preview bot: %d", c)
	}
	if c := get("Mozilla/5.0 (compatible; MixedBot/1.0)"); c != 200 {
		t.Errorf("override should allow mixed bot: %d", c)
	}
	// A bot whose network is known (bot_verify: "facebook" => AS32934) but
	// that comes from elsewhere is a fake.
	addBot("test", "facebook-test", "preview", `facebookexternalhit/`)
	h.reloadData()
	if c := get("python-requests/2.31 facebookexternalhit/1.1"); c == 200 {
		t.Errorf("spoofed facebookexternalhit admitted")
	}
	// Unverifiable bots share one global budget.
	h.st.SetSetting(ctx, "unverified_bot_rpm", "2")
	h.st.Reload(ctx)
	codes := []int{get("PreviewBot/1.0"), get("PreviewBot/1.0"), get("PreviewBot/1.0")}
	if codes[0] != 200 || codes[1] != 200 || codes[2] == 200 {
		t.Errorf("budget of 2/min: %v", codes)
	}
	// A UA-only bot claim can't be verified: no writes.
	r, _ := http.NewRequest("POST", h.url+"/contact", strings.NewReader("x=1"))
	r.Header.Set("User-Agent", "Mozilla/5.0 (compatible; PreviewBot/1.0)")
	if resp, _ := do(t, h.client(true), r); resp.StatusCode == 200 {
		t.Errorf("unverifiable bot POST admitted")
	}
}

func TestObserveModeNoBans(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.st.SetSetting(ctx, "mode", "observe")
	h.st.Reload(ctx)
	c := h.client(true)
	do(t, c, browserReq("GET", h.url+"/wp-login.php", ""))
	if resp, _ := do(t, c, browserReq("GET", h.url+"/", "")); resp.StatusCode != 200 {
		t.Fatalf("observe mode: trap hit must not block later requests: %d", resp.StatusCode)
	}
	time.Sleep(300 * time.Millisecond)
	var n int
	h.st.DB.QueryRow("SELECT COUNT(*) FROM ip_rules").Scan(&n)
	if n != 0 || h.eng.PenaltyCount() != 0 {
		t.Fatalf("observe mode banned: ip_rules=%d penalty=%d", n, h.eng.PenaltyCount())
	}
}

// lastReasons waits for the newest logged event and returns its reasons.
func (h *harness) lastReasons(n int) [][]string {
	h.t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		evs, err := h.st.RecentEvents(context.Background(), "", "", n)
		if err != nil {
			h.t.Fatal(err)
		}
		if len(evs) >= n || time.Now().After(deadline) {
			out := make([][]string, len(evs))
			for i, e := range evs {
				out[i] = e.Reasons
			}
			return out
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func has(rs []string, code string) bool {
	for _, r := range rs {
		if r == code {
			return true
		}
	}
	return false
}

func TestUARotation(t *testing.T) {
	h := newHarness(t)
	// Five Firefox identities (different OS) from one client stack (same IP,
	// JA4, HTTP/2): a rotating scraper. Version-only changes don't count.
	for _, osPart := range []string{"Windows NT 10.0; Win64; x64", "Macintosh; Intel Mac OS X 10.15", "X11; Linux x86_64", "Android 14; Mobile", "X11; CrOS x86_64 14541.0.0"} {
		r := browserReq("GET", h.url+"/", "")
		r.Header.Set("User-Agent", "Mozilla/5.0 ("+osPart+"; rv:140.0) Gecko/20100101 Firefox/140.0")
		do(t, h.client(true), r)
	}
	for v := 141; v < 146; v++ { // version churn alone: never rotation
		r := browserReq("GET", h.url+"/", "")
		r.Header.Set("User-Agent", strings.Replace(firefoxUA, "140.0", strconv.Itoa(v)+".0", 2))
		do(t, h.client(true), r)
	}
	rs := h.lastReasons(10)
	if !has(rs[5], "ua-rotation") || has(rs[6], "ua-rotation") {
		t.Fatalf("5th identity should trip ua-rotation (max 4), 4th should not: %v", rs[5:])
	}
	// Same stack now claims Chrome: two engines from one TLS stack.
	r := browserReq("GET", h.url+"/", "")
	r.Header.Set("User-Agent", "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36")
	do(t, h.client(true), r)
	if rs := h.lastReasons(11); !has(rs[0], "ua-rotation-family") {
		t.Fatalf("engine switch not flagged: %v", rs[0])
	}
}

func TestUAVersionMismatch(t *testing.T) {
	h := newHarness(t)
	do(t, h.client(true), browserReq("GET", h.url+"/", "")) // learn our JA4 from the log
	h.lastReasons(1)                                        // waits for the async event flush
	evs, _ := h.st.RecentEvents(context.Background(), "", "", 1)
	if len(evs) == 0 {
		t.Fatal("no event")
	}
	ja4 := evs[0].JA4 // Go client: no PSK/padding, so stable == full
	if _, err := h.st.DB.Exec(`INSERT INTO ja4_ua_versions (ja4, browser, family, min_major, max_major, passes, updated)
		VALUES (?, 'firefox', 'gecko', 140, 150, 50, 'now')`, ja4); err != nil {
		t.Fatal(err)
	}
	if err := h.al.Reload(context.Background()); err != nil {
		t.Fatal(err)
	}
	old := browserReq("GET", h.url+"/", "")
	old.Header.Set("User-Agent", strings.Replace(firefoxUA, "140.0", "115.0", 2)) // 115 < 140-10
	do(t, h.client(true), old)
	recent := browserReq("GET", h.url+"/", "")
	recent.Header.Set("User-Agent", strings.Replace(firefoxUA, "140.0", "135.0", 2)) // within tolerance
	do(t, h.client(true), recent)
	rs := h.lastReasons(3)
	if !has(rs[1], "ua-version-mismatch") || has(rs[0], "ua-version-mismatch") {
		t.Fatalf("version check: newest=%v previous=%v", rs[0], rs[1])
	}
}

func TestUAVersionStaleTLS(t *testing.T) {
	h := newHarness(t)
	do(t, h.client(true), browserReq("GET", h.url+"/", ""))
	h.lastReasons(1)
	evs, _ := h.st.RecentEvents(context.Background(), "", "", 1)
	ja4 := evs[0].JA4
	// Our JA4 is an older Firefox stack (100-118), replaced at 119: a UA
	// claiming Firefox 140 on it is stale.
	for _, q := range []string{
		`INSERT INTO ja4_ua_versions VALUES (?, 'firefox', 'gecko', 100, 118, 50, 'now')`,
		`INSERT INTO ja4_ua_versions VALUES ('t13d1717h2_5b57614c22b0_3cbfd9057e0d', 'firefox', 'gecko', 119, 145, 50, 'now')`,
	} {
		args := []any{}
		if strings.Contains(q, "?") {
			args = append(args, ja4)
		}
		if _, err := h.st.DB.Exec(q, args...); err != nil {
			t.Fatal(err)
		}
	}
	h.al.Reload(context.Background())
	stale := browserReq("GET", h.url+"/", "") // firefoxUA = Firefox 140
	do(t, h.client(true), stale)
	near := browserReq("GET", h.url+"/", "")
	near.Header.Set("User-Agent", strings.Replace(firefoxUA, "140.0", "125.0", 2)) // within tolerance of 118
	do(t, h.client(true), near)
	rs := h.lastReasons(3)
	if !has(rs[1], "ua-version-stale-tls") || has(rs[0], "ua-version-stale-tls") {
		t.Fatalf("stale TLS: newest=%v previous=%v", rs[0], rs[1])
	}
}

func TestTrapMatchTypes(t *testing.T) {
	traps := []store.Trap{{Pattern: "/c99.php", Match: "suffix"}, {Pattern: "${jndi:", Match: "contains"}, {Pattern: "../", Match: "contains"}, {Pattern: "/cgi-bin/", Match: "prefix"}}
	hits := map[[3]string]bool{
		{"/uploads/2024/c99.php", "/uploads/2024/c99.php", ""}: true,
		{"/", "/?x=%24%7Bjndi%3Aldap", ""}:                     true,
		{"/", "/", "Mozilla ${jndi:ldap://x}"}:                 true,
		{"/cgi-bin/luci", "/cgi-bin/luci", ""}:                 true,
		{"/projects/c99", "/projects/c99", ""}:                 false,
		{"/blog/post", "/blog/post?ref=home", "Mozilla/5.0"}:   false,
	}
	for in, want := range hits {
		if _, got := store.TrapHit(traps, in[0], in[1], in[2], ""); got != want {
			t.Errorf("%v: got %v want %v", in, got, want)
		}
	}
}

func TestTrapCrossSiteNoBan(t *testing.T) {
	h := newHarness(t)
	c := h.client(true)
	r := browserReq("GET", h.url+"/wp-login.php", "")
	r.Header.Set("Sec-Fetch-Site", "cross-site") // <img src> on someone else's page
	if resp, _ := do(t, c, r); resp.StatusCode != 403 {
		t.Fatalf("trap must still deny: %d", resp.StatusCode)
	}
	if h.eng.PenaltyCount() != 0 {
		t.Fatal("cross-site trap request banned the visitor's IP")
	}
}

func TestSoftSignalsNeverDeny(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	// Make rotation alone exceed deny_at: soft => challenge, not deny.
	h.st.DB.Exec("UPDATE weights SET weight = 150 WHERE code = 'ua-rotation'")
	h.st.SetSetting(ctx, "ua_rotation_max", "1")
	h.st.Reload(ctx)
	var last int
	for _, osPart := range []string{"Windows NT 10.0; Win64; x64", "X11; Linux x86_64", "Macintosh; Intel Mac OS X 10.15"} {
		r := browserReq("GET", h.url+"/", "")
		r.Header.Set("User-Agent", "Mozilla/5.0 ("+osPart+"; rv:140.0) Gecko/20100101 Firefox/140.0")
		resp, body := do(t, h.client(true), r)
		last = resp.StatusCode
		if resp.StatusCode == 403 && !strings.Contains(body, "ab-token") {
			t.Fatalf("soft signal denied outright: %q", body[:min(len(body), 80)])
		}
	}
	if rs := h.lastReasons(1); !has(rs[0], "ua-rotation") || last != 403 {
		t.Fatalf("expected a challenge with ua-rotation: %v %d", rs, last)
	}
}

func clearedClient(t *testing.T, h *harness) *http.Client {
	t.Helper()
	c := h.client(true)
	if code, out := h.verify(c, h.getChallenge(c), cleanSignals()); code != 200 {
		t.Fatalf("verify: %d %v", code, out)
	}
	return c
}

func htmlBackend(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	io.WriteString(w, "<p>page</p>")
}

// A clearance cookie copied into an HTTP client never runs the beacon and is
// revoked after beacon_miss_max page views.
func TestBeaconRevokesCopiedCookie(t *testing.T) {
	h := newHarness(t)
	h.eng.BeaconEnforce = true
	h.eng.Next = http.HandlerFunc(htmlBackend)
	c := clearedClient(t, h)
	for i := 0; i < 8; i++ {
		if resp, _ := do(t, c, browserReq("GET", h.url+"/p", "")); resp.StatusCode != 200 {
			t.Fatalf("browser view %d: %d", i, resp.StatusCode)
		}
		if resp, _ := do(t, c, browserReq("POST", h.url+"/.antibot/b", "1")); resp.StatusCode != 204 {
			t.Fatalf("beacon: %d", resp.StatusCode)
		}
	}
	var codes []int
	for i := 0; i < 6; i++ {
		resp, _ := do(t, c, browserReq("GET", h.url+"/p", ""))
		codes = append(codes, resp.StatusCode)
	}
	if fmt.Sprint(codes) != "[200 200 200 200 200 403]" {
		t.Fatalf("no-beacon views: %v (want 5 served, then re-challenged)", codes)
	}
	// Subresources and fetches never count.
	c2 := clearedClient(t, h)
	for i := 0; i < 10; i++ {
		r := browserReq("GET", h.url+"/img.png", "")
		r.Header.Set("Sec-Fetch-Dest", "image")
		do(t, c2, r)
	}
	if resp, _ := do(t, c2, browserReq("GET", h.url+"/p", "")); resp.StatusCode != 200 {
		t.Fatal("subresources revoked the clearance")
	}
}

func TestPageRateRevokes(t *testing.T) {
	h := newHarness(t)
	h.st.SetSetting(context.Background(), "pageviews_per_minute_max", "3")
	h.st.Reload(context.Background())
	h.eng.Next = http.HandlerFunc(htmlBackend)
	c := clearedClient(t, h)
	var codes []int
	for i := 0; i < 5; i++ {
		resp, _ := do(t, c, browserReq("GET", h.url+"/p", ""))
		codes = append(codes, resp.StatusCode)
	}
	if fmt.Sprint(codes) != "[200 200 200 200 403]" {
		t.Fatalf("page rate: %v", codes)
	}
}

func TestHoneypot(t *testing.T) {
	h := newHarness(t)
	c := h.client(true)
	resp, body := do(t, c, browserReq("GET", h.url+"/portfolio", ""))
	if resp.StatusCode != 403 || !strings.Contains(body, `href="/archive/full-index/"`) {
		t.Fatal("challenge page lacks the honeypot link")
	}
	_, robots := do(t, c, browserReq("GET", h.url+"/robots.txt", ""))
	if !strings.Contains(robots, "Disallow: /archive/full-index/") {
		t.Fatalf("robots.txt: %q", robots)
	}
	// A prefetch is not a crawler following the link.
	r := browserReq("GET", h.url+"/archive/full-index/", "")
	r.Header.Set("Sec-Purpose", "prefetch")
	do(t, c, r)
	if h.eng.PenaltyCount() != 0 {
		t.Fatal("prefetch banned")
	}
	do(t, c, browserReq("GET", h.url+"/archive/full-index/", ""))
	if h.eng.PenaltyCount() != 1 {
		t.Fatal("honeypot follow not banned")
	}
}

// A soft-only failure gets a Continue round that passes with a short
// clearance; hard tells never get the button.
func TestGrayZoneContinue(t *testing.T) {
	h := newHarness(t)
	c := h.client(true)
	sig := cleanSignals()
	sig.CDP, sig.Perms = true, 3 // 30 + 30: fails, but soft only
	code, out := h.verify(c, h.getChallenge(c), sig)
	btn, _ := out["button"].(string)
	if code != 403 || btn == "" {
		t.Fatalf("soft-only failure should offer Continue: %d %v", code, out)
	}
	b, _ := json.Marshal(challenge.Submission{Token: btn, Counter: solve(t, btn), Signals: sig})
	resp, body := do(t, c, browserReq("POST", h.url+"/.antibot/verify", string(b)))
	if resp.StatusCode != 200 || !strings.Contains(body, `"ok":true`) {
		t.Fatalf("continue round: %d %s", resp.StatusCode, body)
	}
	var maxAge int
	for _, ck := range resp.Cookies() {
		if ck.Name == challenge.CookieName {
			maxAge = ck.MaxAge
		}
	}
	if maxAge <= 0 || maxAge > 3600 {
		t.Fatalf("gray-zone pass must get a short clearance, got Max-Age %d", maxAge)
	}
	if h.eng.PenaltyCount() != 0 {
		t.Fatal("gray zone counted as a failure")
	}
	// Hard tell: no button.
	sig = cleanSignals()
	sig.Webdriver = true
	c2 := h.client(true)
	if _, out := h.verify(c2, h.getChallenge(c2), sig); out["button"] != nil {
		t.Fatal("hard tell offered Continue")
	}
}

// SwiftShader's pixels (a known software hash) under a renderer string that
// claims a real GPU: the string is spoofed. Hard tell, no Continue.
func TestSoftwarePixelsSpoofedGPU(t *testing.T) {
	h := newHarness(t)
	c := h.client(true)
	sig := cleanSignals()
	sig.GLHash, sig.GLRenderer, sig.GLX = "b1c420fb", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)", true
	code, out := h.verify(c, h.getChallenge(c), sig)
	if code != 403 || out["button"] != nil {
		t.Fatalf("spoofed GPU passed or got Continue: %d %v", code, out)
	}
	if rs := h.lastReasons(1); !has(rs[0], "js-gl-software-spoofed") {
		t.Fatalf("reasons: %v", rs)
	}
	// A real GPU's pixels with the same renderer string are fine.
	c2 := h.client(true)
	sig.GLHash = "937e3ec7"
	if code, out := h.verify(c2, h.getChallenge(c2), sig); code != 200 {
		t.Fatalf("real GPU hash rejected: %d %v", code, out)
	}
}

// A clean pass teaches the pixel hash for (Intel, Windows); the same hash
// later claimed with an NVIDIA renderer string is caught.
func TestGPULearning(t *testing.T) {
	h := newHarness(t)
	ctx := context.Background()
	h.st.SetSetting(ctx, "gpu_min_sources", "1")
	h.st.Reload(ctx)
	sig := cleanSignals()
	sig.GLHash, sig.GLRenderer, sig.GLX = "937e3ec7", "ANGLE (Intel, Intel(R) HD Graphics 520 (0x00001916) Direct3D11 vs_5_0 ps_5_0, D3D11)", true
	c := h.client(true)
	if code, out := h.verify(c, h.getChallenge(c), sig); code != 200 {
		t.Fatalf("clean pass: %d %v", code, out)
	}
	deadline := time.Now().Add(3 * time.Second)
	for {
		h.eng.GPU.Reload(ctx, 1)
		if vm, _ := h.eng.GPU.Index().Verdict("937e3ec7", "nvidia", "Windows"); vm {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("pass not learned")
		}
		time.Sleep(50 * time.Millisecond)
	}
	sig.GLRenderer = "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)"
	c2 := h.client(true)
	h.verify(c2, h.getChallenge(c2), sig)
	if rs := h.lastReasons(1); !has(rs[0], "js-gl-hash-vendor-mismatch") {
		t.Fatalf("vendor lie not caught: %v", rs)
	}
}
