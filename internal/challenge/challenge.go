// Package challenge implements the active layer: a server-issued,
// connection-bound proof-of-work + browser-signal challenge, scored on the
// server, and an HMAC clearance cookie bound to the client's fingerprint.
//
// Impersonation clients that copy a browser's TLS/HTTP-2 bytes exactly do not
// run JavaScript, so they stop here. Real browsers under automation run it,
// and are caught (partially) by the signal scoring.
package challenge

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"math/bits"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// CookieName is the clearance cookie.
const CookieName = "__ab_clr"

// Config tunes the challenge.
type Config struct {
	Difficulty     int           // leading zero bits of sha256(nonce:counter)
	TokenTTL       time.Duration // time to solve
	ClearanceTTL   time.Duration // cookie lifetime
	BindV4Bits     int           // IP prefix bound into tokens/cookies (0 = don't bind IP)
	BindV6Bits     int
	SignalFailAt   int // signal score at which the challenge fails
	MinSolveMillis int // faster than this from issue to submit is not a human-driven browser
}

// Issuer creates and verifies tokens and cookies.
type Issuer struct {
	key []byte
	cfg atomic.Pointer[Config]

	mu   sync.Mutex
	used map[string]time.Time
}

// NewIssuer uses key (>= 32 bytes) for all MACs.
func NewIssuer(key []byte, cfg Config) (*Issuer, error) {
	if len(key) < 32 {
		return nil, errors.New("challenge: key must be at least 32 bytes")
	}
	is := &Issuer{key: key, used: map[string]time.Time{}}
	is.SetConfig(cfg)
	return is, nil
}

// SetConfig swaps the tunables (settings reloads apply live).
func (is *Issuer) SetConfig(cfg Config) { is.cfg.Store(&cfg) }

// Config returns the active tunables.
func (is *Issuer) Config() Config { return *is.cfg.Load() }

// Binding is what a token and a clearance cookie are tied to: the client's
// IP prefix, stable JA4, HTTP/2 fingerprint and User-Agent. A cookie solved
// in a real browser fails when replayed from a different client stack.
func (is *Issuer) Binding(ip netip.Addr, ja4, h2, ua string) string {
	pfx := ""
	ip = ip.Unmap()
	cfg := is.Config()
	bitsN := cfg.BindV4Bits
	if ip.Is6() {
		bitsN = cfg.BindV6Bits
	}
	if bitsN > 0 && ip.IsValid() {
		if p, err := ip.Prefix(bitsN); err == nil {
			pfx = p.String()
		}
	}
	sum := sha256.Sum256([]byte(pfx + "\x00" + ja4 + "\x00" + h2 + "\x00" + ua))
	return hex.EncodeToString(sum[:16])
}

// Prefix returns the bound IP prefix string (used for learning/penalties).
func Prefix(ip netip.Addr, v4, v6 int) string {
	ip = ip.Unmap()
	b := v4
	if ip.Is6() {
		b = v6
	}
	if b <= 0 {
		b = ip.BitLen()
	}
	p, err := ip.Prefix(b)
	if err != nil {
		return ip.String()
	}
	return p.String()
}

type token struct {
	Nonce  string `json:"n"`
	Issued int64  `json:"i"` // unix millis
	Exp    int64  `json:"e"` // unix seconds
	Diff   int    `json:"d"`
	Bind   string `json:"b"`
	Return string `json:"r"`
	Button bool   `json:"k,omitempty"` // second round: the visitor clicked "Continue"
}

func (is *Issuer) mac(domain, payload string) string {
	m := hmac.New(sha256.New, is.key)
	m.Write([]byte(domain))
	m.Write([]byte{0})
	m.Write([]byte(payload))
	return base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (is *Issuer) sign(domain, payload string) string {
	return payload + "." + is.mac(domain, payload)
}

func (is *Issuer) open(domain, s string) (string, bool) {
	i := strings.LastIndexByte(s, '.')
	if i < 0 {
		return "", false
	}
	payload, mac := s[:i], s[i+1:]
	want := is.mac(domain, payload)
	return payload, subtle.ConstantTimeCompare([]byte(mac), []byte(want)) == 1
}

// Issue creates a challenge token for a client binding. ret is the path to
// return to after passing.
func (is *Issuer) Issue(bind, ret string) (tok string, difficulty int) {
	return is.IssueHarder(bind, ret, 0)
}

// IssueHarder is Issue with extra proof-of-work bits (each doubles the
// expected work): riskier requests pay more before they get a cookie.
func (is *Issuer) IssueHarder(bind, ret string, extraBits int) (tok string, difficulty int) {
	return is.issue(bind, ret, extraBits, false)
}

// IssueButton issues the token for the click-to-continue round, offered
// when a first round failed on soft signals only.
func (is *Issuer) IssueButton(bind, ret string) string {
	tok, _ := is.issue(bind, ret, 0, true)
	return tok
}

func (is *Issuer) issue(bind, ret string, extraBits int, button bool) (tok string, difficulty int) {
	cfg := is.Config()
	cfg.Difficulty += max(extraBits, 0)
	n := make([]byte, 16)
	_, _ = rand.Read(n)
	t := token{
		Nonce:  base64.RawURLEncoding.EncodeToString(n),
		Issued: time.Now().UnixMilli(),
		Exp:    time.Now().Add(cfg.TokenTTL).Unix(),
		Diff:   cfg.Difficulty,
		Bind:   bind,
		Return: safeReturn(ret),
		Button: button,
	}
	b, _ := json.Marshal(t)
	return is.sign("tok", base64.RawURLEncoding.EncodeToString(b)), t.Diff
}

// Submission is what the challenge page posts back.
type Submission struct {
	Token   string  `json:"t"`
	Counter string  `json:"c"`
	Signals Signals `json:"s"`
	Probe   string  `json:"p"` // result of the per-token probe script
}

// Result of verifying a submission.
type Result struct {
	OK      bool     `json:"ok"`
	Return  string   `json:"return,omitempty"`
	Score   int      `json:"score"`
	Reasons []string `json:"reasons,omitempty"`
	Fatal   string   `json:"fatal,omitempty"` // token-level failure (not signals)
	Button  bool     `json:"-"`               // the click-to-continue round
}

// Verify checks token integrity, expiry, binding, replay, proof-of-work and
// the browser signals. headerUA is the request's User-Agent header; family
// is the UA family name parsed from it.
func (is *Issuer) Verify(sub Submission, bind, headerUA string, info UAView, w Weights) Result {
	cfg := is.Config()
	payload, ok := is.open("tok", sub.Token)
	if !ok {
		return Result{Fatal: "bad-token"}
	}
	raw, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return Result{Fatal: "bad-token"}
	}
	var t token
	if json.Unmarshal(raw, &t) != nil {
		return Result{Fatal: "bad-token"}
	}
	now := time.Now()
	if now.Unix() > t.Exp {
		return Result{Fatal: "expired"}
	}
	if subtle.ConstantTimeCompare([]byte(t.Bind), []byte(bind)) != 1 {
		return Result{Fatal: "binding-mismatch"}
	}
	if !powOK(t.Nonce, sub.Counter, t.Diff) {
		return Result{Fatal: "bad-pow"}
	}
	if !is.markUsed(t.Nonce, time.Unix(t.Exp, 0)) {
		return Result{Fatal: "replay"}
	}
	score, reasons := Score(sub.Signals, headerUA, info, w)
	if pw := w("js-probe"); pw > 0 && !t.Button && sub.Probe != strconv.FormatUint(uint64(is.probeAnswer(t.Nonce)), 10) {
		score += pw
		reasons = append(reasons, "js-probe")
	}
	if el := now.UnixMilli() - t.Issued; cfg.MinSolveMillis > 0 && el < int64(cfg.MinSolveMillis) && w("js-too-fast") > 0 {
		score += w("js-too-fast")
		reasons = append(reasons, "js-too-fast")
	}
	return Result{OK: score < cfg.SignalFailAt, Return: t.Return, Score: score, Reasons: reasons, Button: t.Button}
}

func (is *Issuer) markUsed(nonce string, exp time.Time) bool {
	is.mu.Lock()
	defer is.mu.Unlock()
	if _, dup := is.used[nonce]; dup {
		return false
	}
	if len(is.used) >= maxUsed {
		now := time.Now()
		for k, e := range is.used {
			if now.After(e) {
				delete(is.used, k)
			}
		}
		if len(is.used) >= maxUsed { // flood: refuse (the page retries) rather than grow
			return false
		}
	}
	is.used[nonce] = exp
	return true
}

// maxUsed bounds the replay set (~100 B per entry).
const maxUsed = 200000

// Sweep forgets expired nonces.
func (is *Issuer) Sweep() {
	now := time.Now()
	is.mu.Lock()
	for k, e := range is.used {
		if now.After(e) {
			delete(is.used, k)
		}
	}
	is.mu.Unlock()
}

func powOK(nonce, counter string, diff int) bool {
	if counter == "" || len(counter) > 20 {
		return false
	}
	if _, err := strconv.ParseUint(counter, 10, 64); err != nil {
		return false
	}
	sum := sha256.Sum256([]byte(nonce + ":" + counter))
	return LeadingZeroBits(sum[:]) >= diff
}

// LeadingZeroBits counts leading zero bits of b.
func LeadingZeroBits(b []byte) int {
	n := 0
	for _, x := range b {
		if x == 0 {
			n += 8
			continue
		}
		return n + bits.LeadingZeros8(x)
	}
	return n
}

// Clearance returns a cookie value valid for bind.
func (is *Issuer) Clearance(fpBind string, ip netip.Addr) (string, time.Duration) {
	return is.ClearanceFor(fpBind, ip, 0)
}

// ClearanceFor issues a cookie valid for ttl (0 or more than the configured
// clearance: the configured clearance). Borderline passes get short ones.
func (is *Issuer) ClearanceFor(fpBind string, ip netip.Addr, ttl time.Duration) (string, time.Duration) {
	if full := is.Config().ClearanceTTL; ttl <= 0 || ttl > full {
		ttl = full
	}
	now := time.Now()
	var p4, p6 string
	if fam, h := is.prefixHash(ip); fam == 4 {
		p4 = h
	} else if fam == 6 {
		p6 = h
	}
	nb := make([]byte, 8)
	_, _ = rand.Read(nb)
	return is.clearance(hex.EncodeToString(nb), now.Unix(), now.Add(ttl).Unix(), fpBind, p4, p6), ttl
}

// SlotFillWindow: how long after issuance the other address family's slot
// may still be filled (Happy Eyeballs switches early). Afterwards an empty
// slot fails, so one solve can't be spread over a proxy pool.
const SlotFillWindow = 10 * time.Minute

func (is *Issuer) clearance(id string, iat, exp int64, fp, p4, p6 string) string {
	return is.sign("clr", fmt.Sprintf("v2~%s~%d~%d~%s~%s~%s", id, iat, exp, fp, p4, p6))
}

// FPBinding binds a clearance cookie to the client stack (stable JA4,
// HTTP/2 fingerprint, User-Agent), independent of the IP.
func (is *Issuer) FPBinding(ja4, h2, ua string) string {
	sum := sha256.Sum256([]byte("fp\x00" + ja4 + "\x00" + h2 + "\x00" + ua))
	return hex.EncodeToString(sum[:16])
}

// prefixHash returns the address family (4/6, 0 when IP binding is off for
// it) and a hash of the bound prefix.
func (is *Issuer) prefixHash(ip netip.Addr) (int, string) {
	cfg := is.Config()
	ip = ip.Unmap()
	fam, bits := 4, cfg.BindV4Bits
	if ip.Is6() {
		fam, bits = 6, cfg.BindV6Bits
	}
	if bits <= 0 || !ip.IsValid() {
		return 0, ""
	}
	p, err := ip.Prefix(bits)
	if err != nil {
		return 0, ""
	}
	sum := sha256.Sum256([]byte("ip\x00" + p.String()))
	return fam, hex.EncodeToString(sum[:12])
}

// CheckClearance validates a cookie against the client stack and IP. The
// cookie holds one IPv4 and one IPv6 prefix slot: a dual-stack browser that
// switches family fills the empty slot once (refresh is the cookie value to
// set) instead of being challenged again. A filled slot must match. id is
// unique per solved challenge.
func (is *Issuer) CheckClearance(v, fpBind string, ip netip.Addr) (ok bool, refresh, id string) {
	payload, ok := is.open("clr", v)
	if !ok {
		return false, "", ""
	}
	parts := strings.Split(payload, "~")
	if len(parts) != 7 || parts[0] != "v2" {
		return false, "", ""
	}
	id = parts[1]
	iat, err1 := strconv.ParseInt(parts[2], 10, 64)
	exp, err2 := strconv.ParseInt(parts[3], 10, 64)
	now := time.Now().Unix()
	if err1 != nil || err2 != nil || now > exp {
		return false, "", ""
	}
	if subtle.ConstantTimeCompare([]byte(parts[4]), []byte(fpBind)) != 1 {
		return false, "", ""
	}
	p4, p6 := parts[5], parts[6]
	fam, h := is.prefixHash(ip)
	slot := &p4
	if fam == 6 {
		slot = &p6
	}
	switch {
	case fam == 0:
		return true, "", id
	case *slot == "":
		if now-iat > int64(SlotFillWindow/time.Second) {
			return false, "", ""
		}
		*slot = h
		return true, is.clearance(id, iat, exp, parts[4], p4, p6), id
	default:
		return subtle.ConstantTimeCompare([]byte(*slot), []byte(h)) == 1, "", id
	}
}

func safeReturn(p string) string {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") || strings.HasPrefix(p, "/.antibot/") {
		return "/"
	}
	if len(p) > 2048 {
		return "/"
	}
	return p
}
