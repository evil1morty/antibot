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
	"math/bits"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

type Config struct {
	Difficulty     int
	TokenTTL       time.Duration
	ClearanceTTL   time.Duration
	BindV4Bits     int
	BindV6Bits     int
	SignalFailAt   int
	MinSolveMillis int
}

type Issuer struct {
	key []byte
	cfg atomic.Pointer[Config]

	mu   sync.Mutex
	used map[string]time.Time
}

func NewIssuer(key []byte, cfg Config) (*Issuer, error) {
	if len(key) < 32 {
		return nil, errors.New("challenge: key must be at least 32 bytes")
	}
	is := &Issuer{key: key, used: map[string]time.Time{}}
	is.SetConfig(cfg)
	return is, nil
}

func (is *Issuer) SetConfig(cfg Config) { is.cfg.Store(&cfg) }

func (is *Issuer) Config() Config { return *is.cfg.Load() }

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
	Button bool   `json:"k,omitempty"`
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

func (is *Issuer) Issue(bind, ret string) (tok string, difficulty int) {
	return is.IssueHarder(bind, ret, 0)
}

func (is *Issuer) IssueHarder(bind, ret string, extraBits int) (tok string, difficulty int) {
	return is.issue(bind, ret, extraBits, false)
}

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

type Submission struct {
	Token   string  `json:"t"`
	Counter string  `json:"c"`
	Signals Signals `json:"s"`
	Probe   string  `json:"p"`
}

type Result struct {
	OK      bool     `json:"ok"`
	Return  string   `json:"return,omitempty"`
	Score   int      `json:"score"`
	Reasons []string `json:"reasons,omitempty"`
	Fatal   string   `json:"fatal,omitempty"`
	Button  bool     `json:"-"`
}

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
		if len(is.used) >= maxUsed { // under a flood, refuse rather than grow
			return false
		}
	}
	is.used[nonce] = exp
	return true
}

const maxUsed = 200000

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

func safeReturn(p string) string {
	if !strings.HasPrefix(p, "/") || strings.HasPrefix(p, "//") || strings.HasPrefix(p, "/\\") || strings.HasPrefix(p, "/.antibot/") {
		return "/"
	}
	if len(p) > 2048 {
		return "/"
	}
	return p
}
