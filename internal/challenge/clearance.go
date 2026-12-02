package challenge

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"fmt"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// CookieName is the clearance cookie.
const CookieName = "__ab_clr"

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
