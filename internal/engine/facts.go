package engine

import (
	"net/http"
	"net/netip"
	"sync/atomic"

	"antibot/internal/asn"
	"antibot/internal/netx"
	"antibot/internal/tcpfp"
	"antibot/internal/ua"
)

type facts struct {
	ip     netip.Addr
	tls    *netx.TLSInfo
	http   *httpFP
	ua     ua.Info
	uaRaw  string
	ja4    string // stable JA4
	h2     string // Akamai fingerprint or ""
	asn    asn.Info
	family ua.Family
	st     *netx.State
	tcp    *tcpfp.Match
	cc     string
}

type httpFP struct {
	proto, akamai, pseudo string
	partial               bool
	headerOrder           []string
	fetchMode             string
}

func (e *Engine) gather(r *http.Request) facts {
	f := facts{uaRaw: r.UserAgent()}
	if len(f.uaRaw) > maxUA { // real UAs are < 512 bytes; bound all UA work
		f.uaRaw = f.uaRaw[:maxUA]
	}
	f.ua = ua.Parse(f.uaRaw)
	if st := netx.FromContext(r.Context()); st != nil {
		f.st = st
		f.ip = st.Remote.Addr()
		f.tls = st.TLS()
		if h := st.HTTP(); h != nil {
			f.http = &httpFP{proto: h.Proto, akamai: h.Akamai, pseudo: h.PseudoOrder, partial: h.Partial, headerOrder: h.HeaderOrder, fetchMode: h.FetchMode}
		}
	}
	if !f.ip.IsValid() {
		if ap, err := netip.ParseAddrPort(r.RemoteAddr); err == nil {
			f.ip = ap.Addr().Unmap()
		}
	}
	if f.tls != nil {
		f.ja4 = f.tls.JA4.Stable
	}
	if f.http != nil {
		f.h2 = f.http.akamai
	}
	if d := e.Data(); d != nil && publicIP(f.ip) {
		f.asn = d.ASN.Lookup(f.ip)
		f.cc = d.Geo.Country(f.ip)
		if f.st != nil && f.st.SYN() != nil && e.Store.Rules().Settings.TCPFingerprinting {
			m := f.st.TCPMatch.Load()
			if m == nil {
				mm := d.TCP.Classify(f.st.SYN())
				f.st.TCPMatch.Store(&mm)
				m = &mm
			}
			f.tcp = m
		}
	}
	return f
}

const maxUA = 1024

func ja3Of(f facts) string {
	if f.tls == nil {
		return ""
	}
	return f.tls.JA4.JA3
}

func ja4rOf(f facts) string {
	if f.tls == nil {
		return ""
	}
	return f.tls.JA4.Raw
}

// publicIP reports whether ip is a routable internet address.
func publicIP(ip netip.Addr) bool {
	ip = ip.Unmap()
	return ip.IsValid() && !ip.IsLoopback() && !ip.IsPrivate() && !ip.IsLinkLocalUnicast() &&
		!ip.IsUnspecified() && !ip.IsMulticast() && !(ip.Is4() && ip.As4()[0] == 100 && ip.As4()[1]&0xc0 == 64) // 100.64/10 CGNAT
}

var privateWarned atomic.Bool

// warnPrivate logs once when traffic arrives from non-public addresses:
// usually a proxy/load balancer in front, which hides real client IPs (and
// their TLS/TCP fingerprints) from antibot.
func (e *Engine) warnPrivate(ip netip.Addr) {
	if !publicIP(ip) && ip.IsValid() && !ip.IsLoopback() && privateWarned.CompareAndSwap(false, true) {
		e.Log.Warn("requests from a private address: is a proxy/load balancer in front of antibot? It must receive client connections directly", "ip", ip.String())
	}
}

// clientKey identifies a client for rate limits, the penalty box and bans:
// the address for IPv4, the /64 for IPv6 (one subscriber gets a whole /64,
// so per-address keys would let a single client rotate around every limit).
func clientKey(ip netip.Addr) string { return netx.ClientKey(ip) }
