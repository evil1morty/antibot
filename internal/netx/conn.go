// Package netx terminates TLS itself so it can fingerprint every connection:
// JA4 from the ClientHello and the HTTP layer from the first decrypted bytes.
//
// The returned connections are plain (already-decrypted) net.Conns, so the
// http.Server serving them must enable UnencryptedHTTP2 to speak h2.
package netx

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"

	"antibot/internal/fp"
	"antibot/internal/tcpfp"
)

// TLSInfo is fixed after the handshake.
type TLSInfo struct {
	JA4     fp.JA4 `json:"ja4"`
	ALPN    string `json:"alpn"` // negotiated
	SNI     string `json:"sni"`
	Version uint16 `json:"version"`
	// Handshake is accept-to-handshake-complete: about one round trip to
	// whoever holds the TLS session, plus both sides' processing.
	Handshake time.Duration `json:"handshake"`
	// TCPRTT is the kernel's smoothed RTT to whoever holds the TCP
	// connection (Linux; 0 elsewhere). A SOCKS/CONNECT proxy ends TCP but
	// not TLS, so Handshake comes out much larger than TCPRTT.
	TCPRTT time.Duration `json:"tcp_rtt"`
}

// State is the per-connection fingerprint record. Fields are published once
// by the reading goroutine and read by handlers through atomic pointers.
type State struct {
	Remote netip.AddrPort
	tls    atomic.Pointer[TLSInfo]
	http   atomic.Pointer[fp.HTTPFingerprint]
	syn    *tcpfp.SYN // set at accept, immutable
	accept time.Time

	// TCPMatch caches the engine's classification of syn.
	TCPMatch atomic.Pointer[tcpfp.Match]
}

// SYN returns the client's parsed TCP SYN (Linux only), or nil.
func (s *State) SYN() *tcpfp.SYN { return s.syn }

// TLS returns the TLS fingerprint, or nil before the handshake finished.
func (s *State) TLS() *TLSInfo { return s.tls.Load() }

// HTTP returns the HTTP-layer fingerprint, or nil if not yet complete.
func (s *State) HTTP() *fp.HTTPFingerprint { return s.http.Load() }

type ctxKey struct{}

// WithState stores s in ctx (use from http.Server.ConnContext).
func WithState(ctx context.Context, c net.Conn) context.Context {
	if cc, ok := c.(*Conn); ok {
		return context.WithValue(ctx, ctxKey{}, cc.st)
	}
	return ctx
}

// FromContext returns the connection state, if any.
func FromContext(ctx context.Context) *State {
	s, _ := ctx.Value(ctxKey{}).(*State)
	return s
}

// helloConn is handed to tls.Server so GetConfigForClient can find the
// connection it is fingerprinting via ClientHelloInfo.Conn.
type helloConn struct {
	net.Conn
	ja4 fp.JA4
	sni string
}

// Listener accepts TCP connections and wraps them in fingerprinting TLS.
// Accept never blocks on client I/O: the handshake runs on first Read, under
// the deadlines the http.Server sets.
type Listener struct {
	net.Listener
	cfg *tls.Config

	// Admit, if set, is asked before any TLS work: open is the number of
	// connections this client (IPv4 address / IPv6 /64) already has. A
	// refused connection is closed without a handshake, so banned clients
	// cost almost nothing.
	Admit func(ip netip.Addr, open int) bool

	mu    sync.Mutex
	open  map[string]int
	hsSem chan struct{}
}

// MaxHandshakes bounds concurrent TLS handshakes; beyond it new
// connections are shed (handshakes are the expensive part of a flood).
const MaxHandshakes = 1024

// ClientKey identifies a client: the address for IPv4, the /64 for IPv6
// (one subscriber gets a whole /64).
func ClientKey(ip netip.Addr) string {
	ip = ip.Unmap()
	if ip.Is6() {
		if p, err := ip.Prefix(64); err == nil {
			return p.String()
		}
	}
	return ip.String()
}

// SetSessionTicketKeys sets the TLS session ticket keys (first encrypts,
// all decrypt), so resumption survives restarts when derived from a
// persistent secret.
func (l *Listener) SetSessionTicketKeys(keys [][32]byte) { l.cfg.SetSessionTicketKeys(keys) }

func (l *Listener) release(key string) {
	l.mu.Lock()
	if l.open[key]--; l.open[key] <= 0 {
		delete(l.open, key)
	}
	l.mu.Unlock()
}

// NewListener wraps inner. cfg must provide certificates; its
// GetConfigForClient, if set, is still called.
func NewListener(inner net.Listener, cfg *tls.Config) *Listener {
	c := cfg.Clone()
	orig := c.GetConfigForClient
	c.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if hc, ok := h.Conn.(*helloConn); ok {
			hc.ja4 = fp.Compute(fp.HelloFromInfo(h))
			hc.sni = h.ServerName
		}
		if orig != nil {
			return orig(h)
		}
		return nil, nil
	}
	if len(c.NextProtos) == 0 {
		c.NextProtos = []string{"h2", "http/1.1"}
	}
	return &Listener{Listener: inner, cfg: c, open: map[string]int{}, hsSem: make(chan struct{}, MaxHandshakes)}
}

// HandshakeTimeout bounds the TLS handshake plus the first request head.
// It is lifted once the first request head arrives, unless the http.Server
// has set its own deadline by then.
const HandshakeTimeout = 10 * time.Second

// Accept implements net.Listener.
func (l *Listener) Accept() (net.Conn, error) {
	for {
		raw, err := l.Listener.Accept()
		if err != nil {
			return nil, err
		}
		st := &State{accept: time.Now()}
		if ap, err := netip.ParseAddrPort(raw.RemoteAddr().String()); err == nil {
			st.Remote = netip.AddrPortFrom(ap.Addr().Unmap(), ap.Port())
		}
		key := ClientKey(st.Remote.Addr())
		l.mu.Lock()
		open := l.open[key]
		l.mu.Unlock()
		if l.Admit != nil && st.Remote.IsValid() && !l.Admit(st.Remote.Addr(), open) {
			_ = raw.Close()
			continue
		}
		l.mu.Lock()
		l.open[key]++
		l.mu.Unlock()
		return l.wrap(raw, st, key), nil
	}
}

func (l *Listener) wrap(raw net.Conn, st *State, key string) net.Conn {
	if b := savedSYN(raw); b != nil {
		if syn, err := tcpfp.Parse(b); err == nil {
			st.syn = syn
		}
	}
	_ = raw.SetDeadline(time.Now().Add(HandshakeTimeout))
	hc := &helloConn{Conn: raw}
	return &Conn{tc: tls.Server(hc, l.cfg), hc: hc, st: st, sn: &fp.Sniffer{}, l: l, key: key}
}

// Conn is a server-side TLS connection that records fingerprints. It
// deliberately does not expose ConnectionState: net/http must treat it as a
// plain connection so it serves h2 via UnencryptedHTTP2. It has a single
// reader (the http.Server), so the sniffer needs no locking.
type Conn struct {
	tc *tls.Conn
	hc *helloConn
	st *State
	hs bool
	sn *fp.Sniffer

	l      *Listener
	key    string
	closed sync.Once

	dmu       sync.Mutex
	userRead  bool // someone else set a read deadline
	userWrite bool
}

// State returns the connection's fingerprint record.
func (c *Conn) State() *State { return c.st }

func (c *Conn) Read(p []byte) (int, error) {
	if !c.hs {
		if c.l != nil {
			select {
			case c.l.hsSem <- struct{}{}:
			default:
				return 0, errShed
			}
		}
		err := c.tc.HandshakeContext(context.Background())
		if c.l != nil {
			<-c.l.hsSem
		}
		if err != nil {
			return 0, err
		}
		cs := c.tc.ConnectionState()
		c.st.tls.Store(&TLSInfo{JA4: c.hc.ja4, ALPN: cs.NegotiatedProtocol, SNI: c.hc.sni, Version: cs.Version,
			Handshake: time.Since(c.st.accept), TCPRTT: tcpRTT(c.hc.Conn)})
		c.hs = true
	}
	n, err := c.tc.Read(p)
	if n > 0 && c.sn != nil {
		if r, done := c.sn.Feed(p[:n]); done {
			if r != nil {
				c.st.http.Store(r)
			}
			c.sn = nil
			c.liftHandshakeDeadline()
		}
	}
	return n, err
}

func (c *Conn) liftHandshakeDeadline() {
	c.dmu.Lock()
	defer c.dmu.Unlock()
	if !c.userRead {
		_ = c.tc.SetReadDeadline(time.Time{})
	}
	if !c.userWrite {
		_ = c.tc.SetWriteDeadline(time.Time{})
	}
}

func (c *Conn) Write(p []byte) (int, error) { return c.tc.Write(p) }
func (c *Conn) Close() error {
	c.closed.Do(func() {
		if c.l != nil {
			c.l.release(c.key)
		}
	})
	return c.tc.Close()
}

var errShed = errors.New("netx: too many concurrent TLS handshakes")

func (c *Conn) LocalAddr() net.Addr  { return c.tc.LocalAddr() }
func (c *Conn) RemoteAddr() net.Addr { return c.tc.RemoteAddr() }

func (c *Conn) SetDeadline(t time.Time) error {
	c.dmu.Lock()
	defer c.dmu.Unlock()
	c.userRead, c.userWrite = true, true
	return c.tc.SetDeadline(t)
}

func (c *Conn) SetReadDeadline(t time.Time) error {
	c.dmu.Lock()
	defer c.dmu.Unlock()
	c.userRead = true
	return c.tc.SetReadDeadline(t)
}

func (c *Conn) SetWriteDeadline(t time.Time) error {
	c.dmu.Lock()
	defer c.dmu.Unlock()
	c.userWrite = true
	return c.tc.SetWriteDeadline(t)
}
