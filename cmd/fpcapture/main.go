// Command fpcapture is a TLS server that records each client's JA4, JA3,
// HTTP/2 fingerprint and header order with a label (?label=...) into
// records.jsonl. It uses the same fp package as the proxy, so recordings
// match what production computes. Used by tools/recorder.
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"flag"
	"log"
	"math/big"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"sync"
	"time"

	"antibot/internal/fp"
)

type helloConn struct {
	net.Conn
	ja4 fp.JA4
	sni string
}

type conn struct {
	tc *tls.Conn
	hc *helloConn
	hs bool
	sn *fp.Sniffer
	mu sync.Mutex
	h  *fp.HTTPFingerprint
	cs tls.ConnectionState
}

// plain hides ConnectionState so net/http serves h2 via UnencryptedHTTP2.
type plain struct{ c *conn }

func (p plain) Read(b []byte) (int, error) {
	c := p.c
	if !c.hs {
		if err := c.tc.HandshakeContext(context.Background()); err != nil {
			return 0, err
		}
		c.cs, c.hs = c.tc.ConnectionState(), true
	}
	n, err := c.tc.Read(b)
	if n > 0 && c.sn != nil {
		if r, done := c.sn.Feed(b[:n]); done {
			c.mu.Lock()
			c.h = r
			c.mu.Unlock()
			c.sn = nil
		}
	}
	return n, err
}
func (p plain) Write(b []byte) (int, error)        { return p.c.tc.Write(b) }
func (p plain) Close() error                       { return p.c.tc.Close() }
func (p plain) LocalAddr() net.Addr                { return p.c.tc.LocalAddr() }
func (p plain) RemoteAddr() net.Addr               { return p.c.tc.RemoteAddr() }
func (p plain) SetDeadline(t time.Time) error      { return p.c.tc.SetDeadline(t) }
func (p plain) SetReadDeadline(t time.Time) error  { return p.c.tc.SetReadDeadline(t) }
func (p plain) SetWriteDeadline(t time.Time) error { return p.c.tc.SetWriteDeadline(t) }

type listener struct {
	net.Listener
	cfg *tls.Config
}

func (l listener) Accept() (net.Conn, error) {
	raw, err := l.Listener.Accept()
	if err != nil {
		return nil, err
	}
	hc := &helloConn{Conn: raw}
	return plain{&conn{tc: tls.Server(hc, l.cfg), hc: hc, sn: &fp.Sniffer{}}}, nil
}

type ctxKey struct{}

// certs creates a throwaway CA (written to dir/ca.pem for browsers to
// trust) and a leaf for capture.test.
func certs(dir string) (tls.Certificate, error) {
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, err
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fpcapture CA"},
		NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(30 * 24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caDER, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	caCert, _ := x509.ParseCertificate(caDER)
	if err := os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o644); err != nil {
		return tls.Certificate{}, err
	}
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "capture.test"},
		DNSNames: []string{"capture.test"}, NotBefore: time.Now().Add(-24 * time.Hour), NotAfter: time.Now().Add(29 * 24 * time.Hour),
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	der, err := x509.CreateCertificate(rand.Reader, leaf, caCert, &key.PublicKey, caKey)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der, caDER}, PrivateKey: key}, nil
}

func main() {
	addr := flag.String("addr", "127.0.0.1:8443", "listen address")
	dir := flag.String("dir", ".", "output directory (ca.pem, records.jsonl)")
	flag.Parse()

	cert, err := certs(*dir)
	if err != nil {
		log.Fatal(err)
	}
	cfg := &tls.Config{Certificates: []tls.Certificate{cert}, NextProtos: []string{"h2", "http/1.1"}}
	cfg.GetConfigForClient = func(h *tls.ClientHelloInfo) (*tls.Config, error) {
		if hc, ok := h.Conn.(*helloConn); ok {
			hc.ja4 = fp.Compute(fp.HelloFromInfo(h))
			hc.sni = h.ServerName
		}
		return nil, nil
	}
	out, err := os.OpenFile(filepath.Join(*dir, "records.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o644)
	if err != nil {
		log.Fatal(err)
	}
	var wmu sync.Mutex
	h := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if c, _ := r.Context().Value(ctxKey{}).(*conn); r.URL.Path == "/r" && c != nil {
			c.mu.Lock()
			hf := c.h
			c.mu.Unlock()
			b, _ := json.Marshal(map[string]any{"label": r.URL.Query().Get("label"), "ua": r.UserAgent(),
				"tls": c.hc.ja4, "sni": c.hc.sni, "alpn": c.cs.NegotiatedProtocol, "http": hf,
				"at": time.Now().UTC().Format(time.RFC3339)})
			wmu.Lock()
			out.Write(append(b, '\n'))
			wmu.Unlock()
		}
		w.Header().Set("Content-Type", "text/html")
		w.Write([]byte("<!doctype html><title>ok</title>ok"))
	})
	var protos http.Protocols
	protos.SetHTTP1(true)
	protos.SetUnencryptedHTTP2(true)
	srv := &http.Server{Handler: h, Protocols: &protos, ReadHeaderTimeout: 10 * time.Second,
		ConnContext: func(ctx context.Context, nc net.Conn) context.Context {
			if p, ok := nc.(plain); ok {
				return context.WithValue(ctx, ctxKey{}, p.c)
			}
			return ctx
		}}
	ln, err := net.Listen("tcp", *addr)
	if err != nil {
		log.Fatal(err)
	}
	log.Printf("fpcapture listening on %s (dir %s)", *addr, *dir)
	log.Fatal(srv.Serve(listener{ln, cfg}))
}
