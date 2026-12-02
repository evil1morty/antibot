package main

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"

	"golang.org/x/crypto/acme/autocert"

	"antibot/internal/netx"
)

func tlsConfig(cfg *Config) (*tls.Config, http.Handler, error) {
	redirect := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := r.Host
		if h, _, err := net.SplitHostPort(host); err == nil {
			host = h
		}
		http.Redirect(w, r, "https://"+host+r.URL.RequestURI(), http.StatusMovedPermanently)
	})
	base := &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"h2", "http/1.1"}}
	switch {
	case len(cfg.TLS.AutocertHosts) > 0:
		m := &autocert.Manager{
			Prompt:     autocert.AcceptTOS,
			HostPolicy: autocert.HostWhitelist(cfg.TLS.AutocertHosts...),
			Cache:      autocert.DirCache(filepath.Join(cfg.DataDir, "certs")),
			Email:      cfg.TLS.AutocertEmail,
		}
		base.GetCertificate = m.GetCertificate
		base.NextProtos = append(base.NextProtos, "acme-tls/1")
		return base, m.HTTPHandler(redirect), nil
	case cfg.TLS.CertFile != "":
		c, err := tls.LoadX509KeyPair(cfg.TLS.CertFile, cfg.TLS.KeyFile)
		if err != nil {
			return nil, nil, err
		}
		base.Certificates = []tls.Certificate{c}
		return base, redirect, nil
	case cfg.TLS.SelfSigned:
		c, err := selfSigned()
		if err != nil {
			return nil, nil, err
		}
		base.Certificates = []tls.Certificate{c}
		return base, redirect, nil
	}
	return nil, nil, errors.New("tls: set cert_file/key_file, autocert_hosts, or self_signed")
}

func loadSecret(path string) ([]byte, error) {
	if b, err := os.ReadFile(path); err == nil {
		k, err := hex.DecodeString(strings.TrimSpace(string(b)))
		if err != nil || len(k) < 32 {
			return nil, fmt.Errorf("%s: need >= 32 hex-encoded bytes", path)
		}
		return k, nil
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	k := make([]byte, 32)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, os.WriteFile(path, []byte(hex.EncodeToString(k)), 0o600)
}

// rotateTicketKeys derives TLS session ticket keys from the persistent
// secret, one per UTC day (today's encrypts; yesterday's still decrypts).
// Resumption then survives restarts: returning visitors skip the full
// handshake. JA4 is unaffected (the stable JA4 ignores the PSK extension).
func rotateTicketKeys(ctx context.Context, l *netx.Listener, secret []byte) {
	key := func(day int64) [32]byte {
		m := hmac.New(sha256.New, secret)
		fmt.Fprintf(m, "tls-ticket\x00%d", day)
		var k [32]byte
		copy(k[:], m.Sum(nil))
		return k
	}
	set := func() int64 {
		d := time.Now().UTC().Unix() / 86400
		l.SetSessionTicketKeys([][32]byte{key(d), key(d - 1)})
		return d
	}
	cur := set()
	t := time.NewTicker(time.Minute)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			if time.Now().UTC().Unix()/86400 != cur {
				cur = set()
			}
		}
	}
}
