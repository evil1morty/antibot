package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
)

// Config is the bootstrap file. Everything tunable at runtime is in SQLite.
type Config struct {
	Listen      string `json:"listen"`       // ":443"
	HTTPListen  string `json:"http_listen"`  // ":80" (redirect + ACME); "" = off
	AdminListen string `json:"admin_listen"` // "127.0.0.1:9090"; "" = off
	AdminToken  string `json:"admin_token"`

	Upstream      string `json:"upstream"`        // backend URL (or set static_dir)
	StaticDir     string `json:"static_dir"`      // directory to serve instead of an upstream
	StaticCacheMB int    `json:"static_cache_mb"` // compressed-asset memory budget (default 64)
	CacheMB       int    `json:"cache_mb"`        // upstream response cache (default 64, -1 = off)
	Beacon        bool   `json:"beacon"`          // upstream pages include <script src="/.antibot/b.js" defer> (static_dir: automatic)

	DataDir string `json:"data_dir"` // db, secret, caches
	TLS     struct {
		CertFile      string   `json:"cert_file"`
		KeyFile       string   `json:"key_file"`
		AutocertHosts []string `json:"autocert_hosts"`
		AutocertEmail string   `json:"autocert_email"`
		SelfSigned    bool     `json:"self_signed"` // dev only
	} `json:"tls"`
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var c Config
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	if c.Listen == "" {
		c.Listen = ":443"
	}
	if c.DataDir == "" {
		c.DataDir = "data"
	}
	if c.StaticCacheMB == 0 {
		c.StaticCacheMB = 64
	}
	if c.CacheMB == 0 {
		c.CacheMB = 64
	}
	if (c.Upstream == "") == (c.StaticDir == "") {
		return nil, errors.New("set exactly one of upstream or static_dir")
	}
	return &c, nil
}

func isLoopback(addr string) bool {
	h, _, err := net.SplitHostPort(addr)
	if err != nil {
		return false
	}
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
