package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
)

// Everything tunable at runtime lives in SQLite.
type Config struct {
	Listen      string `json:"listen"`
	HTTPListen  string `json:"http_listen"`
	AdminListen string `json:"admin_listen"`
	AdminToken  string `json:"admin_token"`

	Upstream      string `json:"upstream"`
	StaticDir     string `json:"static_dir"`
	StaticCacheMB int    `json:"static_cache_mb"`
	CacheMB       int    `json:"cache_mb"`
	Beacon        bool   `json:"beacon"`

	DataDir string `json:"data_dir"`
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
