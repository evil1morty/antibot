// Package feeds downloads external datasets (IP reputation, bot catalogues,
// ASN data, fingerprints), parses them and stores them in SQLite. The list
// of feeds is itself a table (feeds), so sources are data, not code.
package feeds

import (
	"crypto/sha256"
	"encoding/hex"

	"antibot/seeds"
	"bytes"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"
)

// UserAgent identifies feed downloads (no personal data).
const UserAgent = "antibot-feeds/1.0 (self-hosted bot filter)"

// Fetcher downloads feed bodies with conditional requests.
type Fetcher struct {
	Client   *http.Client
	MaxBytes int64
}

// NewFetcher returns a fetcher with sane limits.
func NewFetcher() *Fetcher {
	return &Fetcher{Client: &http.Client{Timeout: 3 * time.Minute}, MaxBytes: 256 << 20}
}

// Fetched is a download result.
type Fetched struct {
	Body         []byte
	NotModified  bool
	ETag         string
	LastModified string
}

// Get downloads url. etag/lastMod enable 304 responses. Gzip bodies are
// decompressed transparently (by magic bytes).
func (f *Fetcher) Get(ctx context.Context, url, etag, lastMod string) (Fetched, error) {
	return f.GetWithHeader(ctx, url, etag, lastMod, "", "")
}

// GetWithHeader is Get with one extra request header (e.g. an API key).
func (f *Fetcher) GetWithHeader(ctx context.Context, url, etag, lastMod, hk, hv string) (Fetched, error) {
	if name, ok := strings.CutPrefix(url, "embed://"); ok {
		b, err := seeds.FS.ReadFile(name)
		if err != nil {
			return Fetched{}, err
		}
		// Content hash as the validator: unchanged binary => 304.
		sum := sha256.Sum256(b)
		tag := hex.EncodeToString(sum[:8])
		if tag == etag {
			return Fetched{NotModified: true, ETag: tag}, nil
		}
		return Fetched{Body: b, ETag: tag}, nil
	}
	if p, ok := strings.CutPrefix(url, "file://"); ok {
		b, err := os.ReadFile(p)
		if err != nil {
			return Fetched{}, err
		}
		st, _ := os.Stat(p)
		mod := ""
		if st != nil {
			mod = st.ModTime().UTC().Format(http.TimeFormat)
		}
		if mod != "" && mod == lastMod {
			return Fetched{NotModified: true, LastModified: mod}, nil
		}
		return Fetched{Body: b, LastModified: mod}, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return Fetched{}, err
	}
	req.Header.Set("User-Agent", UserAgent)
	if hk != "" {
		req.Header.Set(hk, hv)
	}
	if etag != "" {
		req.Header.Set("If-None-Match", etag)
	}
	if lastMod != "" {
		req.Header.Set("If-Modified-Since", lastMod)
	}
	resp, err := f.Client.Do(req)
	if err != nil {
		return Fetched{}, err
	}
	defer resp.Body.Close()
	out := Fetched{ETag: resp.Header.Get("ETag"), LastModified: resp.Header.Get("Last-Modified")}
	if resp.StatusCode == http.StatusNotModified {
		out.NotModified = true
		return out, nil
	}
	if resp.StatusCode != http.StatusOK {
		return out, fmt.Errorf("HTTP %d", resp.StatusCode)
	}
	b, err := io.ReadAll(io.LimitReader(resp.Body, f.MaxBytes+1))
	if err != nil {
		return out, err
	}
	if int64(len(b)) > f.MaxBytes {
		return out, fmt.Errorf("body larger than %d bytes", f.MaxBytes)
	}
	if len(b) > 2 && b[0] == 0x1f && b[1] == 0x8b {
		zr, err := gzip.NewReader(bytes.NewReader(b))
		if err != nil {
			return out, err
		}
		b, err = io.ReadAll(io.LimitReader(zr, f.MaxBytes*4))
		if err != nil {
			return out, err
		}
	}
	out.Body = b
	return out, nil
}
