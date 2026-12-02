// Package static serves a site directory: no directory listings, ETags on
// every file (so revisits get 304s), and text assets compressed once per
// file version (brotli and gzip) and kept in memory within a byte budget.
package static

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/andybalholm/brotli"
)

// Files larger than this are served uncompressed (streamed from disk).
const maxCompress = 8 << 20

var compressible = map[string]bool{
	".html": true, ".htm": true, ".css": true, ".js": true, ".mjs": true, ".json": true,
	".svg": true, ".xml": true, ".txt": true, ".md": true, ".map": true, ".webmanifest": true,
	".ico": true, ".wasm": true, ".csv": true, ".ttf": true, ".otf": true, ".eot": true, ".rss": true, ".atom": true,
}

type entry struct {
	mod    time.Time
	size   int64
	inj    string // injection this entry was built with
	ctype  string
	raw    []byte // identity body, kept only when HTML was injected
	gz, br []byte // nil: not worth compressing
}

func (e *entry) bytes() int64 { return int64(len(e.gz) + len(e.br) + len(e.raw)) }

// Options configures a Handler.
type Options struct {
	// Inject returns snippets added to every HTML page: head goes before
	// </head>, body before the last </body>. It runs per request, so keep it cheap.
	Inject func() (head, body string)
}

// Handler serves root. Safe for concurrent use.
type Handler struct {
	fs     http.FileSystem
	files  http.Handler
	budget int64
	opt    Options

	mu       sync.Mutex
	cache    map[string]*entry
	used     int64
	inflight map[string]chan struct{}
}

// New serves dir, keeping at most budget bytes of compressed bodies.
func New(dir string, budget int64, opt Options) *Handler {
	fs := noListing{http.Dir(dir)}
	return &Handler{fs: fs, files: http.FileServer(fs), budget: budget, opt: opt,
		cache: map[string]*entry{}, inflight: map[string]chan struct{}{}}
}

// noListing hides directories without an index.html (no file listings).
type noListing struct{ fs http.FileSystem }

func (n noListing) Open(name string) (http.File, error) {
	f, err := n.fs.Open(name)
	if err != nil {
		return nil, err
	}
	if st, err := f.Stat(); err == nil && st.IsDir() {
		idx, err := n.fs.Open(strings.TrimSuffix(name, "/") + "/index.html")
		if err != nil {
			f.Close()
			return nil, os.ErrNotExist
		}
		idx.Close()
	}
	return f, nil
}

func (h *Handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		h.files.ServeHTTP(w, r)
		return
	}
	upath := r.URL.Path
	if !strings.HasPrefix(upath, "/") {
		upath = "/" + upath
	}
	name := path.Clean(upath)
	if strings.HasSuffix(upath, "/index.html") { // FileServer redirects these
		h.files.ServeHTTP(w, r)
		return
	}
	if strings.HasSuffix(upath, "/") {
		name = path.Join(name, "index.html")
	}
	f, err := h.fs.Open(name)
	if err != nil {
		h.files.ServeHTTP(w, r) // its 404 / redirect handling
		return
	}
	st, err := f.Stat()
	f.Close()
	if err != nil || st.IsDir() {
		h.files.ServeHTTP(w, r)
		return
	}
	// Weak validator from size+mtime: cheap, and lets FileServer answer
	// If-None-Match with 304.
	tag := fmt.Sprintf(`"%x-%x`, st.Size(), st.ModTime().UnixNano())
	ext := strings.ToLower(filepath.Ext(name))
	inj := ""
	if (ext == ".html" || ext == ".htm") && h.opt.Inject != nil && st.Size() <= maxCompress {
		if head, body := h.opt.Inject(); head != "" || body != "" {
			inj = head + "\x00" + body
			sum := sha256.Sum256([]byte(inj))
			tag += "-" + hex.EncodeToString(sum[:4])
		}
	}
	if inj == "" && (!compressible[ext] || st.Size() < 256 || st.Size() > maxCompress) {
		w.Header().Set("ETag", tag+`"`)
		h.files.ServeHTTP(w, r)
		return
	}
	w.Header().Add("Vary", "Accept-Encoding")
	enc := pickEncoding(r.Header.Get("Accept-Encoding"))
	var e *entry
	if enc != "" || inj != "" {
		e = h.entry(name, st, inj)
	}
	var body []byte
	switch {
	case e != nil && enc == "br" && e.br != nil:
		body = e.br
	case e != nil && e.gz != nil && (enc == "gzip" || enc == "br"):
		body, enc = e.gz, "gzip"
	case e != nil && e.raw != nil: // injected HTML, identity
		body, enc = e.raw, ""
	default:
		w.Header().Set("ETag", tag+`"`)
		h.files.ServeHTTP(w, r)
		return
	}
	if enc != "" {
		w.Header().Set("Content-Encoding", enc)
		tag += "-" + enc
	}
	w.Header().Set("Content-Type", e.ctype)
	w.Header().Set("ETag", tag+`"`)
	http.ServeContent(w, r, name, st.ModTime(), bytes.NewReader(body))
}

// pickEncoding prefers br, then gzip; "q=0" excludes a coding.
func pickEncoding(ae string) string {
	br, gz := false, false
	for _, part := range strings.Split(strings.ToLower(ae), ",") {
		coding, params, _ := strings.Cut(strings.TrimSpace(part), ";")
		if q := strings.ReplaceAll(params, " ", ""); q == "q=0" || q == "q=0.0" || q == "q=0.00" || q == "q=0.000" {
			continue
		}
		switch strings.TrimSpace(coding) {
		case "br":
			br = true
		case "gzip":
			gz = true
		}
	}
	switch {
	case br:
		return "br"
	case gz:
		return "gzip"
	}
	return ""
}

// entry returns the compressed forms of name for its current version,
// compressing once (concurrent requests wait for the first).
func (h *Handler) entry(name string, st os.FileInfo, inj string) *entry {
	for {
		h.mu.Lock()
		if e, ok := h.cache[name]; ok && e.mod.Equal(st.ModTime()) && e.size == st.Size() && e.inj == inj {
			h.mu.Unlock()
			return e
		}
		if ch, ok := h.inflight[name]; ok {
			h.mu.Unlock()
			<-ch
			continue
		}
		ch := make(chan struct{})
		h.inflight[name] = ch
		h.mu.Unlock()

		e := h.build(name, st, inj)

		h.mu.Lock()
		delete(h.inflight, name)
		close(ch)
		if old, ok := h.cache[name]; ok {
			h.used -= old.bytes()
			delete(h.cache, name)
		}
		if e != nil && e.bytes() <= h.budget {
			for k, v := range h.cache { // random eviction until it fits
				if h.used+e.bytes() <= h.budget {
					break
				}
				h.used -= v.bytes()
				delete(h.cache, k)
			}
			h.cache[name] = e
			h.used += e.bytes()
		}
		h.mu.Unlock()
		return e
	}
}

func (h *Handler) build(name string, st os.FileInfo, inj string) *entry {
	f, err := h.fs.Open(name)
	if err != nil {
		return nil
	}
	raw, err := io.ReadAll(io.LimitReader(f, maxCompress+1))
	f.Close()
	if err != nil || int64(len(raw)) != st.Size() { // changed while reading
		return nil
	}
	e := &entry{mod: st.ModTime(), size: st.Size(), inj: inj}
	if e.ctype = mime.TypeByExtension(filepath.Ext(name)); e.ctype == "" {
		e.ctype = http.DetectContentType(raw)
	}
	if inj != "" {
		head, body, _ := strings.Cut(inj, "\x00")
		raw = injectHTML(raw, head, body)
		e.raw = raw
	}
	level := brotli.BestCompression
	if len(raw) > 1<<20 {
		level = 9 // q11 is slow on large files
	}
	var b bytes.Buffer
	bw := brotli.NewWriterLevel(&b, level)
	bw.Write(raw)
	bw.Close()
	if b.Len() < len(raw)*9/10 {
		e.br = bytes.Clone(b.Bytes())
	}
	b.Reset()
	gw, _ := gzip.NewWriterLevel(&b, gzip.BestCompression)
	gw.Write(raw)
	gw.Close()
	if b.Len() < len(raw)*9/10 {
		e.gz = bytes.Clone(b.Bytes())
	}
	return e
}

// injectHTML puts head before the first </head> (or at the start) and body
// before the last </body> (or at the end), case-insensitively.
func injectHTML(page []byte, head, body string) []byte {
	low := bytes.ToLower(page)
	out := make([]byte, 0, len(page)+len(head)+len(body))
	hi := bytes.Index(low, []byte("</head>"))
	bi := bytes.LastIndex(low, []byte("</body>"))
	switch {
	case head == "":
	case hi >= 0:
		out = append(out, page[:hi]...)
		out = append(out, head...)
		page, low, bi = page[hi:], low[hi:], bi-hi
	default:
		out = append(out, head...)
	}
	if body != "" && bi >= 0 {
		out = append(out, page[:bi]...)
		out = append(out, body...)
		return append(out, page[bi:]...)
	}
	out = append(out, page...)
	return append(out, body...)
}
