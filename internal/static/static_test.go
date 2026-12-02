package static

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/andybalholm/brotli"
)

func get(h http.Handler, path string, hdr map[string]string) *httptest.ResponseRecorder {
	r := httptest.NewRequest(http.MethodGet, path, nil)
	for k, v := range hdr {
		r.Header.Set(k, v)
	}
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	return w
}

func TestStatic(t *testing.T) {
	dir := t.TempDir()
	page := "<!doctype html><title>x</title>" + strings.Repeat("<p>portfolio project text</p>", 200)
	os.WriteFile(filepath.Join(dir, "index.html"), []byte(page), 0o644)
	os.MkdirAll(filepath.Join(dir, "private"), 0o755)
	os.WriteFile(filepath.Join(dir, "private", "notes.txt"), []byte("x"), 0o644)
	os.WriteFile(filepath.Join(dir, "photo.jpg"), bytes.Repeat([]byte{1}, 4096), 0o644)
	h := New(dir, 1<<20, Options{})

	w := get(h, "/", map[string]string{"Accept-Encoding": "gzip, deflate, br, zstd"})
	if w.Code != 200 || w.Header().Get("Content-Encoding") != "br" || !strings.Contains(w.Header().Get("Content-Type"), "text/html") {
		t.Fatalf("br: %d %v", w.Code, w.Header())
	}
	plain, _ := io.ReadAll(brotli.NewReader(w.Body))
	if string(plain) != page || w.Body.Len() >= len(page)/2 {
		t.Fatalf("brotli body wrong or not smaller")
	}
	tag := w.Header().Get("ETag")

	w = get(h, "/", map[string]string{"Accept-Encoding": "gzip"})
	zr, err := gzip.NewReader(w.Body)
	if err != nil || w.Header().Get("Content-Encoding") != "gzip" {
		t.Fatalf("gzip: %v %v", err, w.Header())
	}
	if b, _ := io.ReadAll(zr); string(b) != page {
		t.Fatal("gzip body wrong")
	}

	if w = get(h, "/", nil); w.Header().Get("Content-Encoding") != "" || w.Body.String() != page || w.Header().Get("Vary") != "Accept-Encoding" {
		t.Fatalf("identity: %v", w.Header())
	}
	if w = get(h, "/", map[string]string{"Accept-Encoding": "br", "If-None-Match": tag}); w.Code != 304 {
		t.Fatalf("revalidation: %d", w.Code)
	}
	if w = get(h, "/private/", nil); w.Code != 404 {
		t.Fatalf("listing: %d", w.Code)
	}
	if w = get(h, "/photo.jpg", map[string]string{"Accept-Encoding": "br"}); w.Header().Get("Content-Encoding") != "" || w.Header().Get("ETag") == "" {
		t.Fatalf("jpg must not be compressed but must have an ETag: %v", w.Header())
	}
	if w = get(h, "/index.html", nil); w.Code != http.StatusMovedPermanently {
		t.Fatalf("index.html redirect: %d", w.Code)
	}

	// A new file version is recompressed.
	page2 := page + "<p>updated</p>"
	os.WriteFile(filepath.Join(dir, "index.html"), []byte(page2), 0o644)
	os.Chtimes(filepath.Join(dir, "index.html"), time.Now().Add(time.Minute), time.Now().Add(time.Minute))
	w = get(h, "/", map[string]string{"Accept-Encoding": "br"})
	if b, _ := io.ReadAll(brotli.NewReader(w.Body)); string(b) != page2 || w.Header().Get("ETag") == tag {
		t.Fatal("stale compressed body after file change")
	}
}

func TestPickEncoding(t *testing.T) {
	for in, want := range map[string]string{"gzip, br": "br", "gzip": "gzip", "br;q=0, gzip": "gzip", "identity": "", "": "", "BR": "br"} {
		if got := pickEncoding(in); got != want {
			t.Errorf("%q: %q want %q", in, got, want)
		}
	}
}

func TestInjection(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "index.html"), []byte("<html><HEAD><title>x</title></HEAD><body><p>hi</p></BODY></html>"), 0o644)
	os.WriteFile(filepath.Join(dir, "app.js"), []byte(strings.Repeat("var a=1;", 100)), 0o644)
	hp := "/trap/"
	h := New(dir, 1<<20, Options{Inject: func() (string, string) { return "<script src=/b.js></script>", "<a href=" + hp + ">x</a>" }})
	want := "<html><HEAD><title>x</title><script src=/b.js></script></HEAD><body><p>hi</p><a href=/trap/>x</a></BODY></html>"
	w := get(h, "/", nil)
	if w.Body.String() != want || w.Header().Get("Content-Encoding") != "" {
		t.Fatalf("identity: %q", w.Body.String())
	}
	tag := w.Header().Get("ETag")
	w = get(h, "/", map[string]string{"Accept-Encoding": "br"})
	if b, _ := io.ReadAll(brotli.NewReader(w.Body)); w.Header().Get("Content-Encoding") == "br" && string(b) != want {
		t.Fatalf("br body: %q", b)
	}
	if w := get(h, "/app.js", nil); strings.Contains(w.Body.String(), "script") {
		t.Fatal("non-HTML injected")
	}
	hp = "/other/" // injection changed: new body and ETag
	if w := get(h, "/", nil); !strings.Contains(w.Body.String(), "/other/") || w.Header().Get("ETag") == tag {
		t.Fatalf("stale injection: %q", w.Body.String())
	}
	if got := string(injectHTML([]byte("<p>no structure</p>"), "<s>", "<b>")); got != "<s><p>no structure</p><b>" {
		t.Fatalf("no head/body: %q", got)
	}
}
