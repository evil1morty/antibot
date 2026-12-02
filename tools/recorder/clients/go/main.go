// Records Go net/http (HTTP/2 and HTTP/1.1) against fpcapture.
package main

import (
	"crypto/tls"
	"io"
	"net/http"
	"os"
)

func get(label string, c *http.Client) {
	resp, err := c.Get("https://capture.test:8443/r?label=" + label)
	if err != nil {
		println(label, "FAIL", err.Error())
		return
	}
	io.Copy(io.Discard, resp.Body)
	resp.Body.Close()
	println(label, "OK")
}

func main() {
	for _, k := range []string{"HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"} {
		os.Unsetenv(k)
	}
	h2 := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}, ForceAttemptHTTP2: true}
	get("lib-go-nethttp-h2", &http.Client{Transport: h2})
	h1 := &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true},
		TLSNextProto: map[string]func(string, *tls.Conn) http.RoundTripper{}}
	get("lib-go-nethttp-h1", &http.Client{Transport: h1})
}
