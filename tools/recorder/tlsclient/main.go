// Records every bogdanfinn/tls-client profile against fpcapture.
// Run: go mod tidy && go run . (capture.test -> 127.0.0.1, no proxy)
package main

import (
	"fmt"
	"io"
	"sort"

	http "github.com/bogdanfinn/fhttp"
	tls_client "github.com/bogdanfinn/tls-client"
	"github.com/bogdanfinn/tls-client/profiles"
)

func main() {
	names := make([]string, 0, len(profiles.MappedTLSClients))
	for n := range profiles.MappedTLSClients {
		names = append(names, n)
	}
	sort.Strings(names)
	for _, n := range names {
		c, err := tls_client.NewHttpClient(tls_client.NewNoopLogger(),
			tls_client.WithClientProfile(profiles.MappedTLSClients[n]),
			tls_client.WithInsecureSkipVerify(), tls_client.WithTimeoutSeconds(20))
		if err != nil {
			fmt.Println(n, "FAIL", err)
			continue
		}
		req, _ := http.NewRequest(http.MethodGet, "https://capture.test:8443/r?label=tls-client-"+n, nil)
		resp, err := c.Do(req)
		if err != nil {
			fmt.Println(n, "FAIL", err)
			continue
		}
		io.Copy(io.Discard, resp.Body)
		resp.Body.Close()
		fmt.Println(n, "OK")
	}
}
