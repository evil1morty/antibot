package knownfp

import (
	"strings"
	"testing"
)

func TestOrderConsistent(t *testing.T) {
	chrome := strings.Split("sec-ch-ua,sec-ch-ua-mobile,sec-ch-ua-platform,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,sec-fetch-mode,sec-fetch-user,sec-fetch-dest,accept-encoding,accept-language,priority", ",")
	refs := [][]string{chrome}
	cases := []struct {
		obs  string
		want bool
	}{
		{"sec-ch-ua,sec-ch-ua-mobile,sec-ch-ua-platform,upgrade-insecure-requests,user-agent,accept,sec-fetch-site,sec-fetch-mode,sec-fetch-user,sec-fetch-dest,accept-encoding,accept-language,priority", true},
		// Chrome fetch() order differs from navigation (engine only judges navigations)
		{"sec-ch-ua-platform,user-agent,sec-ch-ua,content-type,sec-ch-ua-mobile,accept,origin,sec-fetch-site,sec-fetch-mode,sec-fetch-dest,referer,accept-encoding,accept-language", false},
		{"sec-ch-ua,user-agent,content-type,accept,origin,sec-fetch-site,sec-fetch-mode,sec-fetch-dest,referer,accept-encoding,accept-language,cookie", true},
		// typical library order
		{"user-agent,accept-encoding,accept,accept-language,sec-ch-ua", false},
		// too few shared headers: not judged
		{"user-agent,accept,x-foo", true},
	}
	for _, c := range cases {
		if got := OrderConsistent(strings.Split(c.obs, ","), refs); got != c.want {
			t.Errorf("%s -> %v, want %v", c.obs, got, c.want)
		}
	}
	if !OrderConsistent([]string{"a", "b"}, nil) {
		t.Error("no references must pass")
	}
}
