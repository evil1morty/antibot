package ua

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"testing"

	"github.com/evil1morty/antibot/seeds"
)

func TestParse(t *testing.T) {
	cases := []struct {
		ua   string
		want Info
	}{
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36",
			Info{Family: Chromium, Browser: "chrome", Major: 142, EngineMajor: 142, OS: "Windows"}},
		{"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Mobile Safari/537.36",
			Info{Family: Chromium, Browser: "chrome", Major: 142, EngineMajor: 142, OS: "Android", Mobile: true}},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Safari/537.36 Edg/142.0.0.0",
			Info{Family: Chromium, Browser: "edge", Major: 142, EngineMajor: 142, OS: "macOS"}},
		{"Mozilla/5.0 (Linux; Android 10; K) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/142.0.0.0 Mobile Safari/537.36 EdgA/142.0.0.0",
			Info{Family: Chromium, Browser: "edge", Major: 142, EngineMajor: 142, OS: "Android", Mobile: true}},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:145.0) Gecko/20100101 Firefox/145.0",
			Info{Family: Gecko, Browser: "firefox", Major: 145, OS: "Windows"}},
		{"Mozilla/5.0 (Android 15; Mobile; rv:145.0) Gecko/145.0 Firefox/145.0",
			Info{Family: Gecko, Browser: "firefox", Major: 145, OS: "Android", Mobile: true}},
		{"Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Safari/605.1.15",
			Info{Family: WebKit, Browser: "safari", Major: 26, OS: "macOS"}},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/26.1 Mobile/15E148 Safari/604.1",
			Info{Family: WebKit, Browser: "safari", Major: 26, OS: "iOS", Mobile: true}},
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) CriOS/142.0.7444.46 Mobile/15E148 Safari/604.1",
			Info{Family: WebKit, Browser: "chrome", Major: 142, OS: "iOS", Mobile: true}},
		// In-app browsers on iOS carry no Version/, and the OS version in the UA is frozen since iOS 26.
		{"Mozilla/5.0 (iPhone; CPU iPhone OS 18_7 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Mobile/22H20 [FBAN/FBIOS;FBAV/520.0.0.38.101]",
			Info{Family: WebKit, Browser: "safari", OS: "iOS", Mobile: true}},
		{"Mozilla/5.0 (Linux; Android 6.0; MiPad 3) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/88.0.4324.150 Safari/537.36",
			Info{Family: Chromium, Browser: "chrome", Major: 88, EngineMajor: 88, OS: "Android"}},
		{"Mozilla/5.0 (Linux; Android 11; 2201116SG Build/RKQ1.211001.001; wv) AppleWebKit/537.36 (KHTML, like Gecko) Version/4.0 Chrome/94.0.4606.85 Mobile Safari/537.36 OPR/63.0.2254.61370",
			Info{Family: Chromium, Browser: "chrome", Major: 94, EngineMajor: 94, OS: "Android", Mobile: true}},
		{"Mozilla/5.0 (X11; Linux x86_64; Quest 2) AppleWebKit/537.36 (KHTML, like Gecko) OculusBrowser/24.3.0.4.63.416895357 SamsungBrowser/4.0 Chrome/106.0.5249.168 VR Safari/537.36",
			Info{Family: Chromium, Browser: "chrome", Major: 106, EngineMajor: 106, OS: "Linux"}},
		{"Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/142.0.0.0 Safari/537.36",
			Info{Family: Chromium, Browser: "chrome", Major: 142, EngineMajor: 142, OS: "Linux"}},
		{"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/70.0.3538.102 Safari/537.36 Edge/18.19045",
			Info{OS: "Windows"}},
		{"Mozilla/5.0 (compatible; Googlebot/2.1; +http://www.google.com/bot.html)", Info{}},
		{"curl/8.5.0", Info{}},
	}
	for _, c := range cases {
		got := Parse(c.ua)
		got.Raw = ""
		if got != c.want {
			t.Errorf("%s\n got %+v\nwant %+v", c.ua, got, c.want)
		}
	}
}

type matomo struct {
	UA            string `json:"ua"`
	Client        string `json:"client"`
	Version       string `json:"version"`
	Engine        string `json:"engine"`
	EngineVersion string `json:"engine_version"`
	OS            string `json:"os"`
	OSVersion     string `json:"os_version"`
	Device        string `json:"device"`
}

// Matomo's names for the browsers Parse names. Other clients are forks and
// in-app browsers, which Parse reports as their engine's own browser.
var matomoBrowsers = map[string]string{
	"Chrome Mobile iOS":  "chrome",
	"Firefox":            "firefox",
	"Firefox Mobile":     "firefox",
	"Firefox Mobile iOS": "firefox",
	"Microsoft Edge":     "edge",
	"Opera":              "opera",
	"Opera Mobile":       "opera",
	"Samsung Browser":    "samsung",
	"Safari":             "safari",
	"Mobile Safari":      "safari",
}

// Rows whose Matomo label is wrong.
var matomoWrong = []string{
	"CriOS/79.0.3945.73 Mobile/15E148",    // an iPhone labeled Windows
	"Chrome/96.0.6167.5881",               // a Mac labeled Windows
	"OPR/85.0.4338.0 (Edition developer)", // Opera's version given as Chrome's
	"Moto Edge 20)",                       // a Motorola phone read as Microsoft Edge 20
}

var matomoOS = map[string]string{"Windows": "Windows", "Mac": "macOS", "iOS": "iOS", "Android": "Android", "Chrome OS": "Chrome OS", "GNU/Linux": "Linux"}

func (m matomo) family() Family {
	switch {
	case m.OS == "iOS":
		return WebKit
	case m.Engine == "Blink", m.Engine == "ArkWeb":
		return Chromium
	case m.Engine == "Gecko":
		return Gecko
	case m.Engine == "WebKit" && m.OS == "Mac":
		return WebKit
	}
	// EdgeHTML, Trident, and WebKit ports whose network stack is not Safari's.
	return Unknown
}

// testdata/matomo.jsonl is built by tools/uacorpus from device-detector's fixtures.
func TestMatomoFixtures(t *testing.T) {
	f, err := os.Open("testdata/matomo.jsonl")
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	n := 0
	for sc.Scan() {
		var m matomo
		if err := json.Unmarshal(sc.Bytes(), &m); err != nil {
			t.Fatal(err)
		}
		n++
		if slices.ContainsFunc(matomoWrong, func(s string) bool { return strings.Contains(m.UA, s) }) {
			continue
		}
		got := Parse(m.UA)
		var bad []string
		check := func(field string, got, want any) {
			if got != want {
				bad = append(bad, fmt.Sprintf("%s %v, want %v", field, got, want))
			}
		}

		fam := m.family()
		check("family", got.Family, fam)
		// Parse reports an Android WebView as Chrome whatever app it is in, since
		// the WebView's network stack is the one the server sees.
		named, ok := matomoBrowsers[m.Client]
		if !ok || strings.Contains(m.UA, "; wv)") {
			named = ""
		}
		switch {
		case fam == Unknown:
		case named != "":
			check("browser", got.Browser, named)
			check("major", got.Major, major(m.Version))
		default:
			check("browser", got.Browser, map[Family]string{Chromium: "chrome", Gecko: "firefox", WebKit: "safari"}[fam])
			if fam == Chromium {
				check("major", got.Major, major(m.EngineVersion))
			}
		}
		if fam == Chromium {
			check("engine major", got.EngineMajor, major(m.EngineVersion))
		}
		// Matomo also knows devices by model, so it can say Android for a UA that
		// claims Linux or Windows; Parse goes by what the UA claims, like Sec-CH-UA-Platform.
		hasAndroid := strings.Contains(m.UA, "Android")
		if want, ok := matomoOS[m.OS]; ok && (want != "Android" || hasAndroid) {
			if want == "Chrome OS" && hasAndroid {
				want = "Android"
			}
			check("os", got.OS, want)
			if want != "Android" && want != "iOS" {
				check("mobile", got.Mobile, false)
			}
		}
		if len(bad) > 0 {
			t.Errorf("%s %s (%s, %s): %s\n  %s", m.Client, m.Version, m.OS, m.Device, strings.Join(bad, "; "), m.UA)
		}
	}
	if err := sc.Err(); err != nil {
		t.Fatal(err)
	}
	if n < 300 {
		t.Fatalf("only %d fixtures read", n)
	}
}

func TestSeedRecordings(t *testing.T) {
	n := 0
	for _, name := range []string{"recordings.jsonl", "published.jsonl"} {
		b, err := seeds.FS.ReadFile(name)
		if err != nil {
			t.Fatal(err)
		}
		for line := range bytes.Lines(b) {
			var r struct{ Label, Kind, Family, UA string }
			if err := json.Unmarshal(line, &r); err != nil {
				t.Fatal(err)
			}
			if r.Kind != "browser" || r.UA == "" {
				continue
			}
			n++
			browser, version, _ := strings.Cut(strings.TrimPrefix(r.Label, "browser-"), "-")
			want := Info{Family: Family(r.Family), Browser: browser, Major: major(version)}
			got := Parse(r.UA)
			if browser == "brave" || browser == "vivaldi" { // they send Chrome's UA unchanged
				want.Browser, want.Major = "chrome", got.EngineMajor
			}
			if got.Family != want.Family || got.Browser != want.Browser || got.Major != want.Major {
				t.Errorf("%s: got %s %s %d\n  %s", r.Label, got.Family, got.Browser, got.Major, r.UA)
			}
		}
	}
	if n < 100 {
		t.Fatalf("only %d browser recordings read", n)
	}
}

func major(v string) int {
	n, _ := strconv.Atoi(strings.SplitN(v, ".", 2)[0])
	return n
}
