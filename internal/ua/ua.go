// Package ua parses User-Agent strings into a network-stack family and checks
// that the rest of the request headers agree with what that browser sends.
package ua

import (
	"net/http"
	"regexp"
	"strconv"
	"strings"
)

// Family is the browser engine / network stack, which is what TLS and HTTP/2
// fingerprints actually identify (Chrome on iOS is WebKit, Edge is Chromium).
type Family string

const (
	Unknown  Family = ""
	Chromium Family = "chromium"
	Gecko    Family = "gecko"
	WebKit   Family = "webkit"
)

// Info is a parsed User-Agent. Classification of tooling and crawlers comes
// from the ua_rules table, not from this package.
type Info struct {
	Raw         string `json:"-"`
	Family      Family `json:"family"`
	Browser     string `json:"browser"`
	Major       int    `json:"major"`        // browser's own version
	EngineMajor int    `json:"engine_major"` // Chrome/ version for Chromium forks
	OS          string `json:"os"`
	Mobile      bool   `json:"mobile"`
}

// Label is a short human label like "chrome 131 Windows".
func (in Info) Label() string {
	if in.Browser == "" {
		return ""
	}
	return strings.TrimSpace(in.Browser + " " + strconv.Itoa(in.Major) + " " + in.OS)
}

var verRe = regexp.MustCompile(`([A-Za-z]+)/(\d+)`)

// Parse extracts browser, engine family, version and OS from a User-Agent.
func Parse(s string) Info {
	in := Info{Raw: s}
	vers := map[string]int{}
	for _, m := range verRe.FindAllStringSubmatch(s, -1) {
		if _, seen := vers[m[1]]; !seen {
			vers[m[1]], _ = strconv.Atoi(m[2])
		}
	}

	switch {
	case strings.Contains(s, "iPhone"), strings.Contains(s, "iPad"), strings.Contains(s, "iPod"):
		in.OS = "iOS"
	case strings.Contains(s, "Android"):
		in.OS = "Android"
	case strings.Contains(s, "CrOS"):
		in.OS = "Chrome OS"
	case strings.Contains(s, "Windows"):
		in.OS = "Windows"
	case strings.Contains(s, "Macintosh"), strings.Contains(s, "Mac OS X"):
		in.OS = "macOS"
	case strings.Contains(s, "Linux"), strings.Contains(s, "X11"):
		in.OS = "Linux"
	}
	in.Mobile = strings.Contains(s, "Mobile")

	if strings.HasPrefix(s, "Mozilla/5.0") {
		parseBrowser(&in, s, vers)
	}
	return in
}

// LooksLikeCrawlerUA reports the "(compatible; Foobot/1.0; +http://...)"
// convention crawlers use even when they start with Mozilla/5.0.
func LooksLikeCrawlerUA(s string) bool {
	low := strings.ToLower(s)
	return strings.Contains(low, "compatible;") || strings.Contains(low, "+http")
}

func parseBrowser(in *Info, s string, vers map[string]int) {
	switch {
	case in.OS == "iOS":
		in.Family = WebKit
		switch {
		case vers["CriOS"] > 0:
			in.Browser, in.Major = "chrome", vers["CriOS"]
		case vers["FxiOS"] > 0:
			in.Browser, in.Major = "firefox", vers["FxiOS"]
		case vers["EdgiOS"] > 0:
			in.Browser, in.Major = "edge", vers["EdgiOS"]
		default:
			in.Browser, in.Major = "safari", vers["Version"]
		}
	case vers["Firefox"] > 0 && strings.Contains(s, "Gecko/"):
		in.Family, in.Browser, in.Major = Gecko, "firefox", vers["Firefox"]
	case vers["Chrome"] > 0 || vers["HeadlessChrome"] > 0 || vers["Chromium"] > 0:
		in.Family = Chromium
		in.EngineMajor = max(vers["Chrome"], vers["HeadlessChrome"], vers["Chromium"])
		switch {
		case vers["Edg"] > 0:
			in.Browser, in.Major = "edge", vers["Edg"]
		case vers["OPR"] > 0:
			in.Browser, in.Major = "opera", vers["OPR"]
		case vers["SamsungBrowser"] > 0:
			in.Browser, in.Major = "samsung", vers["SamsungBrowser"]
		default:
			in.Browser, in.Major = "chrome", in.EngineMajor
		}
	case vers["Safari"] > 0 && vers["Version"] > 0 && in.OS == "macOS":
		in.Family, in.Browser, in.Major = WebKit, "safari", vers["Version"]
	}
}

// CheckHeaders returns reason codes for headers that contradict the claimed
// browser. Only meaningful when in.Family != Unknown.
func CheckHeaders(in Info, h http.Header) []string {
	var out []string
	if in.Family == Unknown {
		return nil
	}
	if h.Get("Accept") == "" {
		out = append(out, "hdr-no-accept")
	}
	if h.Get("Accept-Language") == "" {
		out = append(out, "hdr-no-accept-language")
	}
	if ae := h.Get("Accept-Encoding"); !strings.Contains(ae, "gzip") {
		out = append(out, "hdr-no-gzip")
	}
	chUA := h.Get("Sec-Ch-Ua")
	hasFetch := h.Get("Sec-Fetch-Mode") != ""

	switch in.Family {
	case Chromium:
		if in.EngineMajor >= 90 {
			if chUA == "" {
				out = append(out, "hdr-chromium-no-ch-ua")
			} else {
				if !brandHasVersion(chUA, in.EngineMajor) {
					out = append(out, "hdr-ch-ua-version")
				}
				if m := h.Get("Sec-Ch-Ua-Mobile"); m != "" && (m == "?1") != in.Mobile {
					out = append(out, "hdr-ch-ua-mobile")
				}
				if p := strings.Trim(h.Get("Sec-Ch-Ua-Platform"), `"`); p != "" && in.OS != "" && !platformMatches(p, in.OS) {
					out = append(out, "hdr-ch-ua-platform")
				}
			}
			if !hasFetch {
				out = append(out, "hdr-no-sec-fetch")
			}
		}
	case Gecko:
		if chUA != "" {
			out = append(out, "hdr-gecko-has-ch-ua")
		}
		if in.Major >= 90 && !hasFetch {
			out = append(out, "hdr-no-sec-fetch")
		}
	case WebKit:
		if chUA != "" {
			out = append(out, "hdr-webkit-has-ch-ua")
		}
		if in.Browser == "safari" && in.Major >= 17 && !hasFetch {
			out = append(out, "hdr-no-sec-fetch")
		}
	}
	return out
}

var brandRe = regexp.MustCompile(`"([^"]+)";\s*v="(\d+)`)

func brandHasVersion(chUA string, major int) bool {
	for _, m := range brandRe.FindAllStringSubmatch(chUA, -1) {
		if strings.Contains(strings.ToLower(m[1]), "not") {
			continue // GREASE brand
		}
		if v, _ := strconv.Atoi(m[2]); v == major {
			return true
		}
	}
	return false
}

func platformMatches(p, os string) bool {
	switch os {
	case "Chrome OS":
		return p == "Chrome OS" || p == "ChromeOS"
	case "Linux":
		return p == "Linux" || p == "Android" // Android UAs sometimes say Linux
	}
	return p == os
}
