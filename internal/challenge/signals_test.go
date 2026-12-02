package challenge

import (
	"testing"
	"time"
)

func TestNewSignalChecks(t *testing.T) {
	w := func(string) int { return 10 }
	chrome := UAView{Family: "chromium", EngineMajor: 158, OS: "Windows",
		SecCHUA: `"Chromium";v="158", "Not-A.Brand";v="24", "Google Chrome";v="158"`, AcceptLang: "en-US,en;q=0.9"}
	ua := "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/158.0.0.0 Safari/537.36"
	good := Signals{UA: ua, HasUAData: true, UADNative: true, Features: true, Engine: "v8", NavPlat: "Win32",
		Brands: []Brand{{"Chromium", "158"}, {"Not-A.Brand", "24"}, {"Google Chrome", "158"}}, Langs: []string{"en-US", "en"},
		Visibility: "visible", Outer: [2]int{1280, 800}, Screen: [2]int{1920, 1080}, HWC: 8, TZ: "Europe/Paris",
		ChromeObj: true, Plugins: 5, EvalLen: 33, Worker: &Worker{UA: ua, Langs: []string{"en-US", "en"}, HWC: 8}}
	if _, why := Score(good, ua, chrome, w); len(why) != 0 {
		t.Fatalf("real Chrome flagged: %v", why)
	}
	cases := map[string]func(*Signals){
		"js-engine-mismatch":   func(s *Signals) { s.Engine = "spidermonkey" },
		"js-uadata-fake":       func(s *Signals) { s.UADNative = false },
		"js-features-missing":  func(s *Signals) { s.Features = false },
		"js-platform-mismatch": func(s *Signals) { s.NavPlat = "Linux x86_64" },
		"js-ch-ua-mismatch":    func(s *Signals) { s.Brands = s.Brands[:2] },
		"js-lang-mismatch":     func(s *Signals) { s.Langs = []string{"de-DE"}; s.Worker.Langs = s.Langs },
		"js-headless-ua":       func(s *Signals) { s.Brands[0].Brand = "HeadlessChrome" },
		"js-stealth-iframe":    func(s *Signals) { s.Detached = true },
		"js-canvas-noise":      func(s *Signals) { s.CanvasDiff = true },
	}
	for code, mut := range cases {
		s := good
		s.Brands = append([]Brand(nil), good.Brands...)
		wk := *good.Worker
		s.Worker = &wk
		mut(&s)
		_, why := Score(s, ua, chrome, w)
		found := false
		for _, r := range why {
			found = found || r == code
		}
		if !found {
			t.Errorf("%s not raised: %v", code, why)
		}
	}
	// Background tab: 0x0 outer window is not suspicious when hidden.
	s := good
	s.Outer, s.Visibility = [2]int{0, 0}, "hidden"
	if _, why := Score(s, ua, chrome, w); len(why) != 0 {
		t.Fatalf("hidden tab flagged: %v", why)
	}
	// iOS: any engine claim is not judged (EU alternative engines).
	if wantEngine(UAView{Family: "webkit", OS: "iOS"}) != "" || wantEngine(UAView{Family: "gecko"}) != "spidermonkey" {
		t.Fatal("wantEngine")
	}
}

func TestOSConsistencyRules(t *testing.T) {
	now := time.Date(2026, 12, 2, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		tz   string
		offs []int
		bad  bool
	}{
		{"Europe/Paris", []int{-60, -120}, false},
		{"America/New_York", []int{300, 240}, false},
		{"Asia/Kolkata", []int{-330, -330}, false},
		{"Europe/Paris", []int{0, 0}, true},         // zone renamed, offsets of the host (UTC)
		{"America/New_York", []int{300, 300}, true}, // hard-coded winter offset
		{"Bogus/Zone", []int{1, 2}, false},          // unknown zone: not judged
	} {
		if got := tzOffsetsWrong(c.tz, c.offs, now); got != c.bad {
			t.Errorf("tz %s %v: %v", c.tz, c.offs, got)
		}
	}
	for _, c := range []struct {
		os, gl string
		bad    bool
	}{
		{"Windows", "ANGLE (NVIDIA, NVIDIA GeForce RTX 3060 Direct3D11 vs_5_0 ps_5_0, D3D11)", false},
		{"Windows", "ANGLE (Intel, Mesa Intel(R) UHD Graphics 620 (KBL GT2), OpenGL 4.6)", true},
		{"Windows", "llvmpipe (LLVM 15.0.7, 256 bits)", true},
		{"macOS", "ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)", false},
		{"Linux", "ANGLE (NVIDIA, NVIDIA GeForce GTX 1080 Direct3D11 vs_5_0 ps_5_0, D3D11)", true},
		{"Android", "Mali-G78", false},
		{"Windows", "", false},
	} {
		if got := glOSMismatch(c.os, c.gl); got != c.bad {
			t.Errorf("gl %s %q: %v", c.os, c.gl, got)
		}
	}
	if oscpuMismatch("Windows", "Windows NT 10.0; Win64; x64") || !oscpuMismatch("Windows", "Linux x86_64") ||
		oscpuMismatch("macOS", "Intel Mac OS X 10.15") || oscpuMismatch("Android", "Linux armv81") {
		t.Fatal("oscpu")
	}
}

func TestRendererStringRules(t *testing.T) {
	for r, bad := range map[string]bool{
		"ANGLE (Intel, Intel(R) HD Graphics 520 (0x00001916) Direct3D11 vs_5_0 ps_5_0, D3D11)": false,
		"ANGLE (Apple, ANGLE Metal Renderer: Apple M2, Unspecified Version)":                   false,
		"Mali-G78":                          false,
		"ANGLE (NVIDIA,  GeForce RTX 3060)": true, // double space
		" NVIDIA GeForce GTX 1080":          true,
		"ANGLE NVIDIA GeForce":              true,
	} {
		if malformedRenderer(r) != bad {
			t.Errorf("%q: want malformed=%v", r, bad)
		}
	}
	if !vmRenderer.MatchString("ANGLE (Microsoft, Microsoft Basic Render Driver Direct3D11 vs_5_0 ps_5_0, D3D11)") || vmRenderer.MatchString("Mali-G78") {
		t.Fatal("vm renderer")
	}
	if !SoftwareRenderer("ANGLE (Google, Vulkan 1.3.0 (SwiftShader Device (Subzero) (0x0000C0DE)), SwiftShader driver)") || SoftwareRenderer("Adreno (TM) 740") {
		t.Fatal("software renderer")
	}
}

// Firefox resistFingerprinting (LibreWolf/Mullvad/Tor) and Brave add noise
// and fix the time zone on purpose: not bot tells.
func TestPrivacyBrowsersNotPunished(t *testing.T) {
	w := func(string) int { return 10 }
	ff := UAView{Family: "gecko", EngineMajor: 151, OS: "macOS", AcceptLang: "en-US,en;q=0.5"}
	ua := "Mozilla/5.0 (Macintosh; Intel Mac OS X 10.15; rv:151.0) Gecko/20100101 Firefox/151.0"
	rfp := Signals{UA: ua, Langs: []string{"en-US", "en"}, HWC: 8, TZ: "Atlantic/Reykjavik", Outer: [2]int{1400, 900}, Screen: [2]int{1400, 900},
		GLRenderer: "Mozilla", EvalLen: 37, CanvasDiff: true, TextDelta: 0.3, NavPlat: "MacIntel", Locale: "en-US", TZOffsets: []int{0, 0},
		Worker: &Worker{UA: ua, Langs: []string{"en-US", "en"}, HWC: 8, GLHash: "aaaa"}, GLHash: "bbbb"}
	if _, why := Score(rfp, ua, ff, w); len(why) != 0 {
		t.Fatalf("RFP Firefox flagged: %v", why)
	}
	// The same noise on Chrome (not Brave) is judged.
	cr := UAView{Family: "chromium", EngineMajor: 157, OS: "Linux"}
	if _, why := Score(Signals{CanvasDiff: true, Brave: false}, "", cr, w); !contains(why, "js-canvas-noise") {
		t.Fatalf("Chrome canvas noise not judged: %v", why)
	}
	if _, why := Score(Signals{CanvasDiff: true, Brave: true}, "", cr, w); contains(why, "js-canvas-noise") {
		t.Fatal("Brave farbling punished")
	}
	if !validDeviceMemory(8) || validDeviceMemory(128) || !langListed("de-DE", []string{"en-US", "de"}) || langListed("fr-FR", []string{"en-US"}) {
		t.Fatal("helpers")
	}
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// A non-WebKit engine on iOS (EU alternative browsers) isn't judged by the
// JavaScriptCore checks.
func TestIOSAlternativeEngine(t *testing.T) {
	ios := UAView{Family: "webkit", OS: "iOS", Mobile: true}
	s := Signals{Engine: "v8", HasUAData: true, EvalLen: 33, MaxTouch: 5}
	if _, why := Score(s, "", ios, func(string) int { return 10 }); contains(why, "js-eval-len") || contains(why, "js-uadata-on-webkit") {
		t.Fatalf("EU iOS engine flagged: %v", why)
	}
	mac := UAView{Family: "webkit", OS: "macOS"}
	if _, why := Score(Signals{Engine: "jsc", EvalLen: 33}, "", mac, func(string) int { return 10 }); !contains(why, "js-eval-len") {
		t.Fatal("Safari on macOS must still be judged")
	}
}
