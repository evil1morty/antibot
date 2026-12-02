package challenge

import (
	"math"
	"regexp"
	"strconv"
	"strings"
	"time"
	_ "time/tzdata" // zone rules inside the binary (no system zoneinfo needed)
)

// Score returns a risk score and the reason codes that fired (weight > 0).
func Score(s Signals, headerUA string, u UAView, w Weights) (int, []string) {
	score := 0
	var why []string
	hit := func(cond bool, code string) {
		if !cond {
			return
		}
		if n := w(code); n > 0 {
			score += n
			why = append(why, code)
		}
	}

	hit(s.Webdriver, "js-webdriver")
	hit(s.UA != headerUA, "js-ua-mismatch")
	hit(strings.Contains(s.UA, "HeadlessChrome") || hasBrand(s.Brands, "HeadlessChrome"), "js-headless-ua")
	hit(s.Engine != "" && wantEngine(u) != "" && s.Engine != wantEngine(u), "js-engine-mismatch")
	hit(s.HasUAData && !s.UADNative, "js-uadata-fake")
	hit(s.Detached, "js-stealth-iframe")
	noiseJudged := u.Family == "chromium" && !s.Brave
	hit(noiseJudged && s.CanvasDiff, "js-canvas-noise")
	hit(platformMismatch(u.OS, s.NavPlat), "js-platform-mismatch")
	hit(s.HasUAData && u.SecCHUA != "" && !sameBrands(u.SecCHUA, s.Brands), "js-ch-ua-mismatch")
	hit(len(s.Langs) > 0 && u.AcceptLang != "" && !strings.EqualFold(firstLang(u.AcceptLang), s.Langs[0]), "js-lang-mismatch")

	// The worker is a separate realm: page-only patches don't reach it.
	if wk := s.Worker; wk != nil {
		hit(wk.Platform != "" && s.NavPlat != "" && wk.Platform != s.NavPlat, "js-worker-platform-mismatch")
		hit(wk.DevMem > 0 && s.DevMem > 0 && wk.DevMem != s.DevMem, "js-worker-devmem-mismatch")
		hit(s.GLX && wk.GL != "" && s.GLRenderer != "" && wk.GL != s.GLRenderer, "js-worker-gl-mismatch")
		hit(wk.TZ != "" && s.TZ != "" && wk.TZ != s.TZ, "js-tz-realm-mismatch")
		// Same scene, same GPU: different pixels mean page-level readback
		// spoofing.
		hit(noiseJudged && wk.GLHash != "" && s.GLHash != "" && wk.GLHash != s.GLHash, "js-gl-readback-mismatch")
	}
	hit(s.Iframe != nil && s.Iframe.TZ != "" && s.TZ != "" && s.Iframe.TZ != s.TZ, "js-tz-realm-mismatch")
	hit(tzOffsetsWrong(s.TZ, s.TZOffsets, time.Now()), "js-tz-offset-mismatch")
	hit(s.GLX && glOSMismatch(u.OS, s.GLRenderer), "js-gl-os-mismatch")
	if f := s.Fonts; f != nil {
		winMissing := u.OS == "Windows" && !f.SegoeUI && !f.Consolas
		hit(winMissing, "js-fonts-missing-os")
		hit(winMissing && (f.DejaVu || f.Liberation), "js-fonts-linux-on-windows")
		hit(u.OS == "macOS" && !f.HelvNeue && !f.Menlo, "js-fonts-missing-mac")
	}
	hit(u.Mobile && s.MaxTouch == 0, "js-mobile-no-touch")
	hit(u.Mobile && s.Scrollbar > 0, "js-mobile-scrollbar")
	hit(noiseJudged && math.Abs(s.TextDelta) > 0.05, "js-text-metrics")
	hit(s.H264 != nil && *s.H264 == "" && hasBrand(s.Brands, "Google Chrome"), "js-chrome-no-h264")
	hit(len(s.Tampered) > 0, "js-tampered")
	if pl := s.Plugins2; pl != nil && len(pl.Names) > 0 && !s.Brave {
		hit(!pl.Real || hasAny(pl.Names, "Native Client", "Chrome PDF Plugin"), "js-plugins-fake")
	}
	hit(s.TimerStep > 0 && s.TimerStep < 0.005, "js-timer-fine")
	hit(s.Process, "js-electron")
	hit(s.DevMem > 0 && !validDeviceMemory(s.DevMem), "js-devmem-impossible")
	hit(s.GPUFallback, "js-webgpu-fallback")
	hit(s.Locale != "" && len(s.Langs) > 0 && !PrivacyMode(s, u) && !langListed(s.Locale, s.Langs), "js-locale-mismatch")
	if pa := s.PlatAPIs; pa != nil && u.Family == "chromium" {
		hit(u.OS == "Android" && pa.Desktop, "js-android-desktop-apis")
		hit(u.OS != "Android" && u.OS != "" && pa.Android, "js-desktop-android-apis")
	}
	hit(vmRenderer.MatchString(s.GLRenderer), "js-vm-gl")
	hit(s.GLX && malformedRenderer(s.GLRenderer), "js-gl-renderer-malformed")
	hit(s.Perms >= 3, "js-perms-granted")
	hit(s.AutoErr, "js-automation-error")
	hit(s.Activated && !s.Input, "js-activation-no-input")
	if (u.Family == "chromium" || u.Family == "gecko") && u.EngineMajor >= 90 {
		hit(s.WDType == "undefined", "js-webdriver-tampered") // the property exists in every modern browser
	}
	if u.Family == "gecko" && !strings.Contains(headerUA, "Goanna") {
		// Every Firefox since 64 reports this constant to web content.
		hit(s.BuildID != "" && s.BuildID != "20181001000000", "js-buildid")
		hit(s.OSCPU != "" && oscpuMismatch(u.OS, s.OSCPU), "js-oscpu-mismatch")
	}
	hit(s.Worker == nil, "js-no-worker")
	if s.Worker != nil {
		hit(s.Worker.UA != s.UA, "js-worker-ua-mismatch")
		hit(s.Worker.Webdriver, "js-worker-webdriver")
		hit(s.Worker.HWC != s.HWC, "js-worker-hwc-mismatch")
		hit(strings.Join(s.Worker.Langs, ",") != strings.Join(s.Langs, ","), "js-worker-langs-mismatch")
	}
	hit(len(s.Langs) == 0, "js-no-languages")
	// Background tabs report a 0x0 outer window: only judge visible pages.
	hit(s.Visibility != "hidden" && (s.Outer[0] == 0 || s.Outer[1] == 0), "js-outer-zero")
	hit(s.Screen[0] == 0 || s.Screen[1] == 0, "js-screen-zero")
	r := strings.ToLower(s.GLRenderer)
	hit(SoftwareRenderer(r), "js-software-gl")
	hit(s.CDP, "js-cdp")
	hit(s.NotifOdd, "js-notification-permission")
	hit(s.Globals, "js-automation-globals")
	hit(s.WDTampered, "js-webdriver-tampered")
	hit(s.Iframe != nil && (s.Iframe.UA != s.UA || s.Iframe.Webdriver != s.Webdriver || s.Iframe.Platform != s.NavPlat), "js-iframe-mismatch")
	hit(s.Screen[0] == 800 && s.Screen[1] == 600, "js-default-screen")
	hit(s.HWC <= 0, "js-no-hwc")
	hit(s.TZ == "", "js-no-timezone")
	hit(!PrivacyMode(s, u) && (s.TZ == "UTC" || s.TZ == "Etc/UTC" || s.TZ == "Etc/GMT"), "js-tz-utc") // servers use UTC; people rarely do

	switch u.Family {
	case "chromium":
		hit(!s.HasUAData, "js-no-uadata")
		hit(s.HasUAData && !brandsHave(s.Brands, u.EngineMajor), "js-brand-version")
		hit(s.HasUAData && s.Mobile != u.Mobile, "js-uadata-mobile")
		hit(!u.Mobile && !s.ChromeObj, "js-no-window-chrome")
		hit(!u.Mobile && s.Plugins == 0, "js-no-plugins")
		hit(s.EvalLen != 33, "js-eval-len")
		// Chromium 110+ has all three; engines imitating Chrome often don't.
		hit(u.EngineMajor >= 110 && !s.Features, "js-features-missing")
	case "gecko":
		hit(s.HasUAData, "js-uadata-on-gecko")
		hit(s.EvalLen != 37, "js-eval-len")
	case "webkit":
		// iOS browsers in the EU may ship their own engine; only judge JavaScriptCore.
		if u.OS != "iOS" || s.Engine == "" || s.Engine == "jsc" {
			hit(s.HasUAData, "js-uadata-on-webkit")
			hit(s.EvalLen != 37, "js-eval-len") // JavaScriptCore: same as Gecko
		}
	}
	return score, why
}

func brandsHave(bs []Brand, major int) bool {
	want := strconv.Itoa(major)
	for _, b := range bs {
		if strings.Contains(strings.ToLower(b.Brand), "not") {
			continue
		}
		if b.Version == want {
			return true
		}
	}
	return false
}

// wantEngine is the JS engine the header UA implies ("" = don't judge; iOS
// may ship non-WebKit engines in the EU).
func wantEngine(u UAView) string {
	if u.OS == "iOS" {
		return ""
	}
	switch u.Family {
	case "chromium":
		return "v8"
	case "gecko":
		return "spidermonkey"
	case "webkit":
		return "jsc"
	}
	return ""
}

// platformMismatch reports whether navigator.platform contradicts the UA's OS.
func platformMismatch(os, plat string) bool {
	if plat == "" {
		return false
	}
	p := strings.ToLower(plat)
	switch os {
	case "Windows":
		return !strings.HasPrefix(p, "win")
	case "macOS":
		return !strings.HasPrefix(p, "mac")
	case "Linux", "Android", "Chrome OS":
		return !strings.HasPrefix(p, "linux") && !strings.HasPrefix(p, "x11") && !strings.HasPrefix(p, "android")
	case "iOS":
		return !strings.HasPrefix(p, "iphone") && !strings.HasPrefix(p, "ipad") && !strings.HasPrefix(p, "ipod") && !strings.HasPrefix(p, "mac")
	}
	return false
}

func hasBrand(bs []Brand, name string) bool {
	for _, b := range bs {
		if b.Brand == name {
			return true
		}
	}
	return false
}

// sameBrands compares the Sec-CH-UA header ("Brand";v="1", ...) with the
// brands JavaScript saw: the same browser produces the same set.
func sameBrands(header string, bs []Brand) bool {
	got := map[string]bool{}
	for _, part := range strings.Split(header, ",") {
		name, _, _ := strings.Cut(strings.TrimSpace(part), ";")
		got[strings.Trim(strings.TrimSpace(name), `"`)] = true
	}
	if len(got) != len(bs) {
		return false
	}
	for _, b := range bs {
		if !got[b.Brand] {
			return false
		}
	}
	return true
}

// firstLang is the first language tag of an Accept-Language header.
func firstLang(al string) string {
	first, _, _ := strings.Cut(al, ",")
	tag, _, _ := strings.Cut(first, ";")
	return strings.TrimSpace(tag)
}

var (
	glNotWindows = regexp.MustCompile(`(?i)mesa|llvmpipe|apple m\d|apple gpu|\bmali\b|powervr`)
	glWindows    = regexp.MustCompile(`(?i)direct3d(9|11)`)
)

// glOSMismatch reports a renderer impossible on the UA's OS. Windows browsers
// render through Direct3D (VMs too), so Mesa, Apple, Mali and PowerVR never
// appear there, and only Windows reports Direct3D 9/11.
func glOSMismatch(os, renderer string) bool {
	switch {
	case renderer == "" || os == "":
		return false
	case os == "Windows":
		return glNotWindows.MatchString(renderer)
	default:
		return glWindows.MatchString(renderer)
	}
}

// oscpuMismatch reports whether Firefox's navigator.oscpu, which names the
// real OS family, contradicts the UA's OS.
func oscpuMismatch(os, oscpu string) bool {
	o := strings.ToLower(oscpu)
	switch os {
	case "Windows":
		return !strings.Contains(o, "windows")
	case "macOS":
		return !strings.Contains(o, "mac os")
	case "Linux", "Android", "Chrome OS":
		return !strings.Contains(o, "linux") && !strings.Contains(o, "cros")
	}
	return false
}

// tzOffsetsWrong reports whether the UTC offsets on Jan 1 and Jul 1 disagree
// with the IANA zone, as they do when only the zone name is spoofed.
func tzOffsetsWrong(tz string, offs []int, now time.Time) bool {
	if tz == "" || len(offs) < 2 {
		return false
	}
	loc, err := time.LoadLocation(tz)
	if err != nil {
		return false
	}
	for i, m := range []time.Month{time.January, time.July} {
		_, off := time.Date(now.Year(), m, 1, 12, 0, 0, 0, loc).Zone()
		if offs[i] != -off/60 {
			return true
		}
	}
	return false
}

// SoftwareRenderer reports whether a WebGL renderer string names a CPU
// rasteriser.
func SoftwareRenderer(renderer string) bool {
	r := strings.ToLower(renderer)
	for _, k := range []string{"swiftshader", "llvmpipe", "softpipe", "basic render driver", "lavapipe"} {
		if strings.Contains(r, k) {
			return true
		}
	}
	return false
}

var vmRenderer = regexp.MustCompile(`(?i)microsoft basic render|vmware|virtualbox|parallels`)

// malformedRenderer reports renderer shapes no real driver produces, left by
// randomised or hand-typed spoofs (idea from CreepJS, MIT).
func malformedRenderer(r string) bool {
	if r == "" {
		return false
	}
	if strings.Contains(r, "  ") || strings.TrimSpace(r) != r {
		return true
	}
	return strings.HasPrefix(r, "ANGLE") && !strings.HasPrefix(r, "ANGLE (")
}

// PrivacyMode reports Brave or Firefox with resistFingerprinting (LibreWolf,
// Mullvad, Tor Browser), whose odd values are privacy features, not bot tells.
func PrivacyMode(s Signals, u UAView) bool {
	if s.Brave {
		return true
	}
	return u.Family == "gecko" && (s.GLRenderer == "Mozilla" || s.TZ == "Atlantic/Reykjavik" || s.TZ == "UTC")
}

func hasAny(list []string, want ...string) bool {
	for _, x := range list {
		for _, w := range want {
			if x == w {
				return true
			}
		}
	}
	return false
}

// validDeviceMemory reports whether v is one of the power-of-two buckets
// browsers report.
func validDeviceMemory(v float64) bool {
	for _, ok := range []float64{0.25, 0.5, 1, 2, 4, 8, 16, 32, 64} {
		if v == ok {
			return true
		}
	}
	return false
}

// langListed reports whether the Intl locale's language is in langs.
func langListed(locale string, langs []string) bool {
	base := strings.ToLower(strings.SplitN(locale, "-", 2)[0])
	for _, l := range langs {
		if strings.ToLower(strings.SplitN(l, "-", 2)[0]) == base {
			return true
		}
	}
	return false
}
