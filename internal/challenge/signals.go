package challenge

import (
	_ "time/tzdata" // zone rules inside the binary (no system zoneinfo needed)
)

// Signals are raw browser facts collected by the challenge page. They are
// judged here, on the server; the page never decides anything itself.
type Signals struct {
	UA         string   `json:"ua"`
	HasUAData  bool     `json:"uad"`
	Brands     []Brand  `json:"brands"`
	Mobile     bool     `json:"mob"`
	Platform   string   `json:"plat"`
	Webdriver  bool     `json:"wd"`
	Langs      []string `json:"langs"`
	Plugins    int      `json:"plugins"`
	HWC        int      `json:"hwc"`
	TZ         string   `json:"tz"`
	Outer      [2]int   `json:"outer"`
	Screen     [2]int   `json:"scr"`
	GLRenderer string   `json:"glr"`
	ChromeObj  bool     `json:"chr"`
	CDP        bool     `json:"cdp"`
	EvalLen    int      `json:"evl"`
	NotifOdd   bool     `json:"ntf"`
	Worker     *Worker  `json:"w"`
	Globals    bool     `json:"glb"`
	WDTampered bool     `json:"wdt"`
	NavPlat    string   `json:"pl"`
	Iframe     *Iframe  `json:"ifr"`
	Engine     string   `json:"eng"`  // v8 | spidermonkey | jsc | "" (from a RangeError message)
	UADNative  bool     `json:"uadn"` // userAgentData is a real NavigatorUAData
	Features   bool     `json:"ftr"`  // CompressionStream, Navigation and Highlight exist
	Visibility string   `json:"vis"`  // document.visibilityState
	CanvasDiff bool     `json:"cnv"`  // two identical canvas reads differed (noise injection)
	Detached   bool     `json:"det"`  // a never-attached iframe has a window (stealth plugins)

	DevMem      float64   `json:"dm"`     // navigator.deviceMemory (0 = unsupported)
	GLX         bool      `json:"glx"`    // GLRenderer came from WEBGL_debug_renderer_info
	MaxTouch    int       `json:"mtp"`    // navigator.maxTouchPoints
	Scrollbar   int       `json:"sbw"`    // classic scrollbar width (0 = overlay scrollbars)
	Fonts       *Fonts    `json:"fonts"`  // OS font presence (canvas measureText)
	TextDelta   float64   `json:"tmd"`    // 10*w("m") - w("mmmmmmmmmm"): 0 unless text metrics are noised
	BuildID     string    `json:"bid"`    // Firefox navigator.buildID
	OSCPU       string    `json:"osc"`    // Firefox navigator.oscpu
	H264        *string   `json:"h264"`   // canPlayType(H.264 baseline); nil = not collected
	Tampered    []string  `json:"tamp"`   // patched navigator getters / natives (fresh-iframe toString)
	Perms       int       `json:"perms"`  // of geolocation, camera, microphone, notifications: granted
	TZOffsets   []int     `json:"tzo"`    // getTimezoneOffset() for Jan 1 and Jul 1 of this year
	AutoErr     bool      `json:"aerr"`   // an error from automation-injected code (eval code, juggler...)
	Activated   bool      `json:"act"`    // navigator.userActivation.hasBeenActive
	Input       bool      `json:"inp"`    // a trusted pointer/key/touch event was seen
	WDType      string    `json:"wdtype"` // typeof navigator.webdriver
	GLHash      string    `json:"glh"`    // pixel hash of a fixed WebGL scene ("" = no WebGL)
	PlatAPIs    *PlatAPIs `json:"papi"`   // platform-only Chrome APIs present
	Plugins2    *Plugins  `json:"plg"`    // plugin list coherence
	TimerStep   float64   `json:"tick"`   // smallest performance.now() step, ms (0 = unknown)
	Locale      string    `json:"loc"`    // Intl default locale
	Process     bool      `json:"proc"`   // a Node/Electron "process" global
	Brave       bool      `json:"brave"`  // navigator.brave (farbles canvas/plugins by design)
	GPUFallback bool      `json:"gpufb"`  // WebGPU only offers a fallback (software) adapter
}

// Plugins describes navigator.plugins.
type Plugins struct {
	Real  bool     `json:"real"` // a PluginArray of Plugin objects
	Names []string `json:"names"`
	Mimes int      `json:"mimes"`
}

// PlatAPIs records Chrome APIs that exist only on desktop (EyeDropper,
// WebHID) or only on Android (Contact Picker).
type PlatAPIs struct {
	Desktop bool `json:"desk"`
	Android bool `json:"andr"`
}

// Fonts records which OS-typical fonts the canvas can render.
type Fonts struct {
	SegoeUI    bool `json:"segoe"`
	Consolas   bool `json:"consolas"`
	DejaVu     bool `json:"dejavu"`
	Liberation bool `json:"liberation"`
	HelvNeue   bool `json:"hneue"`
	Menlo      bool `json:"menlo"`
}

// Iframe is what a fresh same-origin iframe's navigator reports. Stealth
// patches applied to the top window often miss new browsing contexts.
type Iframe struct {
	UA        string `json:"ua"`
	Webdriver bool   `json:"wd"`
	Platform  string `json:"plat"`
	TZ        string `json:"tz"`
}

// Brand is a navigator.userAgentData brand.
type Brand struct {
	Brand   string `json:"brand"`
	Version string `json:"version"`
}

// Worker is what a dedicated Web Worker saw. Spoofing navigator in the page
// usually forgets the worker scope.
type Worker struct {
	UA        string   `json:"ua"`
	Langs     []string `json:"langs"`
	HWC       int      `json:"hwc"`
	Webdriver bool     `json:"wd"`
	Platform  string   `json:"pl"`
	DevMem    float64  `json:"dm"`
	TZ        string   `json:"tz"`
	GL        string   `json:"gl"`  // OffscreenCanvas WebGL unmasked renderer ("" = unavailable)
	GLHash    string   `json:"glh"` // same scene's pixel hash in the worker
}

// UAView is the parsed header User-Agent the signals are compared with.
type UAView struct {
	Family      string // chromium | gecko | webkit | ""
	EngineMajor int
	Mobile      bool
	OS          string // ua.Parse OS: Windows, macOS, Linux, Android, iOS, Chrome OS
	SecCHUA     string // the verify request's Sec-CH-UA header
	AcceptLang  string // the verify request's Accept-Language header
}

// Weights maps a reason code to its risk weight (from the weights table).
type Weights func(code string) int
