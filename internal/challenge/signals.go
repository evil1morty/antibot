package challenge

import (
	_ "time/tzdata" // zone rules inside the binary (no system zoneinfo needed)
)

// Signals are judged on the server; the page never decides anything itself.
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
	Engine     string   `json:"eng"` // v8 | spidermonkey | jsc | "" (from a RangeError message)
	UADNative  bool     `json:"uadn"`
	Features   bool     `json:"ftr"` // CompressionStream, Navigation and Highlight exist
	Visibility string   `json:"vis"`
	CanvasDiff bool     `json:"cnv"` // two identical canvas reads differed (noise injection)
	Detached   bool     `json:"det"` // a never-attached iframe has a window (stealth plugins)

	DevMem      float64   `json:"dm"`
	GLX         bool      `json:"glx"`
	MaxTouch    int       `json:"mtp"`
	Scrollbar   int       `json:"sbw"`
	Arch        string    `json:"arch"` // x86 | arm | "" from the sign of a WebAssembly NaN
	FineHover   int       `json:"hov"`  // a mouse-like primary pointer that can hover
	Fonts       *Fonts    `json:"fonts"`
	TextDelta   float64   `json:"tmd"` // 10*w("m") - w("mmmmmmmmmm"): 0 unless text metrics are noised
	BuildID     string    `json:"bid"`
	OSCPU       string    `json:"osc"`
	H264        *string   `json:"h264"`
	Tampered    []string  `json:"tamp"` // patched navigator getters / natives (fresh-iframe toString)
	Perms       int       `json:"perms"`
	TZOffsets   []int     `json:"tzo"`
	AutoErr     bool      `json:"aerr"`
	Activated   bool      `json:"act"`
	Input       bool      `json:"inp"`
	WDType      string    `json:"wdtype"`
	GLHash      string    `json:"glh"`
	PlatAPIs    *PlatAPIs `json:"papi"`
	Plugins2    *Plugins  `json:"plg"`
	TimerStep   float64   `json:"tick"`
	Locale      string    `json:"loc"`
	Process     bool      `json:"proc"`
	Brave       bool      `json:"brave"` // navigator.brave (farbles canvas/plugins by design)
	GPUFallback bool      `json:"gpufb"`
}

type Plugins struct {
	Real  bool     `json:"real"`
	Names []string `json:"names"`
	Mimes int      `json:"mimes"`
}

// EyeDropper and WebHID exist only on desktop Chrome, the Contact Picker only on Android.
type PlatAPIs struct {
	Desktop bool `json:"desk"`
	Android bool `json:"andr"`
}

type Fonts struct {
	SegoeUI    bool `json:"segoe"`
	Consolas   bool `json:"consolas"`
	DejaVu     bool `json:"dejavu"`
	Liberation bool `json:"liberation"`
	HelvNeue   bool `json:"hneue"`
	Menlo      bool `json:"menlo"`
}

// Stealth patches applied to the top window often miss new browsing contexts.
type Iframe struct {
	UA        string `json:"ua"`
	Webdriver bool   `json:"wd"`
	Platform  string `json:"plat"`
	TZ        string `json:"tz"`
}

type Brand struct {
	Brand   string `json:"brand"`
	Version string `json:"version"`
}

// Spoofing navigator in the page usually forgets the worker scope.
type Worker struct {
	UA        string   `json:"ua"`
	Langs     []string `json:"langs"`
	HWC       int      `json:"hwc"`
	Webdriver bool     `json:"wd"`
	Platform  string   `json:"pl"`
	DevMem    float64  `json:"dm"`
	TZ        string   `json:"tz"`
	GL        string   `json:"gl"`
	GLHash    string   `json:"glh"`
}

type UAView struct {
	Family      string
	EngineMajor int
	Mobile      bool
	OS          string
	SecCHUA     string
	AcceptLang  string
}

type Weights func(code string) int
