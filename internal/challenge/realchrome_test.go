package challenge

import (
	"encoding/json"
	"testing"

	"antibot/internal/ua"
)

// Real submissions captured on the box with the current challenge page:
// a non-automated branded Chrome 157 (GUI, Linux; the box is a UTC server),
// and the same Chrome started with a Windows User-Agent (a classic
// scraper setup).
const realChrome157 = `{"hdr_ua": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36", "sec_ch_ua": "\"Not-A.Brand\";v=\"99\", \"Google Chrome\";v=\"157\", \"Chromium\";v=\"157\"", "accept_language": "en-US,en;q=0.9", "sub": {"t": "eyJuIjoiejM3RTN1NVdkYWVDT3Nabk15MVV5USIsImkiOjE3OTYxNzIxMzYwMTQsImUiOjE3OTYyNTg1MzYsImQiOjEyLCJiIjoieCIsInIiOiIvIn0.cVdRo7nYUj6LgwTHv_o7TGMydvJdlw_K7M0y6BCUmnE", "c": "1690", "s": {"ua": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36", "uad": true, "brands": [{"brand": "Not-A.Brand", "version": "99"}, {"brand": "Google Chrome", "version": "157"}, {"brand": "Chromium", "version": "157"}], "mob": false, "plat": "Linux", "wd": false, "langs": ["en-US", "en"], "plugins": 5, "hwc": 4, "tz": "UTC", "outer": [1050, 673], "scr": [1280, 800], "glr": "", "chr": true, "cdp": false, "evl": 33, "ntf": false, "glb": false, "wdt": false, "pl": "Linux x86_64", "ifr": {"ua": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36", "wd": false, "plat": "Linux x86_64", "tz": "UTC"}, "eng": "v8", "uadn": true, "ftr": true, "vis": "visible", "cnv": false, "det": false, "dm": 8, "glx": false, "mtp": 0, "sbw": 15, "fonts": {"segoe": false, "consolas": false, "dejavu": true, "liberation": true, "hneue": false, "menlo": false}, "tmd": 0, "bid": "", "osc": "", "h264": "probably", "tamp": [], "tzo": [0, 0], "wdtype": "boolean", "perms": 0, "w": {"ua": "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36", "langs": ["en-US", "en"], "hwc": 4, "wd": false, "pl": "Linux x86_64", "dm": 8, "tz": "UTC", "gl": ""}, "aerr": false, "inp": false, "act": false}, "p": "3484291899"}}`

const spoofedChrome157 = `{"hdr_ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36", "sec_ch_ua": "\"Not-A.Brand\";v=\"99\", \"Google Chrome\";v=\"157\", \"Chromium\";v=\"157\"", "accept_language": "en-US,en;q=0.9", "sub": {"t": "eyJuIjoiejM3RTN1NVdkYWVDT3Nabk15MVV5USIsImkiOjE3OTYxNzIxMzYwMTQsImUiOjE3OTYyNTg1MzYsImQiOjEyLCJiIjoieCIsInIiOiIvIn0.cVdRo7nYUj6LgwTHv_o7TGMydvJdlw_K7M0y6BCUmnE", "c": "1690", "s": {"ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36", "uad": true, "brands": [{"brand": "Not-A.Brand", "version": "99"}, {"brand": "Google Chrome", "version": "157"}, {"brand": "Chromium", "version": "157"}], "mob": false, "plat": "Linux", "wd": false, "langs": ["en-US", "en"], "plugins": 5, "hwc": 4, "tz": "UTC", "outer": [1050, 673], "scr": [1280, 800], "glr": "", "chr": true, "cdp": false, "evl": 33, "ntf": false, "glb": false, "wdt": false, "pl": "Linux x86_64", "ifr": {"ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36", "wd": false, "plat": "Linux x86_64", "tz": "UTC"}, "eng": "v8", "uadn": true, "ftr": true, "vis": "visible", "cnv": false, "det": false, "dm": 8, "glx": false, "mtp": 0, "sbw": 15, "fonts": {"segoe": false, "consolas": false, "dejavu": true, "liberation": true, "hneue": false, "menlo": false}, "tmd": 0, "bid": "", "osc": "", "h264": "probably", "tamp": [], "tzo": [0, 0], "wdtype": "boolean", "perms": 0, "w": {"ua": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/157.0.0.0 Safari/537.36", "langs": ["en-US", "en"], "hwc": 4, "wd": false, "pl": "Linux x86_64", "dm": 8, "tz": "UTC", "gl": ""}, "aerr": false, "inp": false, "act": false}, "p": "3484291899"}}`

func scoreRecord(t *testing.T, raw string, w Weights) (int, []string) {
	t.Helper()
	var rec struct {
		UA   string     `json:"hdr_ua"`
		CHUA string     `json:"sec_ch_ua"`
		AL   string     `json:"accept_language"`
		Sub  Submission `json:"sub"`
	}
	if err := json.Unmarshal([]byte(raw), &rec); err != nil {
		t.Fatal(err)
	}
	p := ua.Parse(rec.UA)
	view := UAView{Family: string(p.Family), EngineMajor: p.EngineMajor, Mobile: p.Mobile, OS: p.OS, SecCHUA: rec.CHUA, AcceptLang: rec.AL}
	return Score(rec.Sub.Signals, rec.UA, view, w)
}

func TestRealChrome157Clean(t *testing.T) {
	// The box is a UTC server, so the (correct, soft) UTC hint is excluded.
	w := func(code string) int {
		if code == "js-tz-utc" {
			return 0
		}
		return 10
	}
	if score, why := scoreRecord(t, realChrome157, w); score != 0 {
		t.Fatalf("real Chrome 157 scored %d: %v", score, why)
	}
}

func TestSpoofedWindowsChromeCaught(t *testing.T) {
	_, why := scoreRecord(t, spoofedChrome157, func(string) int { return 10 })
	need := map[string]bool{"js-platform-mismatch": false, "js-fonts-missing-os": false, "js-fonts-linux-on-windows": false}
	for _, r := range why {
		if _, ok := need[r]; ok {
			need[r] = true
		}
	}
	for code, hit := range need {
		if !hit {
			t.Errorf("Linux Chrome claiming Windows: %s not raised (%v)", code, why)
		}
	}
}
