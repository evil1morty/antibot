package feeds

import (
	"encoding/json"
	"regexp"
	"strings"

	"antibot/internal/tcpfp"
)

func init() {
	parsers["p0f"] = func(_ Env, _ Feed, body []byte) (Result, error) {
		s, err := tcpfp.ParseP0f(body)
		return Result{TCPSigs: s}, err
	}
	parsers["satori-tcp"] = func(_ Env, _ Feed, body []byte) (Result, error) {
		s, err := tcpfp.ParseSatori(body)
		return Result{TCPSigs: s}, err
	}
	parsers["satori-ua"] = parseSatoriUA
}

// satoriClass maps Satori device classes to bot categories; other classes
// (phones, desktop OSes) describe ordinary browsers and are skipped.
var satoriClass = map[string]string{
	"multimedia device": "iot-device", "smartwatch": "iot-device", "digital media receiver": "iot-device",
	"game console": "iot-device", "digital signage": "iot-device", "printer": "iot-device", "smarttv": "iot-device",
	"scanner": "scanner", "wordpress server": "scanner",
}

func parseSatoriUA(_ Env, _ Feed, body []byte) (Result, error) {
	var in []struct {
		Name       string `json:"name"`
		OSClass    string `json:"os_class"`
		DeviceType string `json:"device_type"`
		Tests      []struct {
			Match string `json:"matchtype"`
			UA    string `json:"webuseragent"`
		} `json:"tests"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return Result{}, err
	}
	var res Result
	seen := map[string]bool{}
	for _, e := range in {
		cat := satoriClass[strings.ToLower(strings.TrimSpace(e.DeviceType))]
		if cat == "" {
			cat = satoriClass[strings.ToLower(strings.TrimSpace(e.OSClass))]
		}
		if cat == "" {
			continue
		}
		for _, t := range e.Tests {
			u := strings.TrimSpace(t.UA)
			if len(u) < 4 || seen[u] {
				continue
			}
			seen[u] = true
			pat := "(?i)" + regexp.QuoteMeta(u)
			if t.Match == "exact" {
				pat = "^" + regexp.QuoteMeta(u) + "$"
			}
			res.Bots = append(res.Bots, Bot{ExtID: u, Name: e.Name, Categories: []string{cat}, Patterns: []string{pat}})
		}
	}
	return res, nil
}
