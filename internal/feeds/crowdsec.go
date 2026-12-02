package feeds

import (
	"encoding/json"
	"strings"

	"github.com/evil1morty/antibot/internal/ipset"
)

// parseCrowdSec reads a CrowdSec LAPI decisions stream
// (/v1/decisions/stream?startup=true); "ban" decisions on IPs and ranges
// become ranges, including the community blocklist when the agent is enrolled.
func parseCrowdSec(_ Env, _ Feed, body []byte) (Result, error) {
	var in struct {
		New []struct {
			Value string `json:"value"`
			Scope string `json:"scope"`
			Type  string `json:"type"`
		} `json:"new"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return Result{}, err
	}
	var res Result
	for _, d := range in.New {
		if !strings.EqualFold(d.Type, "ban") {
			continue
		}
		switch strings.ToLower(d.Scope) {
		case "ip", "range":
			if r, ok := ipset.Parse(d.Value); ok {
				res.Ranges = append(res.Ranges, r)
			}
		}
	}
	return res, nil
}
