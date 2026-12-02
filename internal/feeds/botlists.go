package feeds

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"gopkg.in/yaml.v3"
)

func parseArcjet(env Env, _ Feed, body []byte) (Result, error) {
	var in []struct {
		ID         string   `json:"id"`
		Categories []string `json:"categories"`
		URL        string   `json:"url"`
		Pattern    struct {
			Accepted  []string `json:"accepted"`
			Forbidden []string `json:"forbidden"`
		} `json:"pattern"`
		Verification []struct {
			Type    string   `json:"type"`
			Masks   []string `json:"masks"`
			Sources []struct {
				URL string `json:"url"`
			} `json:"sources"`
		} `json:"verification"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return Result{}, err
	}
	var res Result
	feedSeen := map[string]bool{}
	for _, b := range in {
		if len(b.Pattern.Accepted) == 0 {
			continue
		}
		bot := Bot{ExtID: b.ID, Name: b.ID, URL: b.URL, Patterns: b.Pattern.Accepted, Negate: b.Pattern.Forbidden}
		for _, c := range b.Categories {
			bot.Categories = append(bot.Categories, NormCategory(c))
		}
		for _, v := range b.Verification {
			switch v.Type {
			case "cidr", "ip":
				for _, s := range v.Sources {
					if s.URL == "" || excluded(s.URL, env.VerifyExclude) {
						continue
					}
					name := "arcjet-" + slug(s.URL)
					bot.VerifyFeeds = append(bot.VerifyFeeds, name)
					if !feedSeen[name] {
						feedSeen[name] = true
						res.BotFeeds = append(res.BotFeeds, Feed{Name: name, Kind: "bot_ip", Format: "auto", URL: s.URL, RefreshHours: 24, Origin: "arcjet", Enabled: true})
					}
				}
			case "dns":
				for _, m := range v.Masks {
					if i := strings.LastIndex(m, "*"); i >= 0 {
						m = m[i+1:]
					}
					if m = strings.ToLower(strings.TrimSpace(m)); strings.Count(m, ".") >= 2 {
						if !strings.HasPrefix(m, ".") {
							m = "." + strings.TrimLeft(m, "-")
						}
						bot.VerifyDNS = append(bot.VerifyDNS, m)
					}
				}
			}
		}
		res.Bots = append(res.Bots, bot)
	}
	return res, nil
}

func parseMatomo(_ Env, _ Feed, body []byte) (Result, error) {
	var in []struct {
		Regex    string `yaml:"regex"`
		Name     string `yaml:"name"`
		Category string `yaml:"category"`
		URL      string `yaml:"url"`
	}
	if err := yaml.Unmarshal(body, &in); err != nil {
		return Result{}, err
	}
	var res Result
	seen := map[string]int{}
	for _, b := range in {
		if b.Regex == "" {
			continue
		}
		id := b.Name
		if n := seen[id]; n > 0 {
			id = fmt.Sprintf("%s#%d", b.Name, n)
		}
		seen[b.Name]++
		cat := NormCategory(b.Category)
		if cat == "" {
			cat = "crawler"
		}
		// device-detector matches case-insensitively after a non-letter boundary.
		pat := "(?i)(?:^|[^A-Z_-])(?:" + b.Regex + ")"
		res.Bots = append(res.Bots, Bot{ExtID: id, Name: b.Name, URL: b.URL, Categories: []string{cat}, Patterns: []string{pat}})
	}
	return res, nil
}

func parseAIRobots(_ Env, f Feed, body []byte) (Result, error) {
	var in map[string]struct {
		Operator string `json:"operator"`
		Function string `json:"function"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return Result{}, err
	}
	cat := f.Category
	if cat == "" {
		cat = "ai"
	}
	var res Result
	for k := range in {
		if strings.HasPrefix(k, "__") || strings.TrimSpace(k) == "" {
			continue
		}
		res.Bots = append(res.Bots, Bot{ExtID: k, Name: k, Categories: []string{cat}, Patterns: []string{"(?i)" + regexp.QuoteMeta(k)}})
	}
	return res, nil
}

func parseCrawlerUA(_ Env, f Feed, body []byte) (Result, error) {
	var in []struct {
		Pattern string   `json:"pattern"`
		URL     string   `json:"url"`
		Tags    []string `json:"tags"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return Result{}, err
	}
	var res Result
	for _, b := range in {
		if b.Pattern == "" {
			continue
		}
		cats := []string{f.Category}
		for _, t := range b.Tags {
			cats = append(cats, NormCategory(t))
		}
		res.Bots = append(res.Bots, Bot{ExtID: b.Pattern, Name: strings.ReplaceAll(b.Pattern, `\`, ""), URL: b.URL, Categories: cats, Patterns: []string{b.Pattern}})
	}
	return res, nil
}

func parseRegexLines(_ Env, f Feed, body []byte) (Result, error) {
	var res Result
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		p := strings.TrimSpace(sc.Text())
		if p == "" || strings.HasPrefix(p, "#") {
			continue
		}
		// nginx-ultimate-bad-bot-blocker: case-insensitive, word-bounded.
		res.Bots = append(res.Bots, Bot{ExtID: p, Name: strings.ReplaceAll(p, `\`, ""), Categories: []string{f.Category},
			Patterns: []string{`(?i)\b(?:` + p + `)\b`}})
	}
	return res, sc.Err()
}

// parseLiteralLines treats each non-comment line as a literal,
// case-insensitive User-Agent substring.
func parseLiteralLines(_ Env, f Feed, body []byte) (Result, error) {
	var res Result
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		p := strings.TrimSpace(sc.Text())
		if p == "" || strings.HasPrefix(p, "#") || len(p) < 3 || seen[strings.ToLower(p)] {
			continue
		}
		seen[strings.ToLower(p)] = true
		res.Bots = append(res.Bots, Bot{ExtID: p, Name: p, Categories: []string{f.Category}, Patterns: []string{"(?i)" + regexp.QuoteMeta(p)}})
	}
	return res, sc.Err()
}
