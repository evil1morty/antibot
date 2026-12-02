package feeds

import (
	"bytes"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"

	"antibot/internal/ua"
)

// ja4Valid matches a well-formed JA4 (rejects the corrupted rows reported
// in FoxIO-LLC/ja4#286, whose b section holds garbage bytes).
var ja4Valid = regexp.MustCompile(`^[tqd](1[0-3]|s[1-3]|d[1-3]|00)[di][0-9]{4}[0-9a-zA-Z]{2}_[0-9a-f]{12}_[0-9a-f]{12}$`)

// ValidJA4 reports whether s is a well-formed JA4 fingerprint.
func ValidJA4(s string) bool { return ja4Valid.MatchString(s) }

var (
	malwareRe = regexp.MustCompile(`(?i)sliver|cobalt ?strike|icedid|qakbot|emotet|trickbot|metasploit|meterpreter|havoc|brute ratel|mythic|lumma|stealer|\brat\b|beacon`)
	toolRe    = regexp.MustCompile(`(?i)ngrok|anydesk|softether|teamviewer|nmap|masscan|zgrab|nuclei|burp|scanner`)
	libRe     = regexp.MustCompile(`(?i)^(python|golang|go|java|curl|wget|node|openssl|rust|ruby|php|\.net|okhttp)\b`)
)

// parseJA4DB reads the old, free ja4db.com full export (a JSON array).
// Only "verified" rows produce decisive labels; the unverified bulk are
// crowd observations (JA4 seen with a self-reported User-Agent) and are
// stored as kind "unknown" with the observed UA-family split in the note.
func parseJA4DB(_ Env, _ Feed, body []byte) (Result, error) {
	type row struct {
		App      *string `json:"application"`
		Lib      *string `json:"library"`
		UA       *string `json:"user_agent_string"`
		Verified bool    `json:"verified"`
		Notes    *string `json:"notes"`
		JA4      *string `json:"ja4_fingerprint"`
		JA4T     *string `json:"ja4t_fingerprint"`
	}
	str := func(p *string) string {
		if p == nil {
			return ""
		}
		return strings.TrimSpace(*p)
	}
	type agg struct {
		label    string
		verified bool
		notes    string
		fam      map[ua.Family]int
		total    int
	}
	all := map[string]*agg{}
	dec := json.NewDecoder(bytes.NewReader(body))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('[') {
		return Result{}, fmt.Errorf("expected a JSON array")
	}
	invalid := 0
	var ja4t []Fingerprint
	for dec.More() {
		var r row
		if err := dec.Decode(&r); err != nil {
			return Result{}, err
		}
		ja4 := str(r.JA4)
		if t := str(r.JA4T); t != "" && r.Verified && ja4 == "" {
			label := strings.TrimSpace(str(r.App) + " " + str(r.Lib))
			// Unlabelled rows include every desktop OS default (e.g. the
			// Windows 10/11 SYN): never treat them as tools.
			kind := "unknown"
			switch {
			case label == "":
			case malwareRe.MatchString(label):
				kind = "malware"
			case familyOf(label) != "":
				kind = "browser"
			default:
				kind = "tool"
			}
			ja4t = append(ja4t, Fingerprint{JA4T: t, Client: label, Kind: kind, Note: "ja4db verified JA4T"})
		}
		if ja4 == "" {
			continue
		}
		if !ValidJA4(ja4) {
			invalid++
			continue
		}
		a := all[ja4]
		if a == nil {
			a = &agg{fam: map[ua.Family]int{}}
			all[ja4] = a
		}
		if r.Verified {
			label := strings.TrimSpace(str(r.App) + " " + str(r.Lib))
			if label != "" && !a.verified {
				a.label, a.verified, a.notes = label, true, str(r.Notes)
			}
			continue
		}
		if u := str(r.UA); u != "" {
			a.fam[ua.Parse(u).Family]++
			a.total++
		}
	}
	var res Result
	for ja4, a := range all {
		fp := Fingerprint{JA4: ja4, JA4Stable: ja4, Kind: "unknown"}
		if a.verified {
			fp.Client = a.label
			fp.Note = "ja4db verified"
			if a.notes != "" {
				fp.Note += ": " + a.notes
			}
			switch l := a.label; {
			case malwareRe.MatchString(l + " " + a.notes):
				fp.Kind = "malware"
			case familyOf(l) != "":
				fp.Kind, fp.Family = "browser", familyOf(l)
			case libRe.MatchString(l):
				fp.Kind = "library"
			case toolRe.MatchString(l):
				fp.Kind = "tool"
			}
		} else {
			fp.Client = "observed"
			fp.Note = "ja4db observations (unverified UAs): " + famSplit(a.fam, a.total)
		}
		res.Fingerprints = append(res.Fingerprints, fp)
	}
	res.Fingerprints = append(res.Fingerprints, ja4t...)
	if invalid > 0 && len(res.Fingerprints) == 0 {
		return res, fmt.Errorf("all %d fingerprints invalid", invalid)
	}
	return res, nil
}

func famSplit(m map[ua.Family]int, total int) string {
	type kv struct {
		f ua.Family
		n int
	}
	var xs []kv
	for f, n := range m {
		xs = append(xs, kv{f, n})
	}
	sort.Slice(xs, func(i, j int) bool { return xs[i].n > xs[j].n })
	var parts []string
	for _, x := range xs {
		name := string(x.f)
		if name == "" {
			name = "other"
		}
		parts = append(parts, fmt.Sprintf("%s %d", name, x.n))
	}
	return fmt.Sprintf("%d seen; %s", total, strings.Join(parts, ", "))
}

func init() { parsers["ja4db"] = parseJA4DB }
