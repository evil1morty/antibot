package feeds

import (
	"bytes"
	"encoding/csv"
	"regexp"
	"strings"
)

func init() {
	parsers["salesforce-ja3"] = parseHashDescCSV
}

var (
	ja3BrowserRe = regexp.MustCompile(`(?i)msie|trident/|internet explorer|mozilla/|opera|safari|chrom|firefox|\bedge\b`)
	// "Malware Test FP" rows are traffic captured on infected machines; the
	// client is often the victim's own browser, so they prove nothing.
	ja3TestFPRe  = regexp.MustCompile(`(?i)test fp`)
	ja3MalwareRe = regexp.MustCompile(`(?i)malware:|dridex|qakbot|qbot|emotet|trickbot|icedid|ursnif|gozi|gootkit|\btbot\b|skynet|zeus|tofsee|cobalt ?strike|sliver|meterpreter|\brat\b|stealer|botnet|adware`)
	ja3ScannerRe = regexp.MustCompile(`(?i)metasploit|scanner|nmap|sslyze|sslscan|testssl|masscan|zgrab|burp`)
	// Labels describing shared system TLS stacks or guesses. Browsers on the
	// same OS produce these JA3s too, so they must never count against a
	// client.
	ja3AmbiguousRe = regexp.MustCompile(`(?i)used by many|many (programs|apps|desktop)|default|unknown|maybe|possibly|multiple platforms|electron|node-webkit|generic|system|framework|cfnetwork|nsurlsession|networking`)
)

// classifyJA3 decides kind/family for a JA3 catalogue description.
// Order matters: browser > test sample > explicit malware > scanner >
// ambiguous > tool.
func classifyJA3(desc string) (kind, family string) {
	fam := familyOf(desc)
	switch {
	case fam != "" || ja3BrowserRe.MatchString(desc):
		return "browser", fam
	case ja3TestFPRe.MatchString(desc) && !strings.Contains(strings.ToLower(desc), "malware:"):
		return "unknown", ""
	case ja3MalwareRe.MatchString(desc):
		return "malware", ""
	case ja3ScannerRe.MatchString(desc):
		return "tool", ""
	case ja3AmbiguousRe.MatchString(desc):
		return "unknown", ""
	}
	return "tool", ""
}

// parseHashDescCSV reads "md5,description" rows (salesforce/ja3 lists).
// The file starts with a quoted multi-line copyright record.
func parseHashDescCSV(_ Env, _ Feed, body []byte) (Result, error) {
	r := csv.NewReader(bytes.NewReader(body))
	r.FieldsPerRecord = -1
	r.LazyQuotes = true
	rows, err := r.ReadAll()
	if err != nil {
		return Result{}, err
	}
	var res Result
	for _, rec := range rows {
		if len(rec) < 2 {
			continue
		}
		h := strings.ToLower(strings.TrimSpace(rec[0]))
		if !md5Hex.MatchString(h) {
			continue
		}
		desc := strings.TrimSpace(strings.Join(rec[1:], ","))
		kind, fam := classifyJA3(desc)
		res.Fingerprints = append(res.Fingerprints, Fingerprint{JA3: h, Client: desc, Family: fam, Kind: kind})
	}
	return res, nil
}
