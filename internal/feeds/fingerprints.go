package feeds

import (
	"bufio"
	"bytes"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/evil1morty/antibot/internal/fp"
)

func familyOf(name string) string {
	n := strings.ToLower(name)
	switch {
	case strings.Contains(n, "firefox"), strings.Contains(n, "gecko"), strings.Contains(n, "tor browser"):
		return "gecko"
	case strings.Contains(n, "safari"), strings.Contains(n, "webkit"):
		return "webkit"
	case strings.Contains(n, "chrom"), strings.Contains(n, "edge"), strings.Contains(n, "opera"), strings.Contains(n, "brave"):
		return "chromium"
	}
	return ""
}

func parseFoxIO(_ Env, _ Feed, body []byte) (Result, error) {
	r := csv.NewReader(bytes.NewReader(body))
	r.FieldsPerRecord = -1
	rows, err := r.ReadAll()
	if err != nil {
		return Result{}, err
	}
	if len(rows) < 2 {
		return Result{}, errors.New("empty csv")
	}
	col := map[string]int{}
	for i, h := range rows[0] {
		col[strings.ToLower(strings.TrimSpace(h))] = i
	}
	get := func(rec []string, k string) string {
		if i, ok := col[k]; ok && i < len(rec) {
			return strings.TrimSpace(rec[i])
		}
		return ""
	}
	var res Result
	for _, rec := range rows[1:] {
		ja4, ja4t := get(rec, "ja4"), get(rec, "ja4t")
		if ja4 == "" && ja4t == "" {
			continue
		}
		app, lib, notes := get(rec, "application"), get(rec, "library"), get(rec, "notes")
		client := strings.TrimSpace(strings.Join([]string{app, lib}, " "))
		kind := "unknown"
		fam := familyOf(app)
		low := strings.ToLower(app + " " + notes)
		switch {
		case strings.Contains(low, "malware"), strings.Contains(low, "c2"), strings.Contains(low, "rat"), strings.Contains(low, "stealer"):
			kind = "malware"
		case fam != "" || strings.Contains(strings.ToLower(app), "browser"):
			kind = "browser"
		case app == "" && lib != "":
			kind = "library"
		case app != "":
			kind = "tool"
		}
		res.Fingerprints = append(res.Fingerprints, Fingerprint{JA4: ja4, JA4T: ja4t, Client: client, Family: fam, Kind: kind, Note: notes})
	}
	return res, nil
}

// TLS extension names used by curl-impersonate signature files.
var extIDs = map[string]uint16{
	"server_name": 0x0000, "status_request": 0x0005, "supported_groups": 0x000a, "ec_point_formats": 0x000b,
	"signature_algorithms": 0x000d, "application_layer_protocol_negotiation": 0x0010,
	"signed_certificate_timestamp": 0x0012, "padding": 0x0015, "extended_master_secret": 0x0017,
	"compress_certificate": 0x001b, "record_size_limit": 0x001c, "delegated_credentials": 0x0022,
	"session_ticket": 0x0023, "pre_shared_key": 0x0029, "early_data": 0x002a, "supported_versions": 0x002b,
	"psk_key_exchange_modes": 0x002d, "keyshare": 0x0033, "application_settings": 0x4469,
	"application_settings_new": 0x44cd, "trust_anchors": 0xca34, "encrypted_client_hello": 0xfe0d,
	"renegotiation_info": 0xff01, "GREASE": 0x0a0a,
}

var tlsVersions = map[string]uint16{
	"TLS_VERSION_1_3": 0x0304, "TLS_VERSION_1_2": 0x0303, "TLS_VERSION_1_1": 0x0302, "TLS_VERSION_1_0": 0x0301, "GREASE": 0x0a0a,
}

type sigFile struct {
	Browser struct {
		Name    string `yaml:"name"`
		OS      string `yaml:"os"`
		Version string `yaml:"version"`
	} `yaml:"browser"`
	Signature struct {
		HTTP2 struct {
			Frames []struct {
				Type     string `yaml:"frame_type"`
				StreamID uint32 `yaml:"stream_id"`
				Settings []struct {
					Key   uint16 `yaml:"key"`
					Value uint32 `yaml:"value"`
				} `yaml:"settings"`
				Increment     uint32   `yaml:"window_size_increment"`
				Headers       []string `yaml:"headers"`
				Pseudo        []string `yaml:"pseudo_headers"`
				Exclusive     *int     `yaml:"exclusive"`
				Dependency    uint32   `yaml:"stream_dependency"`
				Weight        int      `yaml:"weight"`
				PriorityExcl  *int     `yaml:"priority_exclusive"`
				PriorityDep   uint32   `yaml:"priority_stream_dependency"`
				PriorityWeigh int      `yaml:"priority_weight"`
			} `yaml:"frames"`
		} `yaml:"http2"`
		TLS struct {
			Ciphers    []any `yaml:"ciphersuites"`
			Extensions []struct {
				Type     string   `yaml:"type"`
				Versions []any    `yaml:"supported_versions"`
				SigAlgs  []uint16 `yaml:"sig_hash_algs"`
				ALPN     []string `yaml:"alpn_list"`
			} `yaml:"extensions"`
		} `yaml:"tls_client_hello"`
	} `yaml:"signature"`
}

func anyU16(v any, names map[string]uint16) (uint16, bool) {
	switch x := v.(type) {
	case int:
		return uint16(x), true
	case string:
		u, ok := names[x]
		return u, ok
	}
	return 0, false
}

// SignatureFingerprint computes JA4 + Akamai from a curl-impersonate file.
func SignatureFingerprint(b []byte) (Fingerprint, error) {
	var s sigFile
	if err := yaml.Unmarshal(b, &s); err != nil {
		return Fingerprint{}, err
	}
	var h fp.Hello
	for _, c := range s.Signature.TLS.Ciphers {
		if u, ok := anyU16(c, map[string]uint16{"GREASE": 0x0a0a}); ok {
			h.Ciphers = append(h.Ciphers, u)
		}
	}
	for _, e := range s.Signature.TLS.Extensions {
		id, ok := extIDs[e.Type]
		if !ok {
			return Fingerprint{}, fmt.Errorf("unknown extension %q", e.Type)
		}
		h.Extensions = append(h.Extensions, id)
		for _, v := range e.Versions {
			if u, ok := anyU16(v, tlsVersions); ok {
				h.Versions = append(h.Versions, u)
			}
		}
		if len(e.SigAlgs) > 0 {
			h.SigAlgs = e.SigAlgs
		}
		if len(e.ALPN) > 0 {
			h.ALPN = e.ALPN
		}
	}
	// "partial: true" profiles list supported_versions and ALPN without
	// contents; every browser sends TLS 1.3+1.2 and h2,http/1.1 there.
	for _, id := range h.Extensions {
		if id == 0x002b && len(h.Versions) == 0 {
			h.Versions = []uint16{0x0304, 0x0303}
		}
		if id == 0x0010 && len(h.ALPN) == 0 {
			h.ALPN = []string{"h2", "http/1.1"}
		}
	}
	if len(h.Ciphers) == 0 || len(h.Extensions) == 0 {
		return Fingerprint{}, errors.New("no client hello")
	}
	j := fp.Compute(h)

	var settings, prios, pseudo []string
	wu := "00"
	ua := ""
	for _, fr := range s.Signature.HTTP2.Frames {
		switch fr.Type {
		case "SETTINGS":
			for _, kv := range fr.Settings {
				if kv.Key&0x0f0f == 0x0a0a {
					continue // GREASE setting
				}
				settings = append(settings, fmt.Sprintf("%d:%d", kv.Key, kv.Value))
			}
		case "WINDOW_UPDATE":
			if fr.StreamID == 0 && wu == "00" {
				wu = strconv.FormatUint(uint64(fr.Increment), 10)
			}
		case "PRIORITY":
			excl := 0
			if fr.Exclusive != nil {
				excl = *fr.Exclusive
			}
			prios = append(prios, fmt.Sprintf("%d:%d:%d:%d", fr.StreamID, excl, fr.Dependency, fr.Weight))
		case "HEADERS":
			if pseudo == nil {
				for _, p := range fr.Pseudo {
					if len(p) > 1 {
						pseudo = append(pseudo, p[1:2])
					}
				}
				for _, hl := range fr.Headers {
					if k, v, ok := strings.Cut(hl, ": "); ok && strings.EqualFold(k, "user-agent") {
						ua = v
					}
				}
			}
		}
	}
	pr := "0"
	if len(prios) > 0 {
		pr = strings.Join(prios, ",")
	}
	h2 := ""
	if len(settings) > 0 {
		h2 = strings.Join(settings, ";") + "|" + wu + "|" + pr + "|" + strings.Join(pseudo, ",")
	}
	client := strings.TrimSpace(s.Browser.Name + " " + s.Browser.Version + " " + s.Browser.OS)
	return Fingerprint{JA4: j.Full, JA4Stable: j.Stable, H2: h2, Client: client, Family: familyOf(s.Browser.Name),
		Kind: "browser", UserAgent: ua}, nil
}

func parseCurlImpersonate(env Env, _ Feed, body []byte) (Result, error) {
	var list []struct {
		Name        string `json:"name"`
		DownloadURL string `json:"download_url"`
	}
	if err := json.Unmarshal(body, &list); err != nil {
		return Result{}, fmt.Errorf("directory listing: %w", err)
	}
	var res Result
	var errs []string
	for _, f := range list {
		if !strings.HasSuffix(f.Name, ".yaml") || f.DownloadURL == "" {
			continue
		}
		got, err := env.Fetch.Get(env.Ctx, f.DownloadURL, "", "")
		if err != nil {
			errs = append(errs, f.Name+": "+err.Error())
			continue
		}
		fpr, err := SignatureFingerprint(got.Body)
		if err != nil {
			errs = append(errs, f.Name+": "+err.Error())
			continue
		}
		fpr.Note = f.Name
		res.Fingerprints = append(res.Fingerprints, fpr)
	}
	if len(res.Fingerprints) == 0 && len(errs) > 0 {
		return res, errors.New(strings.Join(errs, "; "))
	}
	return res, nil
}

// parsePQCrypta reads the pqcrypta.com JA4 database (CC BY 4.0). Records
// whose label is inferred from a fingerprint family are stored as
// "unknown" so they never drive a decision on their own.
func parsePQCrypta(_ Env, f Feed, body []byte) (Result, error) {
	var in struct {
		Entries []struct {
			Hash           string `json:"hash"`
			Kind           string `json:"kind"`
			Tier           string `json:"tier"`
			Classification string `json:"classification"`
			Description    string `json:"description"`
		} `json:"entries"`
	}
	if err := json.Unmarshal(body, &in); err != nil {
		return Result{}, err
	}
	var res Result
	for _, e := range in.Entries {
		if e.Kind != "ja4" || e.Hash == "" {
			continue
		}
		inferred := strings.Contains(strings.ToLower(e.Description), "inferred")
		kind := "unknown"
		switch e.Classification {
		case "browser":
			kind = "browser"
		case "scanner", "monitor":
			kind = "tool"
		case "api_client":
			kind = "library"
		}
		if inferred && kind != "browser" {
			kind = "unknown"
		}
		fam := ""
		if kind == "browser" && !inferred {
			fam = familyOf(e.Description)
		}
		note := e.Tier + ": " + e.Description
		if len(note) > 300 {
			note = note[:300]
		}
		res.Fingerprints = append(res.Fingerprints, Fingerprint{JA4: e.Hash, Client: e.Classification, Family: fam, Kind: kind, Note: note})
	}
	return res, nil
}

var md5Hex = regexp.MustCompile(`^[0-9a-f]{32}$`)

// parseSSLBLJA3 reads abuse.ch's malware JA3 CSV: hash,first,last,reason.
func parseSSLBLJA3(_ Env, _ Feed, body []byte) (Result, error) {
	var res Result
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		ln := strings.TrimSpace(sc.Text())
		if ln == "" || strings.HasPrefix(ln, "#") {
			continue
		}
		f := strings.Split(ln, ",")
		h := strings.ToLower(strings.TrimSpace(f[0]))
		if !md5Hex.MatchString(h) {
			continue
		}
		reason := ""
		if len(f) >= 4 {
			reason = strings.TrimSpace(f[3])
		}
		res.Fingerprints = append(res.Fingerprints, Fingerprint{JA3: h, Client: reason, Kind: "malware", Note: "abuse.ch SSLBL"})
	}
	return res, sc.Err()
}

// parseTrisulJA3 reads trisul's JA3 catalogue (one JSON object per line).
func parseTrisulJA3(_ Env, _ Feed, body []byte) (Result, error) {
	var res Result
	for _, x := range jsonValues(body) {
		m, ok := x.(map[string]any)
		if !ok {
			continue
		}
		var v struct{ Desc, Hash string }
		v.Desc, _ = m["desc"].(string)
		v.Hash, _ = m["ja3_hash"].(string)
		h := strings.ToLower(strings.TrimSpace(v.Hash))
		if !md5Hex.MatchString(h) || v.Desc == "" {
			continue
		}
		kind, fam := classifyJA3(v.Desc)
		res.Fingerprints = append(res.Fingerprints, Fingerprint{JA3: h, Client: v.Desc, Family: fam, Kind: kind})
	}
	return res, nil
}

// jsonValues decodes a JSON document or an NDJSON/JSONL stream. Streams
// are read line by line so comment or broken lines are skipped instead of
// truncating everything after them.
func jsonValues(b []byte) []any {
	var whole any
	if err := json.Unmarshal(b, &whole); err == nil {
		return []any{whole}
	}
	var out []any
	sc := bufio.NewScanner(bytes.NewReader(b))
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	for sc.Scan() {
		ln := bytes.TrimSpace(sc.Bytes())
		if len(ln) == 0 || (ln[0] != '{' && ln[0] != '[') {
			continue
		}
		var v any
		if json.Unmarshal(ln, &v) == nil {
			out = append(out, v)
		}
	}
	return out
}
