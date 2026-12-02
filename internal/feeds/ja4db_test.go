package feeds

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	"github.com/evil1morty/antibot/internal/fp"
)

func TestParseJA4DB(t *testing.T) {
	body := []byte(`[
 {"application":"Sliver Agent","library":null,"verified":true,"notes":"","ja4_fingerprint":"t13d190900_9dc949149365_97f8aa674fd9","user_agent_string":null},
 {"application":"Chrome ","library":null,"verified":true,"notes":"","ja4_fingerprint":"t13d1516h2_8daaf6152771_02713d6af862","user_agent_string":null},
 {"application":null,"library":null,"verified":false,"ja4_fingerprint":"t13d1517h2_8daaf6152771_b0da82dd1658","user_agent_string":"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/125.0.0.0 Safari/537.36"},
 {"application":null,"library":null,"verified":false,"ja4_fingerprint":"t13d1517h2_8daaf6152771_b0da82dd1658","user_agent_string":"curl/8.0"},
 {"application":null,"library":null,"verified":false,"ja4_fingerprint":"t12d0012h2_³\u0088g8I_abe594c0d58a","user_agent_string":"x"},
 {"application":"Nmap","verified":true,"ja4_fingerprint":null,"ja4t_fingerprint":"1024_2_1460_00"},
 {"application":null,"library":null,"verified":true,"ja4_fingerprint":null,"ja4t_fingerprint":"64240_2-1-3-1-1-4_1460_8"}
]`)
	res, err := parseJA4DB(Env{}, Feed{}, body)
	if err != nil {
		t.Fatal(err)
	}
	got := map[string]Fingerprint{}
	for _, f := range res.Fingerprints {
		if f.JA4 == "" {
			switch f.JA4T {
			case "1024_2_1460_00":
				if f.Client != "Nmap" || f.Kind != "tool" {
					t.Errorf("nmap JA4T row: %+v", f)
				}
			case "64240_2-1-3-1-1-4_1460_8": // Windows default SYN, unlabelled
				if f.Kind != "unknown" {
					t.Errorf("unlabelled JA4T must not be a tool: %+v", f)
				}
			}
			continue
		}
		got[f.JA4] = f
	}
	if len(got) != 3 || len(res.Fingerprints) != 5 {
		t.Fatalf("want 3 valid JA4 (corrupted dropped) + 1 JA4T, got %d/%d: %+v", len(got), len(res.Fingerprints), got)
	}
	if f := got["t13d190900_9dc949149365_97f8aa674fd9"]; f.Kind != "malware" {
		t.Errorf("sliver: %+v", f)
	}
	if f := got["t13d1516h2_8daaf6152771_02713d6af862"]; f.Kind != "browser" || f.Family != "chromium" {
		t.Errorf("chrome: %+v", f)
	}
	if f := got["t13d1517h2_8daaf6152771_b0da82dd1658"]; f.Kind != "unknown" || f.Note == "" {
		t.Errorf("observed: %+v", f)
	}
}

func TestTrisulSkipsCommentLines(t *testing.T) {
	body := []byte(`{"desc":"Adium 1.5.10 (a)","ja3_hash":"93948924e733e9df15a3bb44404cd909"}
# -- from https://raw.githubusercontent.com/salesforce/ja3/master/lists/osx-nix-ja3.csv --
# Copyright (c) 2017 salesforce.com inc.
{"desc":"Firefox 60","ja3_hash":"b20b44b18b853ef29ab773e921b03422"}
{broken
{"desc":"Sliver beacon","ja3_hash":"0123456789abcdef0123456789abcdef"}
`)
	res, err := parseTrisulJA3(Env{}, Feed{}, body)
	if err != nil {
		t.Fatal(err)
	}
	if len(res.Fingerprints) != 3 {
		t.Fatalf("want 3 records past the comment lines, got %d", len(res.Fingerprints))
	}
	kinds := map[string]string{}
	for _, f := range res.Fingerprints {
		kinds[f.Client] = f.Kind
	}
	if kinds["Firefox 60"] != "browser" || kinds["Sliver beacon"] != "malware" || kinds["Adium 1.5.10 (a)"] != "tool" {
		t.Fatalf("kinds: %v", kinds)
	}
}

func TestClassifyJA3(t *testing.T) {
	cases := map[string][2]string{
		"Malware: Unknown traffic associated with Dridex":       {"malware", ""},
		"Used by many programs on OSX,apple.WebKit.Networking":  {"browser", "webkit"},
		"Used by many desktop apps,Quip,Spotify,GitHub Desktop": {"unknown", ""},
		"Win default thing a la webkit":                         {"browser", "webkit"},
		"Python Requests Library 2.4.3":                         {"tool", ""},
		"Firefox 60":                                            {"browser", "gecko"},
		"Apple Push Notification System, apple.geod":            {"unknown", ""},
		"Chrome Version 60/61.0.3163, Malware Test FP: eitest":  {"browser", "chromium"},
		"Malware Test FP: angler-ek-traffic-01":                 {"unknown", ""},
		"Malware Test FP: dridex-infection-traffic":             {"unknown", ""},
		"Malware: Gootkit":                                      {"malware", ""},
		"Metasploit SSL Scanner":                                {"tool", ""},
		"SCRAPER: DotBot":                                       {"tool", ""},
		"MSIE 10.0 Trident/6.0, Malware Test FP: blackhole-ek":  {"browser", ""},
	}
	for desc, want := range cases {
		k, f := classifyJA3(desc)
		if k != want[0] || f != want[1] {
			t.Errorf("%q -> %s/%s, want %s/%s", desc, k, f, want[0], want[1])
		}
	}
}

func TestSalesforceCSV(t *testing.T) {
	body := []byte("\"Copyright (c) 2017 salesforce.com inc.\nAll rights reserved.\",\n" +
		"61d50e7771aee7f2f4b89a7200b4d45e,\"AcroCEF\"\n" +
		"0a0b0c0d0e0f00112233445566778899,\"curl SNI\"\n")
	res, err := parseHashDescCSV(Env{}, Feed{}, body)
	if err != nil || len(res.Fingerprints) != 2 {
		t.Fatalf("got %d, %v", len(res.Fingerprints), err)
	}
	if res.Fingerprints[1].Client != "curl SNI" || res.Fingerprints[1].Kind != "tool" {
		t.Fatalf("%+v", res.Fingerprints[1])
	}
}

func TestJA3erTruncated(t *testing.T) {
	body := []byte(`[{"User-Agent": "curl/7.68.0", "Count": 5, "md5": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Last_seen": "x"},
 {"User-Agent": "Mozilla/5.0 (Windows NT 10.0) Chrome/90", "Count": 1, "md5": "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "Last_seen": "x"},
 {"User-Agent": "Go-http-client/1.1", "Count": 2, "md5": "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb", "Last_seen": "x"},
 {"User-Agent": "curl/7.1", "Count": 3, "md5": "cccccccccccccccccccccccccccccccc", "Last_seen": "x"},
 {"User-Agent": "Mozilla/5.0 Firefox/90", "Count": 9, "md5": "cccccccccccccccccccccccccccccccc", "Last_seen": "x"},
 {"User-Agent": "Go-http-client/2.0", "Count": 7, "md5": "dddddddddddd`) // cut mid-record
	res, err := parseJA3erUAs(Env{}, Feed{}, body)
	if err != nil {
		t.Fatal(err)
	}
	// a: 5/6 tool -> tool; b: only 2 sightings -> skip; c: 3/12 -> skip; d: truncated.
	if len(res.Fingerprints) != 1 || res.Fingerprints[0].JA3 != "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" || res.Fingerprints[0].Client != "curl" {
		t.Fatalf("got %+v", res.Fingerprints)
	}
}

// A "partial" curl-impersonate profile must yield the JA4 of a real Chrome.
func TestPartialSignatureInference(t *testing.T) {
	body := []byte(`
browser: {name: chrome, os: win10, version: "152"}
signature:
  tls_client_hello:
    partial: true
    ciphersuites: [4865, 4866, 4867, 49195, 49199, 49196, 49200, 52393, 52392, 49171, 49172, 156, 157, 47, 53]
    extensions:
    - type: server_name
    - type: extended_master_secret
    - type: application_layer_protocol_negotiation
    - type: ec_point_formats
    - type: supported_versions
    - type: psk_key_exchange_modes
    - type: renegotiation_info
    - type: supported_groups
    - type: status_request
    - type: signed_certificate_timestamp
    - type: compress_certificate
    - type: session_ticket
    - type: keyshare
    - type: application_settings_new
    - type: encrypted_client_hello
    - type: trust_anchors
    - type: signature_algorithms
      sig_hash_algs: [2308, 2309, 2310, 1027, 2052, 1025, 1283, 2053, 1281, 2054, 1537]
`)
	f, err := SignatureFingerprint(body)
	if err != nil {
		t.Fatal(err)
	}
	if want := "t13d1517h2_8daaf6152771_cb7bf5808d99"; f.JA4 != want {
		t.Fatalf("JA4 %s, want %s (real Chrome 158)", f.JA4, want)
	}
}

func TestCrowdSecStream(t *testing.T) {
	body := []byte(`{"new":[{"value":"1.2.3.4","scope":"Ip","type":"ban"},{"value":"10.0.0.0/8","scope":"Range","type":"ban"},
	 {"value":"5.6.7.8","scope":"Ip","type":"captcha"},{"value":"AS1234","scope":"AS","type":"ban"}],"deleted":[]}`)
	res, err := parseCrowdSec(Env{}, Feed{}, body)
	if err != nil || len(res.Ranges) != 2 {
		t.Fatalf("got %d ranges, %v", len(res.Ranges), err)
	}
}

func TestIpverseBots(t *testing.T) {
	body := []byte(`{"services":{"Applebot":{"website":"https://apple.com","agents":[{"name":"Applebot","pattern":"*Applebot*","purpose":"search"},
	 {"name":"Applebot-Extended","pattern":"*Applebot-Extended*","purpose":"ai-training"}],"rdns_patterns":["*.applebot.apple.com"],
	 "ipv4":["17.241.208.0/24"],"ipv6":["2a01:b740::/32"]}}}`)
	res, err := parseIpverseBots(Env{}, Feed{Name: "ipverse-crawlers"}, body)
	if err != nil || len(res.Bots) != 2 {
		t.Fatalf("bots: %d %v", len(res.Bots), err)
	}
	b := res.Bots[0]
	if b.Categories[0] != "search-engine" || b.VerifyFeeds[0] != "ipverse-crawlers-applebot" || b.VerifyDNS[0] != ".applebot.apple.com" || b.Patterns[0] != "(?i)Applebot" {
		t.Fatalf("bot: %+v", b)
	}
	if res.Bots[1].Categories[0] != "ai-training" || len(res.ChildRanges["ipverse-crawlers-applebot"]) != 2 {
		t.Fatalf("second bot / ranges: %+v %d", res.Bots[1], len(res.ChildRanges["ipverse-crawlers-applebot"]))
	}
}

func TestTrapLines(t *testing.T) {
	cases := map[string][]string{
		"file":     {"c99.php", "a b.php", "x"},
		"suffix":   {".sql.gz", ".js", ".env"},
		"contains": {"${jndi:", "<a", "../"},
	}
	want := map[string]int{"file": 1, "suffix": 2, "contains": 1}
	for param, lines := range cases {
		res, err := parseTrapLines(Env{}, Feed{Param: param}, []byte(strings.Join(lines, "\n")))
		if err != nil || len(res.Traps) != want[param] {
			t.Errorf("%s: got %+v %v", param, res.Traps, err)
		}
	}
}

func TestEmbedRecordings(t *testing.T) {
	var f Fetcher
	got, err := f.Get(context.Background(), "embed://recordings.jsonl", "", "")
	if err != nil || len(got.Body) == 0 || got.ETag == "" {
		t.Fatalf("embed fetch: %v len=%d", err, len(got.Body))
	}
	again, err := f.Get(context.Background(), "embed://recordings.jsonl", got.ETag, "")
	if err != nil || !again.NotModified {
		t.Fatalf("same ETag should be 304: %v %+v", err, again.NotModified)
	}
	res, err := parseRecordings(Env{}, Feed{}, got.Body)
	if err != nil || len(res.Fingerprints) < 200 {
		t.Fatalf("parse: %v n=%d", err, len(res.Fingerprints))
	}
}

// Every published row's JA4 must be reproducible from its JA4_r.
func TestPublishedSeedsConsistent(t *testing.T) {
	var f Fetcher
	got, err := f.Get(context.Background(), "embed://published.jsonl", "", "")
	if err != nil {
		t.Fatal(err)
	}
	res, err := parseRecordings(Env{}, Feed{}, got.Body)
	if err != nil || len(res.Fingerprints) == 0 {
		t.Fatalf("parse: %v n=%d", err, len(res.Fingerprints))
	}
	for _, line := range strings.Split(strings.TrimSpace(string(got.Body)), "\n") {
		var r struct {
			Label string `json:"label"`
			JA4   string `json:"ja4"`
			JA4R  string `json:"ja4_r"`
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		if full, _, err := fp.FromRaw(r.JA4R); err != nil || full != r.JA4 {
			t.Errorf("%s: JA4_r gives %s, row says %s (%v)", r.Label, full, r.JA4, err)
		}
	}
}
