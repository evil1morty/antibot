// Command uacorpus rebuilds internal/ua/testdata/matomo.jsonl and the license
// beside it from the labeled fixtures of Matomo's device-detector:
//
//	go run ./tools/uacorpus
package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

const tag = "6.5.2"

type row struct {
	UA            string `json:"ua"`
	Client        string `json:"client"`
	Version       string `json:"version"`
	Engine        string `json:"engine"`
	EngineVersion string `json:"engine_version"`
	OS            string `json:"os"`
	OSVersion     string `json:"os_version"`
	Device        string `json:"device"`
}

type fixtureFile struct {
	Name        string `json:"name"`
	DownloadURL string `json:"download_url"`
}

type fixture struct {
	UA       string `yaml:"user_agent"`
	OS       any    `yaml:"os"`
	Client   any    `yaml:"client"`
	Device   any    `yaml:"device"`
	OSFamily string `yaml:"os_family"`
}

func main() {
	out := flag.String("o", "internal/ua/testdata/matomo.jsonl", "output file")
	flag.Parse()

	// Release tarballs leave out Tests/, so list the folder and fetch each file.
	var files []fixtureFile
	if err := json.Unmarshal(get("https://api.github.com/repos/matomo-org/device-detector/contents/Tests/fixtures?ref="+tag), &files); err != nil {
		log.Fatal(err)
	}
	slices.SortFunc(files, func(a, b fixtureFile) int { return strings.Compare(a.Name, b.Name) })

	var rows []row
	seen := map[string]bool{}
	for _, file := range files {
		if !strings.HasSuffix(file.Name, ".yml") {
			continue
		}
		var fs []fixture
		if err := yaml.Unmarshal(get(file.DownloadURL), &fs); err != nil {
			log.Fatalf("%s: %v", file.Name, err)
		}
		for _, f := range fs {
			r, ok := convert(f)
			if !ok {
				continue
			}
			if k := shape(r); !seen[k] {
				seen[k] = true
				rows = append(rows, r)
			}
		}
	}

	w, err := os.Create(*out)
	if err != nil {
		log.Fatal(err)
	}
	enc := json.NewEncoder(w)
	enc.SetEscapeHTML(false)
	for _, r := range rows {
		if err := enc.Encode(r); err != nil {
			log.Fatal(err)
		}
	}
	if err := w.Close(); err != nil {
		log.Fatal(err)
	}
	license := filepath.Join(filepath.Dir(*out), "LICENSE.matomo")
	if err := os.WriteFile(license, get("https://raw.githubusercontent.com/matomo-org/device-detector/"+tag+"/LICENSE"), 0o644); err != nil {
		log.Fatal(err)
	}
	fmt.Printf("%d rows written to %s\n", len(rows), *out)
}

var client = &http.Client{Timeout: time.Minute}

func get(url string) []byte {
	resp, err := client.Get(url)
	if err != nil {
		log.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		log.Fatalf("%s: %s", url, resp.Status)
	}
	b, err := io.ReadAll(resp.Body)
	if err != nil {
		log.Fatal(err)
	}
	return b
}

func convert(f fixture) (row, bool) {
	c, o, d := field(f.Client), field(f.OS), field(f.Device)
	r := row{UA: f.UA, Client: c["name"], Version: c["version"], Engine: c["engine"], EngineVersion: c["engine_version"],
		OS: f.OSFamily, OSVersion: o["version"], Device: d["type"]}
	// Smart TVs disguise their tokens on purpose (Andr0id, Chr0me, a frozen OPR/46).
	if !strings.HasPrefix(r.UA, "Mozilla/5.0") || r.Client == "" || r.Device == "tv" {
		return r, false
	}
	switch {
	case r.OS == "iOS":
		return r, major(r.OSVersion) >= 13
	case r.Engine == "Blink", r.Engine == "ArkWeb":
		return r, major(r.EngineVersion) >= 80
	case r.Engine == "Gecko":
		return r, major(r.EngineVersion) >= 78
	case r.Engine == "WebKit":
		return r, major(r.EngineVersion) >= 605
	case r.Engine == "Edge", r.Engine == "Trident":
		return r, true // kept so the parser never mistakes them for an engine it fingerprints
	}
	return r, false
}

// Most fixtures differ only in version digits or device model. Two rows count
// as the same when they share product tokens and platform words, so a model
// name like "MiPad" still makes its own row.
var (
	product  = regexp.MustCompile(`([A-Za-z][A-Za-z_]*)/\d`)
	platform = regexp.MustCompile(`(?i)iphone|ipad|ipod|mac os x|macintosh|windows|linux|x11|mobile|android|cros|tablet|; wv\)`)
)

func shape(r row) string {
	var names []string
	for _, m := range product.FindAllStringSubmatch(r.UA, -1) {
		names = append(names, m[1])
	}
	slices.Sort(names)
	return strings.Join([]string{r.Client, r.OS, r.Device, strings.Join(slices.Compact(names), ","),
		strings.ToLower(strings.Join(platform.FindAllString(r.UA, -1), ","))}, "|")
}

func field(v any) map[string]string {
	out := map[string]string{}
	m, _ := v.(map[string]any)
	for k, x := range m {
		switch x := x.(type) {
		case string:
			out[k] = x
		case int, float64:
			out[k] = fmt.Sprint(x)
		}
	}
	return out
}

func major(v string) int {
	n, _ := strconv.Atoi(strings.SplitN(v, ".", 2)[0])
	return n
}
