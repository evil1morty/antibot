package feeds

import (
	"archive/tar"
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"path"
	"strings"

	"antibot/internal/ipset"
)

// GeoRange is an IP range of one country.
type GeoRange struct {
	R  ipset.Range
	CC string
}

// TZCountry maps an IANA time zone to a country.
type TZCountry struct{ TZ, CC string }

func init() {
	parsers["geo-tar"] = parseGeoTar
	parsers["zonetab"] = parseZoneTab
	parsers["tz-backward"] = parseTZBackward
}

// parseGeoTar reads a country-blocks archive: ipverse geo-ip-blocks
// (country/<cc>/<cc>.json) or ipdeny (<cc>.zone CIDR lines).
func parseGeoTar(_ Env, f Feed, body []byte) (Result, error) {
	var res Result
	tr := tar.NewReader(bytes.NewReader(body))
	for {
		h, err := tr.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return res, err
		}
		if h.Typeflag != tar.TypeReg || h.Size > 32<<20 {
			continue
		}
		base := path.Base(h.Name)
		switch {
		case f.Param == "ipverse" && strings.HasSuffix(base, ".json"):
			var c struct {
				CountryCode string `json:"countryCode"`
				Prefixes    struct {
					IPv4 []string `json:"ipv4"`
					IPv6 []string `json:"ipv6"`
				} `json:"prefixes"`
			}
			if json.NewDecoder(tr).Decode(&c) != nil || len(c.CountryCode) != 2 {
				continue
			}
			cc := strings.ToUpper(c.CountryCode)
			for _, p := range append(c.Prefixes.IPv4, c.Prefixes.IPv6...) {
				if r, ok := ipset.Parse(p); ok {
					res.Geo = append(res.Geo, GeoRange{r, cc})
				}
			}
		case f.Param == "ipdeny" && strings.HasSuffix(base, ".zone"):
			cc := strings.ToUpper(strings.TrimSuffix(base, ".zone"))
			if len(cc) != 2 {
				continue
			}
			sc := bufio.NewScanner(tr)
			for sc.Scan() {
				if r, ok := ipset.Parse(sc.Text()); ok {
					res.Geo = append(res.Geo, GeoRange{r, cc})
				}
			}
		}
	}
	if len(res.Geo) == 0 {
		return res, errors.New("no country ranges found")
	}
	return res, nil
}

// parseZoneTab reads IANA zone1970.tab: "CC[,CC...]\tcoords\tZone\t...".
func parseZoneTab(_ Env, _ Feed, body []byte) (Result, error) {
	var res Result
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		ln := sc.Text()
		if strings.HasPrefix(ln, "#") {
			continue
		}
		fs := strings.Split(ln, "\t")
		if len(fs) < 3 {
			continue
		}
		for _, cc := range strings.Split(fs[0], ",") {
			if len(cc) == 2 {
				res.TZ = append(res.TZ, TZCountry{fs[2], strings.ToUpper(cc)})
			}
		}
	}
	return res, sc.Err()
}

// parseTZBackward reads IANA "backward" ("Link TARGET ALIAS") as alias ->
// target rows with CC "=" (resolved through the target when loading).
func parseTZBackward(_ Env, _ Feed, body []byte) (Result, error) {
	var res Result
	sc := bufio.NewScanner(bytes.NewReader(body))
	for sc.Scan() {
		fs := strings.Fields(sc.Text())
		if len(fs) >= 3 && fs[0] == "Link" {
			res.TZ = append(res.TZ, TZCountry{TZ: fs[2], CC: "=" + fs[1]})
		}
	}
	return res, sc.Err()
}
