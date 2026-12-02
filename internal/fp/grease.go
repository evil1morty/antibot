package fp

import (
	"strconv"
	"strings"
)

// isGreaseSetting reports whether an HTTP/2 SETTINGS identifier is a GREASE
// value (0x?a?a). Chrome sends one with a random value on some connections,
// which would otherwise make its Akamai fingerprint vary per connection.
func isGreaseSetting(id uint16) bool { return id&0x0f0f == 0x0a0a }

// NormalizeAkamai removes GREASE settings from an Akamai HTTP/2 fingerprint
// ("1:65536;2:0;60010:637;...|wu|prio|pseudo"), so fingerprints captured
// elsewhere compare with the ones the sniffer produces.
func NormalizeAkamai(s string) string {
	parts := strings.SplitN(s, "|", 2)
	if len(parts) < 2 || parts[0] == "" {
		return s
	}
	var keep []string
	for _, kv := range strings.Split(parts[0], ";") {
		k, _, _ := strings.Cut(kv, ":")
		if n, err := strconv.ParseUint(k, 10, 16); err == nil && isGreaseSetting(uint16(n)) {
			continue
		}
		keep = append(keep, kv)
	}
	return strings.Join(keep, ";") + "|" + parts[1]
}
