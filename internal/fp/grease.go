package fp

import (
	"strconv"
	"strings"
)

// isGreaseSetting reports whether an HTTP/2 SETTINGS id is GREASE (0x?a?a).
// Chrome sends one randomly, which would make its Akamai string vary.
func isGreaseSetting(id uint16) bool { return id&0x0f0f == 0x0a0a }

// NormalizeAkamai strips GREASE settings from an Akamai HTTP/2 fingerprint
// ("1:65536;2:0;60010:637;...|wu|prio|pseudo") so it compares with the sniffer's.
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
