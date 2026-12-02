package knownfp

// HeaderOrders returns the distinct recorded header orders of real
// browsers of an engine family ("chromium", "gecko").
func (x *Index) HeaderOrders(family string) [][]string {
	if x == nil {
		return nil
	}
	return x.orders[family]
}

// MinCommonHeaders is how many headers must be shared with a reference order
// before relative order is judged at all.
const MinCommonHeaders = 4

// OrderConsistent reports whether observed agrees with at least one
// reference order: every header present in both appears in the same
// relative order. Headers missing from either side are ignored, so request
// types (navigation vs fetch) and headers added by proxies don't matter.
// With no references, or too few shared headers, it returns true.
func OrderConsistent(observed []string, refs [][]string) bool {
	if len(refs) == 0 {
		return true
	}
	judged := false
	for _, ref := range refs {
		pos := make(map[string]int, len(ref))
		for i, h := range ref {
			if _, dup := pos[h]; !dup {
				pos[h] = i
			}
		}
		last, common, ok := -1, 0, true
		seen := map[string]bool{}
		for _, h := range observed {
			p, in := pos[h]
			if !in || seen[h] {
				continue
			}
			seen[h] = true
			common++
			if p < last {
				ok = false
			}
			last = p
		}
		if common < MinCommonHeaders {
			continue
		}
		judged = true
		if ok {
			return true
		}
	}
	return !judged
}
