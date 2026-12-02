package knownfp

func (x *Index) HeaderOrders(family string) [][]string {
	if x == nil {
		return nil
	}
	return x.orders[family]
}

const MinCommonHeaders = 4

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
