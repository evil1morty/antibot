package bots

// automaton is a byte-level Aho-Corasick matcher over lower-case keys.
type automaton struct {
	next []map[byte]int32
	fail []int32
	out  [][]int32 // key ids ending at each node (fail-chain merged)
}

func buildAutomaton(keys []string) *automaton {
	a := &automaton{next: []map[byte]int32{{}}, fail: []int32{0}, out: [][]int32{nil}}
	for id, k := range keys {
		n := int32(0)
		for i := 0; i < len(k); i++ {
			c := k[i]
			nx, ok := a.next[n][c]
			if !ok {
				nx = int32(len(a.next))
				a.next = append(a.next, map[byte]int32{})
				a.fail = append(a.fail, 0)
				a.out = append(a.out, nil)
				a.next[n][c] = nx
			}
			n = nx
		}
		a.out[n] = append(a.out[n], int32(id))
	}
	queue := make([]int32, 0, len(a.next))
	for _, nx := range a.next[0] {
		queue = append(queue, nx)
	}
	for len(queue) > 0 {
		n := queue[0]
		queue = queue[1:]
		for c, nx := range a.next[n] {
			f := a.fail[n]
			for {
				if t, ok := a.next[f][c]; ok && t != nx {
					a.fail[nx] = t
					break
				}
				if f == 0 {
					a.fail[nx] = 0
					break
				}
				f = a.fail[f]
			}
			a.out[nx] = append(a.out[nx], a.out[a.fail[nx]]...)
			queue = append(queue, nx)
		}
	}
	return a
}

// find returns the ids of keys occurring in s (may repeat).
func (a *automaton) find(s string) []int32 {
	var out []int32
	n := int32(0)
	for i := 0; i < len(s); i++ {
		c := s[i]
		for {
			if nx, ok := a.next[n][c]; ok {
				n = nx
				break
			}
			if n == 0 {
				break
			}
			n = a.fail[n]
		}
		out = append(out, a.out[n]...)
	}
	return out
}
