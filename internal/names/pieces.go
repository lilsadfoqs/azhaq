package names

import (
	"cmp"
	"fmt"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// How many names put together from pieces are asked for in one round, a
// choice. With a fifth of the names of twelve domains hidden, the first 20,000
// of each brought back 232 of the 531 that no word list has, and all others
// together 29 more.
const pieceRound = 20000

var reDigits = regexp.MustCompile(`\d+`)

// pieces puts the pieces of the names that are there together anew, the most
// likely first: the numbers beside those seen; what several names of a zone
// begin or end with, before or after every piece; the names of one zone in
// another.
func (r *Run) pieces() []string {
	r.mu.Lock()
	defer r.mu.Unlock()
	zones, labels, base := map[string][]string{}, map[string]int{}, map[string]int{}
	ends := func(l string, f func(head, tail string)) {
		for i := range l {
			if l[i] == '-' && i > 0 && i < len(l)-1 {
				f(l[:i], l[i+1:])
			}
		}
	}
	for n := range r.there {
		l, zone, _ := strings.Cut(n, ".")
		zones[zone] = append(zones[zone], l)
		labels[l]++
		base[l]++
		ends(l, func(head, tail string) { base[head]++; base[tail]++ })
	}
	score := map[string]int{}
	add := func(l, zone string, n int) {
		if name := l + "." + zone; len(l) < 64 && r.by[name] == nil {
			score[name] += n
		}
	}
	for zone, here := range zones {
		if z := r.zones[zone]; z != nil && z.any {
			continue // it answers any name
		}
		heads, tails := map[string]int{}, map[string]int{}
		for _, l := range here {
			ends(l, func(head, tail string) { heads[head]++; tails[tail]++ })
			for _, m := range reDigits.FindAllStringIndex(l, -1) {
				if n, _ := strconv.Atoi(l[m[0]:m[1]]); m[1]-m[0] < 4 {
					for k := max(0, n-3); k <= n+3; k++ {
						add(l[:m[0]]+fmt.Sprintf("%0*d", m[1]-m[0], k)+l[m[1]:], zone, 1e6)
					}
				}
			}
		}
		for b, n := range base {
			for h, k := range heads {
				if k > 1 {
					add(h+"-"+b, zone, k*n)
				}
			}
			for t, k := range tails {
				if k > 1 {
					add(b+"-"+t, zone, k*n)
				}
			}
		}
		if len(here) > 2 {
			for l, n := range labels {
				add(l, zone, 3*n)
			}
		}
	}
	out := make([]string, 0, len(score))
	for n := range score {
		out = append(out, n)
	}
	slices.SortFunc(out, func(a, b string) int {
		return cmp.Or(cmp.Compare(score[b], score[a]), cmp.Compare(a, b))
	})
	return out[:min(len(out), pieceRound)]
}
