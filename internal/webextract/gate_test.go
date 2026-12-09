package webextract

import (
	"math/rand"
	"strings"
	"testing"
)

// A gate never refuses a text its pattern matches: random code made of the
// pieces the patterns are made of, and of the near misses of each.
func TestGatesNeverRefuseAMatch(t *testing.T) {
	pieces := []string{"n.u=", "n.u =", "n.u\n=", "x.u(", "e.p=", "e.p =\"/\"", "a.u=function(e){return ", "a.u=e=>", "u=", ".u", ".p", "=", "(", ")", ".", "connect", "\f", " ", "\t", "\n", "a", "Z", "9", "$", "_", "é", "\"", ";", ","}
	r := rand.New(rand.NewSource(11))
	gates := []struct {
		name string
		re   *lazyRegexp
	}{{"chunkFnV5", chunkFnV5}, {"publicPath", publicPath}}
	hit := map[string]int{}
	for n := 0; n < 30000; n++ {
		var b strings.Builder
		for i := r.Intn(14); i >= 0; i-- {
			b.WriteString(pieces[r.Intn(len(pieces))])
		}
		s := b.String()
		for _, g := range gates {
			if g.re.get().MatchString(s) {
				hit[g.name]++
				if !g.re.gate(s) {
					t.Fatalf("%s matches %q and its gate refuses it", g.name, s)
				}
			}
		}
	}
	for _, g := range gates {
		if hit[g.name] < 50 {
			t.Errorf("%s: only %d of the random texts match; the test says too little", g.name, hit[g.name])
		}
	}
	for _, g := range gates {
		if g.re.gate("var a=function(){return 1};") {
			t.Errorf("%s: its gate lets plain code through", g.name)
		}
	}
}
