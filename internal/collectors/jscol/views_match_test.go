package jscol

import (
	"math/rand"
	"strings"
	"testing"
)

// matchByScan is match as it was written: a scan of the views in the order
// they were found.
func matchByScan(v *clientViews, path string) (string, bool) {
	if _, ok := v.guard[path]; ok {
		return path, true
	}
	for _, p := range v.order {
		if rest, ok := strings.CutPrefix(p, path+"/{"); ok && strings.HasSuffix(rest, "}") && !strings.Contains(rest, "/") {
			return p, true
		}
	}
	return "", false
}

// A link opens the view of its path or the first one that takes a parameter
// after it, whatever order the views came in.
func TestClientViewsMatchKeepsItsAnswers(t *testing.T) {
	parts := []string{"", "a", "b", "chatbot", "{id}", "{", "}", "{x}/y", "{a}{b}", "/", "x"}
	r := rand.New(rand.NewSource(3))
	gen := func() string {
		var segs []string
		for i := r.Intn(4); i >= 0; i-- {
			segs = append(segs, parts[r.Intn(len(parts))])
		}
		return "/" + strings.Join(segs, "/")
	}
	for n := 0; n < 500; n++ {
		v := &clientViews{guard: map[string]string{}, at: sites{}}
		var paths []string
		for i := r.Intn(12); i >= 0; i-- {
			p := gen()
			paths = append(paths, p)
			v.add(p, "")
		}
		for _, q := range append(paths, gen(), gen(), "", "/a", "/chatbot") {
			for _, path := range []string{q, strings.TrimSuffix(q, "/"), q[:max(0, strings.LastIndexByte(q, '/'))]} {
				wp, wok := matchByScan(v, path)
				gp, gok := v.match(path)
				if wp != gp || wok != gok {
					t.Fatalf("views %v, link %q: scan says %q %v, match %q %v", v.order, path, wp, wok, gp, gok)
				}
			}
		}
	}
}
