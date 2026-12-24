package prints

import (
	"bytes"
	"cmp"
	"compress/gzip"
	_ "embed"
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
)

//go:embed holes.json.gz
var holesData []byte

// Hole is a known hole of a product in a version. That a server has the
// version says it is likely there, not that it is: a distribution may have
// mended it without a new number.
type Hole struct {
	CVE       string
	Score     float64
	Exploited bool // known to have been used against someone
}

var holes = sync.OnceValue(func() (t map[string][][5]json.RawMessage) {
	z, err := gzip.NewReader(bytes.NewReader(holesData))
	if err != nil {
		panic(err)
	}
	if err := json.NewDecoder(z).Decode(&t); err != nil {
		panic(err)
	}
	return t
})

// Holes lists the known holes of a product, by the name Read gives it: those
// that were used first, then by score. A version of one number tells nothing.
func (s *Set) Holes(product, version string) (out []Hole) {
	v := reVersion.FindString(version)
	if !strings.Contains(v, ".") {
		return nil
	}
	seen := map[string]bool{}
	for _, id := range s.ids(product) {
		for _, h := range holes()[id] {
			var hole Hole
			var used int
			var ranges [][4]any
			var exact []string
			for i, to := range []any{&hole.CVE, &hole.Score, &used, &ranges, &exact} {
				if json.Unmarshal(h[i], to) != nil {
					return out
				}
			}
			hit := slices.ContainsFunc(exact, func(x string) bool { return compare(x, v) == 0 }) ||
				slices.ContainsFunc(ranges, func(r [4]any) bool {
					lo, hi := r[0].(string), r[2].(string)
					return (lo == "" || compare(v, lo) > 0 || r[1].(float64) == 1 && compare(v, lo) == 0) &&
						(hi == "" || compare(v, hi) < 0 || r[3].(float64) == 1 && compare(v, hi) == 0)
				})
			if hit && !seen[hole.CVE] {
				seen[hole.CVE] = true
				hole.CVE, hole.Exploited = "CVE-"+hole.CVE, used == 1
				out = append(out, hole)
			}
		}
	}
	slices.SortStableFunc(out, func(a, b Hole) int {
		if a.Exploited != b.Exploited {
			if a.Exploited {
				return -1
			}
			return 1
		}
		return cmp.Or(cmp.Compare(b.Score, a.Score), cmp.Compare(b.CVE, a.CVE))
	})
	return out
}

// CVEs are the numbers of Holes, and of those the ones that were used.
// ids are the identifiers of a product. One that the data do not name goes by
// its own name, with its maker's or without, if only one maker has such a
// product.
func (s *Set) ids(product string) []string {
	if common[strings.ToLower(product)] {
		return nil
	}
	if ids := s.cpes[strings.ToLower(product)]; len(ids) > 0 {
		return ids
	}
	if slug, ok := strings.CutSuffix(product, Plugin); ok {
		return []string{"wordpress plugin:" + strings.ReplaceAll(strings.ToLower(slug), "_", "-")}
	}
	return byName()[bare(product)]
}

// common are names that say nothing, though some product has each of them.
var common = map[string]bool{"server": true, "console": true, "login": true, "admin": true, "web": true, "api": true, "service": true, "services": true, "gateway": true, "app": true, "application": true, "core": true, "client": true, "manager": true, "portal": true, "dashboard": true, "backend": true, "frontend": true, "proxy": true, "agent": true, "home": true, "index": true, "version": true, "platform": true, "framework": true, "engine": true, "cms": true}

var reBare = regexp.MustCompile(`[^a-z0-9]`)

func bare(s string) string { return reBare.ReplaceAllString(strings.ToLower(s), "") }

var byName = sync.OnceValue(func() map[string][]string {
	names, makers := map[string][]string{}, map[string]map[string]bool{}
	for id := range holes() {
		maker, product, _ := strings.Cut(id, ":")
		if maker == "wordpress plugin" {
			continue
		}
		names[bare(maker+product)] = append(names[bare(maker+product)], id)
		if b := bare(product); b != bare(maker+product) && len(b) > 3 {
			if makers[b] == nil {
				makers[b] = map[string]bool{}
			}
			makers[b][id] = true
		}
	}
	for b, ids := range makers {
		if len(ids) == 1 && names[b] == nil {
			for id := range ids {
				names[b] = []string{id}
			}
		}
	}
	return names
})

// Named says whether a product is known by its whole name, its maker's with
// it: "Dashboard 1.2" in a title is none.
func (s *Set) Named(product string) bool {
	if len(s.ids(product)) > 0 && len(s.cpes[strings.ToLower(product)]) > 0 || strings.HasSuffix(product, Plugin) {
		return true
	}
	for _, id := range byName()[bare(product)] {
		if bare(id) == bare(product) {
			return true
		}
	}
	return false
}

// Plugin ends the name of a plugin of WordPress.
const Plugin = " (WordPress plugin)"

//go:embed plugins.txt
var plugins string

// Plugins are the plugins most sites have.
func Plugins() []string { return strings.Fields(plugins) }

func (s *Set) CVEs(product, version string) (all, used []string) {
	for _, h := range s.Holes(product, version) {
		all = append(all, h.CVE)
		if h.Exploited {
			used = append(used, h.CVE)
		}
	}
	return all, used
}

var (
	reVersion = regexp.MustCompile(`(?i)\d+(?:\.\d+)*(?:[-_.]?(?:p|rc|beta|alpha|b|m|r|sp|u|update)[-_.]?\d+|[a-z]\b)?`)
	rePiece   = regexp.MustCompile(`\d+|[a-z]+`)
)

// compare orders two versions. 1.2 is 1.2.0; 1.2-rc1 comes before 1.2, and
// 1.2p1 after it.
func compare(a, b string) int {
	x, y := rePiece.FindAllString(strings.ToLower(a), -1), rePiece.FindAllString(strings.ToLower(b), -1)
	weight := func(p []string, i int) (word, number int, text string) {
		if i >= len(p) {
			return 0, 0, ""
		}
		if n, err := strconv.Atoi(p[i]); err == nil {
			return 0, n, ""
		}
		switch p[i] {
		case "alpha", "beta", "b", "rc", "m", "pre", "dev", "snapshot":
			return -1, 0, p[i]
		}
		return 1, 0, p[i]
	}
	for i := range max(len(x), len(y)) {
		aw, an, at := weight(x, i)
		bw, bn, bt := weight(y, i)
		// A number is more than a word of a later step: 1.2.1 is more than 1.2p1.
		if aw != bw {
			if aw+bw == 1 && an+bn > 0 {
				return cmp.Compare(an, bn)
			}
			return cmp.Compare(aw, bw)
		}
		if c := cmp.Or(cmp.Compare(an, bn), cmp.Compare(at, bt)); c != 0 {
			return c
		}
	}
	return 0
}
