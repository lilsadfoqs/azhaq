package detect

import (
	_ "embed"
	"slices"
	"sync"
)

//go:embed exposures/templates.json.gz
var exposureEmbedded []byte

var (
	exposureOnce  sync.Once
	exposureIndex *index
	exposureOrder []string
	exposureUnits map[string]*Unit // template id and request path → its unit
)

func loadExposure() {
	exposureOnce.Do(func() {
		var d Data
		decodeData(exposureEmbedded, &d)
		seen := map[string]bool{}
		exposureUnits = map[string]*Unit{}
		for i := range d.Units {
			u := &d.Units[i]
			for _, p := range u.Paths {
				p = requestPath(p)
				exposureUnits[u.ID+"\x00"+p] = u
				if !seen[p] {
					seen[p] = true
					exposureOrder = append(exposureOrder, p)
				}
			}
		}
		exposureIndex = build(&d)
		release(&d)
	})
}

// ExposurePaths are the request paths of the exposure pack (templates of
// configuration, secret, backup, version-control and development files, debug
// and status pages, logs, API descriptions and directory listings), each
// once, in the order a capped run should ask them: by the severity of the
// template that names them first, then its kind (see exposures/SOURCE.md).
func ExposurePaths() []string {
	loadExposure()
	return append([]string(nil), exposureOrder...)
}

// MatchExposure returns every template of the pack whose path is r.Path and
// whose own words or patterns match the answer. A status alone is no match:
// the pack holds no unit that one could satisfy.
func MatchExposure(r Response) []Hit {
	loadExposure()
	hits := exposureIndex.match(r)
	out := hits[:0]
	for _, h := range hits {
		if u := exposureUnits[h.Template+"\x00"+requestPath(r.Path)]; u != nil && statusAllowed(u, r.Status) {
			out = append(out, h)
		}
	}
	return out
}

// statusAllowed says a unit may hit on an answer of this status: any 2xx, and
// another status (a 403 the template reads) only when a matcher of the unit names it.
func statusAllowed(u *Unit, status int) bool {
	if status >= 200 && status < 300 {
		return true
	}
	for _, m := range u.Matchers {
		if m.Type == "status" && !m.Neg && slices.Contains(m.Status, status) {
			return true
		}
	}
	return false
}
