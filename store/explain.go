package store

import (
	"encoding/json"
	"sort"

	"github.com/lilsadfoqs/azhaq/internal/normalize"
	"github.com/lilsadfoqs/azhaq/types"
)

// FieldDiff is one field of a row as diff compares it, in the two runs. A
// value is JSON; Absent is written for a field the run's row lacks.
type FieldDiff struct {
	Field string
	Old   string
	New   string
}

// Absent stands for a field a row does not have.
const Absent = "(absent)"

// RowDiff is a row the newer run has that the older lacks (one of
// Diff.NewObs), set against the row of the older run it most resembles.
type RowDiff struct {
	Collector string
	Kind      string
	// URL is the row's url, when it has one.
	URL string
	// OnEntity is the URL entity the newer run stores the row on, when the
	// row's url names another URL: a row that holds another URL's answer.
	OnEntity string
	// Fields are the compared fields that differ from the closest old row.
	// Empty with NoMatch: the older run has no row of this collector and kind.
	Fields  []FieldDiff
	NoMatch bool
	// Older are the rows the older run holds on the same URL entity, when
	// NoMatch is set for an answer of a URL: what the run has in its place
	// ("azhaq-http error: ...", "azhaq-http skipped: ...", or an answer whose
	// url is another URL's).
	Older []string
}

// Explain says, for each row in NewObs, which compared fields differ from
// the closest row of the older run: the same collector, kind and url first,
// then, for a row with no url, the row sharing the most fields. A row whose
// url no older row of its kind has is NoMatch: it is a row the older run lacks,
// not a changed row of another URL. Fields diff leaves out (times,
// bodies, timings) are not compared here either, so what it names is what
// made the rows differ.
func (d Diff) Explain() []RowDiff {
	type cand struct {
		m   map[string]any
		url string
	}
	byRow := map[string][]cand{}
	for _, o := range d.oldObs {
		if !comparable(o) {
			continue
		}
		if m, ok := d.oc.stableMap(o); ok {
			k := o.Collector + "\x00" + o.Kind
			byRow[k] = append(byRow[k], cand{m, str(m["url"])})
		}
	}
	older := map[string][]string{} // identity of a URL entity → its rows in the older run
	for _, o := range d.oldObs {
		if e, ok := d.oldEnt[o.EntityID]; ok && e.Type == types.TypeURL {
			k := normalize.Identity(e.Key, d.nc.perVisit)
			older[k] = append(older[k], d.describeOld(o))
		}
	}
	var out []RowDiff
	for _, o := range d.NewObs {
		nm, ok := d.nc.stableMap(o)
		if !ok {
			out = append(out, RowDiff{Collector: o.Collector, Kind: o.Kind, NoMatch: true})
			continue
		}
		r := RowDiff{Collector: o.Collector, Kind: o.Kind, URL: str(nm["url"])}
		if e, ok := d.newEnt[o.EntityID]; ok && ownURLRow(o) && e.Type == types.TypeURL && r.URL != "" && normalize.Identity(e.Key, d.nc.perVisit) != r.URL {
			r.OnEntity = e.Key
		}
		best, bestScore := -1, -1
		cs := byRow[o.Collector+"\x00"+o.Kind]
		for i, c := range cs {
			if r.URL != "" && c.url != r.URL {
				continue // a row of another URL is not this row, changed
			}
			if score := same(nm, c.m); score > bestScore {
				best, bestScore = i, score
			}
		}
		if best < 0 {
			r.NoMatch = true
			if e, ok := d.newEnt[o.EntityID]; ok && ownURLRow(o) {
				r.Older = older[normalize.Identity(e.Key, d.nc.perVisit)]
			}
		} else {
			r.Fields = fieldDiffs(cs[best].m, nm)
		}
		out = append(out, r)
	}
	return out
}

// describeOld is an older row as one phrase: its collector and kind, with
// what an error or a skip says, or the url of an answer of another URL.
func (d Diff) describeOld(o types.StoredObservation) string {
	out := o.Collector + " " + o.Kind
	m, ok := d.oc.stableMap(o)
	if !ok {
		return out
	}
	for _, k := range []string{"error", "skipped"} {
		if s := str(m[k]); s != "" {
			return out + ": " + s[:min(len(s), 160)]
		}
	}
	if u := str(m["url"]); u != "" && ownURLRow(o) {
		if e, ok := d.oldEnt[o.EntityID]; ok && normalize.Identity(e.Key, d.nc.perVisit) != u {
			out += " of " + u
		}
	}
	return out
}

// ownURLRow says a row's url is the URL of the entity it is stored on: an
// answer or a failed request of that URL. (A row of a page lists other URLs.)
func ownURLRow(o types.StoredObservation) bool {
	return o.Collector == "azhaq-http" && (o.Kind == "application" || o.Kind == "error")
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func enc(v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		return "?"
	}
	return string(b)
}

// same counts the fields two rows share with equal values.
func same(a, b map[string]any) int {
	n := 0
	for k, av := range a {
		if bv, ok := b[k]; ok && enc(av) == enc(bv) {
			n++
		}
	}
	return n
}

func fieldDiffs(old, neu map[string]any) []FieldDiff {
	keys := map[string]bool{}
	for k := range old {
		keys[k] = true
	}
	for k := range neu {
		keys[k] = true
	}
	names := make([]string, 0, len(keys))
	for k := range keys {
		names = append(names, k)
	}
	sort.Strings(names)
	var out []FieldDiff
	for _, k := range names {
		ov, oin := old[k]
		nv, nin := neu[k]
		f := FieldDiff{Field: k, Old: Absent, New: Absent}
		if oin {
			f.Old = enc(ov)
		}
		if nin {
			f.New = enc(nv)
		}
		if f.Old != f.New {
			out = append(out, f)
		}
	}
	return out
}
