package store

import (
	"encoding/json"
	"sort"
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
	// Fields are the compared fields that differ from the closest old row.
	// Empty with NoMatch: the older run has no row of this collector and kind.
	Fields  []FieldDiff
	NoMatch bool
}

// Explain says, for each row in NewObs, which compared fields differ from
// the closest row of the older run: the same collector, kind and url first,
// then the row sharing the most fields. Fields diff leaves out (times,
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
	var out []RowDiff
	for _, o := range d.NewObs {
		nm, ok := d.nc.stableMap(o)
		if !ok {
			out = append(out, RowDiff{Collector: o.Collector, Kind: o.Kind, NoMatch: true})
			continue
		}
		r := RowDiff{Collector: o.Collector, Kind: o.Kind, URL: str(nm["url"])}
		best, bestScore := -1, -1
		cs := byRow[o.Collector+"\x00"+o.Kind]
		for i, c := range cs {
			score := same(nm, c.m)
			if r.URL != "" && c.url == r.URL {
				score += len(nm) + len(c.m) + 1 // the same url outranks any count of shared fields
			}
			if score > bestScore {
				best, bestScore = i, score
			}
		}
		if best < 0 {
			r.NoMatch = true
		} else {
			r.Fields = fieldDiffs(cs[best].m, nm)
		}
		out = append(out, r)
	}
	return out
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
