package main

import (
	"github.com/lilsadfoqs/azhaq/internal/hunt"
	"github.com/lilsadfoqs/azhaq/internal/verify"
)

// ceilRecords takes the severity of every record through internal/hunt's
// table, so report -findings, export, hunt and the run's counts rate one row
// the same, and says on a row one read proved what that read left untested.
func ceilRecords(set *findingSet) {
	for _, list := range []*[]findingRecord{&set.Findings, &set.Identifications, &set.Leads} {
		for i := range *list {
			r := &(*list)[i]
			r.Severity = hunt.Cap(r.Label, r.Kind, r.Severity)
			r.NotTested = hunt.NotTested(r.Label, r.Kind)
		}
	}
}

// ceilResults is the same for the verify results a run prints and stores.
func ceilResults(rs []verify.Result) {
	for i := range rs {
		rs[i].Severity = hunt.Cap(rs[i].Label, rs[i].Kind, rs[i].Severity)
	}
}
