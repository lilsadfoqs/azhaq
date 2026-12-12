package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/hunt"
	"github.com/lilsadfoqs/azhaq/types"
)

func TestAdvisoryRemediationInReports(t *testing.T) {
	records := []advisory.IndexVuln{
		{ID: "ONE", Ranges: []string{"[1|3)"}},
		{ID: "TWO", Ranges: []string{"[0|1)", "[2|4)"}, Needs: []advisory.Need{{Name: "feature", Quote: "feature enabled"}}},
		{ID: "THREE", Ranges: []string{"[1|2]"}},
	}
	for i, record := range records {
		ix := advisory.NewIndex(advisory.IndexMeta{Names: map[string][]string{"widget": {"vendor:widget"}}}, []advisory.IndexProduct{{CPE: "vendor:widget", Vulns: []advisory.IndexVuln{record}}})
		leads, err := advisory.MatchIndex([]advisory.Service{{Product: "widget", Version: "2", Host: "example.invalid", Port: 80}}, ix)
		if err != nil || len(leads) != 1 {
			t.Fatalf("%s: %v %v", record.ID, leads, err)
		}
		raw, err := json.Marshal(advisory.Group(leads)[0])
		if err != nil {
			t.Fatal(err)
		}
		set, _, _ := listenerRecords([]types.StoredObservation{{Observation: types.Observation{Collector: "azhaq-advisories", Kind: "advisory", Payload: raw}}}, "")
		if len(set.Findings) != 0 || len(set.Identifications) != 1 {
			t.Fatalf("%s: %+v", record.ID, set)
		}
		rows := hunt.ListenerRows(listenersOf(set), "w.db")
		rendered, err := json.Marshal(rows[0])
		if err != nil {
			t.Fatal(err)
		}
		fix := []string{"3", "4", ""}[i]
		condition := "none stated in the record"
		if i == 1 {
			condition = "feature enabled"
		}
		for _, line := range []string{string(rendered), string(findingsJSONL(set))} {
			for _, want := range []string{`"fixed_in":"` + fix + `"`, `"open_preconditions":[`, `"affected_range":`, condition} {
				if !strings.Contains(line, want) {
					t.Errorf("%s missing %q: %s", record.ID, want, line)
				}
			}
		}
		if fix == "" {
			fix = "not specified"
		}
		for _, line := range []string{fmt.Sprint(rows[0].Reasons), string(findingsMarkdown(set))} {
			if !strings.Contains(line, "fixed in "+fix) || !strings.Contains(line, condition) {
				t.Errorf("%s: %s", record.ID, line)
			}
		}
	}
}
