package main

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/lilsadfoqs/azhaq/internal/advisory"
	"github.com/lilsadfoqs/azhaq/internal/hunt"
	"github.com/lilsadfoqs/azhaq/internal/verify"
	"github.com/lilsadfoqs/azhaq/types"
)

func TestVerifyRowsKeepProductFixAndReason(t *testing.T) {
	var obs []types.StoredObservation
	appendRow := func(kind string, v any) {
		raw, err := json.Marshal(v)
		if err != nil {
			t.Fatal(err)
		}
		collector := "azhaq-advisories"
		if kind == "verify" {
			collector = "azhaq-verify"
		}
		obs = append(obs, types.StoredObservation{Observation: types.Observation{Collector: collector, Kind: kind, Payload: raw}})
	}
	fixes := map[string]string{"first": "3", "second": "5"}
	var leads []advisory.Lead
	for product, fix := range fixes {
		leads = append(leads, advisory.Lead{Target: "example.invalid:80", Host: "example.invalid", Port: 80, Product: product, VersionSeen: "2", AdvisoryID: "shared", Label: advisory.LabelAffected, FixedIn: &fix, AffectedRange: "<" + fix, OpenPreconditions: []string{"none stated in the record"}})
	}
	for _, l := range advisory.Group(leads) {
		appendRow("advisory", l)
		r, ok := verify.AdvisoryResult(l, "")
		if !ok {
			t.Fatal(l)
		}
		r.Label, r.Precondition = verify.Conditional, "reason for "+l.Product
		appendRow("verify", r)
	}
	set, _, _ := listenerRecords(obs, "")
	if len(set.Identifications) != 2 {
		t.Fatalf("%+v", set)
	}
	for _, r := range set.Identifications {
		want := fixes[r.Product]
		if r.Remediation == nil || r.FixedIn == nil || *r.FixedIn != want || r.AffectedRange != "<"+want || strings.Join(r.OpenPreconditions, ",") != "reason for "+r.Product {
			t.Fatalf("%+v: %+v", r, r.Remediation)
		}
	}
	for _, text := range []string{string(findingsMarkdown(set)), fmt.Sprint(hunt.ListenerRows(listenersOf(set, nil), "w.db"))} {
		for product := range fixes {
			if !strings.Contains(text, "reason for "+product) {
				t.Errorf("missing %s: %s", product, text)
			}
		}
	}
}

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
		rows := hunt.ListenerRows(listenersOf(set, nil), "w.db")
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
