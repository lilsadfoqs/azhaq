package advisory

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestListedVersionAndUnknownRange(t *testing.T) {
	aff := Affected{Versions: []string{"2"}, Ranges: []Range{{Events: []Event{{Introduced: "1"}, {Fixed: "3"}}}}}
	st, _, _, fix := affectedDetails(aff, "2")
	if st != stateIn || fix != "3" {
		t.Fatalf("%v, %q", st, fix)
	}
	l := leadFor(Service{Version: "2"}, Advisory{}, Affected{})
	if l.Label != LabelConditional || !strings.Contains(l.Remediation("").Text(), "could not be compared") {
		t.Fatal(l)
	}
}

func TestLegacyAdvisoryHasNoFixClause(t *testing.T) {
	var lead Lead
	if err := json.Unmarshal([]byte(`{"affected_range":"<3","advisories":[{"id":"old","range":"<3"}]}`), &lead); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(lead.Remediation("").Text(), "fixed in") || lead.Advisories[0].FixedIn != nil {
		t.Fatal(lead)
	}
	empty := ""
	lead.FixedIn = &empty
	if !strings.Contains(lead.Remediation("").Text(), "fixed in not specified") {
		t.Fatal(lead)
	}
}

func TestFixBelongsToMatchingInterval(t *testing.T) {
	r := Range{Events: []Event{{Introduced: "0"}, {Fixed: "1"}, {Introduced: "2"}, {Fixed: "4"}, {Introduced: "5"}}}
	for v, want := range map[string]string{"0.5": "1", "2.5": "4", "5.5": ""} {
		state, _, fix := evalRange(r, v)
		if state != stateIn || fix != want {
			t.Errorf("version %s: state %v, fix %q, want %q", v, state, fix, want)
		}
	}
}
