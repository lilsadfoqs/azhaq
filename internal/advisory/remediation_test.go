package advisory

import "testing"

func TestFixBelongsToMatchingInterval(t *testing.T) {
	r := Range{Events: []Event{{Introduced: "0"}, {Fixed: "1"}, {Introduced: "2"}, {Fixed: "4"}, {Introduced: "5"}}}
	for v, want := range map[string]string{"0.5": "1", "2.5": "4", "5.5": ""} {
		state, _, fix := evalRange(r, v)
		if state != stateIn || fix != want {
			t.Errorf("version %s: state %v, fix %q, want %q", v, state, fix, want)
		}
	}
}
