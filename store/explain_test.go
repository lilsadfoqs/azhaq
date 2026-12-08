package store

import (
	"reflect"
	"testing"
)

// A row that differs in one compared field is explained by that field and
// both values; a field diff leaves out (body_excerpt, asked_at) is not named.
func TestExplainNamesTheFieldThatDiffers(t *testing.T) {
	row := func(items, excerpt, at string) [][3]string {
		return [][3]string{{"azhaq-http", "application", `{"url":"http://h/api/Deliverys","status":200,"json_items":` + items +
			`,"body_excerpt":"` + excerpt + `","asked_at":"` + at + `"}`}}
	}
	d := compareRuns(t,
		run{"http://h/api/Deliverys": row("3", "AAAA", "2026-01-01T00:00:00Z")},
		run{"http://h/api/Deliverys": row("4", "BBBB", "2026-01-01T00:05:00Z")})
	got := d.Explain()
	if len(got) != 1 || got[0].URL != "http://h/api/Deliverys" || got[0].NoMatch {
		t.Fatalf("rows %+v, want one row of the url", got)
	}
	want := []FieldDiff{{Field: "json_items", Old: "3", New: "4"}}
	if !reflect.DeepEqual(got[0].Fields, want) {
		t.Errorf("fields %+v, want %+v", got[0].Fields, want)
	}
}

// A field only one run's row has is shown against Absent, and a row of a
// kind the older run lacks is said to have no match.
func TestExplainAbsentFieldAndNoMatch(t *testing.T) {
	d := compareRuns(t,
		run{"http://h/a": {{"azhaq-http", "application", `{"url":"http://h/a","status":200}`}}},
		run{"http://h/a": {
			{"azhaq-http", "application", `{"url":"http://h/a","status":200,"title":"x"}`},
			{"azhaq-js", "secrets", `{"secrets":[]}`},
		}})
	got := d.Explain()
	if len(got) != 2 {
		t.Fatalf("rows %+v, want 2", got)
	}
	by := map[string]RowDiff{got[0].Kind: got[0], got[1].Kind: got[1]}
	if f := by["application"].Fields; !reflect.DeepEqual(f, []FieldDiff{{Field: "title", Old: Absent, New: `"x"`}}) {
		t.Errorf("application fields %+v", f)
	}
	if !by["secrets"].NoMatch {
		t.Errorf("secrets row %+v, want NoMatch", by["secrets"])
	}
}
