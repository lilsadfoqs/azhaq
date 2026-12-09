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

// A row whose url no row of the older run has is a row the older run lacks:
// it is not set against the row of another URL, whose url, hops and item count
// would read as a different answer of the same URL.
func TestExplainDoesNotPairARowWithAnotherURLsRow(t *testing.T) {
	row := func(u, items string) [][3]string {
		return [][3]string{{"azhaq-http", "application", `{"url":"` + u + `","final_url":"` + u + `","status":200,"json_items":` + items +
			`,"hops":[{"status":200,"url":"` + u + `"}]}`}}
	}
	d := compareRuns(t,
		run{"http://h/api/Deliverys": nil, "http://h/api/Feedbacks": row("http://h/api/Feedbacks", "8")},
		run{"http://h/api/Deliverys": row("http://h/api/Deliverys", "3"), "http://h/api/Feedbacks": row("http://h/api/Feedbacks", "8")})
	got := d.Explain()
	if len(got) != 1 || got[0].URL != "http://h/api/Deliverys" || !got[0].NoMatch || len(got[0].Fields) != 0 {
		t.Fatalf("rows %+v, want one row of /api/Deliverys the older run lacks", got)
	}
}

// A row of an answer stored on an entity of another URL is named with the
// entity it is on.
func TestExplainNamesTheEntityOfARowOfAnotherURL(t *testing.T) {
	feedbacks := [][3]string{{"azhaq-http", "application", `{"url":"http://h/api/Feedbacks","status":200,"json_items":8}`}}
	d := compareRuns(t,
		run{"http://h/api/Deliverys": nil},
		run{"http://h/api/Deliverys": feedbacks})
	got := d.Explain()
	if len(got) != 1 || got[0].URL != "http://h/api/Feedbacks" || got[0].OnEntity != "http://h/api/Deliverys" {
		t.Fatalf("rows %+v, want the Feedbacks row on the Deliverys entity", got)
	}
	d = compareRuns(t,
		run{"http://h/api/Deliverys": nil},
		run{"http://h/api/Deliverys": {{"azhaq-http", "application", `{"url":"http://h/api/Deliverys","status":200}`}}})
	if got := d.Explain(); len(got) != 1 || got[0].OnEntity != "" {
		t.Fatalf("rows %+v, want a row on its own URL's entity with no OnEntity", got)
	}
}

// A row the older run lacks for a URL says what the older run holds on that
// URL instead: the failed request, the skip, or an answer of another URL.
func TestExplainSaysWhatTheOlderRunHoldsOnTheURL(t *testing.T) {
	answer := [][3]string{{"azhaq-http", "application", `{"url":"http://h/api/Deliverys","status":200}`}}
	for name, c := range map[string]struct {
		older [][3]string
		want  []string
	}{
		"error":   {[][3]string{{"azhaq-http", "error", `{"error":"read tcp: timeout"}`}}, []string{"azhaq-http error: read tcp: timeout"}},
		"skipped": {[][3]string{{"azhaq-http", "skipped", `{"skipped":"held by the catch-all rule"}`}}, []string{"azhaq-http skipped: held by the catch-all rule"}},
		"another URL's answer": {[][3]string{{"azhaq-http", "application", `{"url":"http://h/api/Feedbacks","status":200}`}},
			[]string{"azhaq-http application of http://h/api/Feedbacks"}},
		"nothing": {nil, nil},
	} {
		d := compareRuns(t, run{"http://h/api/Deliverys": c.older}, run{"http://h/api/Deliverys": answer})
		got := d.Explain()
		if len(got) != 1 || !reflect.DeepEqual(got[0].Older, c.want) {
			t.Errorf("%s: rows %+v, want Older %v", name, got, c.want)
		}
	}
}
