package main

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lilsadfoqs/azhaq/store"
	"github.com/lilsadfoqs/azhaq/types"
)

func rowDB(t *testing.T, name, payload string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	st, err := store.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	e, err := st.UpsertEntity(types.TypeURL, "http://127.0.0.1:3101/api/Deliverys", now)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := st.AddObservation(e.ID, types.Observation{Collector: "azhaq-http", Kind: "application", Payload: json.RawMessage(payload), ObservedAt: now}); err != nil {
		t.Fatal(err)
	}
	if err := st.Close(); err != nil {
		t.Fatal(err)
	}
	return path
}

// The detail of a failed identical-runs check names the field that differs
// and both values, each cut to 200 bytes.
func TestIdenticalRunsDetailNamesFieldAndBothValues(t *testing.T) {
	long := strings.Repeat("x", 300)
	a := rowDB(t, "a.db", `{"url":"http://127.0.0.1:3101/api/Deliverys","status":200,"title":"`+long+`"}`)
	b := rowDB(t, "b.db", `{"url":"http://127.0.0.1:3101/api/Deliverys","status":429,"title":"`+long+`"}`)
	got := diffLines(explainRows(a, b, 3))
	for _, want := range []string{"azhaq-http application http://127.0.0.1:3101/api/Deliverys", "status: old=200 new=429"} {
		if !strings.Contains(got, want) {
			t.Errorf("detail %q lacks %q", got, want)
		}
	}
	if strings.Contains(got, "title") {
		t.Errorf("detail %q names a field that is the same in both", got)
	}

	// Cut to 200 bytes (plus the ellipsis) on each side.
	c := rowDB(t, "c.db", `{"url":"http://127.0.0.1:3101/api/Deliverys","title":"`+long+`"}`)
	d := rowDB(t, "d.db", `{"url":"http://127.0.0.1:3101/api/Deliverys","title":"y`+long+`"}`)
	got = diffLines(explainRows(c, d, 3))
	if !strings.Contains(got, "old=\""+strings.Repeat("x", 199)+"…") || !strings.Contains(got, "new=\"y"+strings.Repeat("x", 198)+"…") {
		t.Errorf("values not cut to 200 bytes: %q", got)
	}
	if strings.Contains(got, strings.Repeat("x", 201)) {
		t.Errorf("a value is longer than 200 bytes: %q", got)
	}
}

// A cookie or an authorization value never reaches the detail: not as a field
// of the row, and not as a header written inside a value.
func TestIdenticalRunsDetailKeepsCredentialsOut(t *testing.T) {
	a := rowDB(t, "a.db", `{"url":"http://127.0.0.1:3101/api/Deliverys","cookie":"sid=aaa111","note":"Set-Cookie: token=aaa222; Path=/ ok"}`)
	b := rowDB(t, "b.db", `{"url":"http://127.0.0.1:3101/api/Deliverys","cookie":"sid=bbb111","note":"Set-Cookie: token=bbb222; Path=/ ok"}`)
	got := diffLines(explainRows(a, b, 3))
	for _, leak := range []string{"aaa111", "bbb111", "aaa222", "bbb222"} {
		if strings.Contains(got, leak) {
			t.Errorf("detail %q holds the credential %q", got, leak)
		}
	}
	for _, want := range []string{"cookie: old=(redacted) new=(redacted)", "note:"} {
		if !strings.Contains(got, want) {
			t.Errorf("detail %q lacks %q", got, want)
		}
	}
	if got := scrubCreds("headers", `{"Authorization":"Bearer abc.def"}`); strings.Contains(got, "abc.def") {
		t.Errorf("authorization value kept: %q", got)
	}
}
