package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// searchApp answers /search differently for the hidden name "zebra" and the
// given name "q".
func searchApp(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body := "<html>" + strings.Repeat("all products ", 500)
		if r.URL.Query().Has("zebra") {
			body += strings.Repeat(" zebra stripes", 80)
		}
		fmt.Fprint(w, body+"</html>")
	}))
	t.Cleanup(srv.Close)
	return srv
}

func hiddenNameList(t *testing.T) string {
	t.Helper()
	words := []string{"zebra"}
	for i := range 40 {
		words = append(words, fmt.Sprintf("noise%d", i))
	}
	list := filepath.Join(t.TempDir(), "w.txt")
	if err := os.WriteFile(list, []byte(strings.Join(words, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return list
}

// queryParams is the params of the URL rows `query` lists, by row key.
func queryParams(t *testing.T, db string) map[string][]string {
	t.Helper()
	out, _, code := runContract(t, "query", "-db", db, "-type", "URL", "-json")
	if code != exitOK {
		t.Fatalf("query exit %d", code)
	}
	got := map[string][]string{}
	for _, r := range jsonRows(t, out) {
		var ps []string
		if l, ok := r["params"].([]any); ok {
			for _, p := range l {
				ps = append(ps, fmt.Sprint(p))
			}
		}
		got[fmt.Sprint(r["key"])] = ps
	}
	return got
}

// The names a search found for a URL given with a query are in the
// workspace: query lists them with the one the URL carried.
func TestParamsWithAQueryKeepsTheFoundNames(t *testing.T) {
	srv := searchApp(t)
	list := hiddenNameList(t)
	db := filepath.Join(t.TempDir(), "p.db")
	out, rep, code := runContract(t, "params", "-u", srv.URL+"/search?q=x", "-w", list, "-rate", "0", "-db", db)
	if code != exitOK {
		t.Fatalf("exit %d, notes %q", code, rep.Notes)
	}
	if rows := jsonRows(t, out); len(rows) != 1 {
		t.Fatalf("rows %v", rows)
	}
	if rep.Counts["parameters found"] != 1 {
		t.Fatalf("counts %v", rep.Counts)
	}
	got := queryParams(t, db)[srv.URL+"/search?q=x"]
	slices.Sort(got)
	if !slices.Equal(got, []string{"q", "zebra"}) {
		t.Errorf("query lists %v for the row, want [q zebra]", got)
	}
}

// Without a query the row is keyed as the observation is, and keeps working.
func TestParamsWithoutAQueryKeepsTheFoundNames(t *testing.T) {
	srv := searchApp(t)
	list := hiddenNameList(t)
	db := filepath.Join(t.TempDir(), "p.db")
	if _, rep, code := runContract(t, "params", "-u", srv.URL+"/search", "-w", list, "-rate", "0", "-db", db); code != exitOK {
		t.Fatalf("exit %d, notes %q", code, rep.Notes)
	}
	if got := queryParams(t, db)[srv.URL+"/search"]; !slices.Equal(got, []string{"zebra"}) {
		t.Errorf("query lists %v for the row, want [zebra]", got)
	}
}

// A run searches a path once; the rows of the same path with another query
// list the names too.
func TestRunParamsWithAQueryKeepsTheFoundNames(t *testing.T) {
	srv := searchApp(t)
	list := hiddenNameList(t)
	db := filepath.Join(t.TempDir(), "r.db")
	_, rep, code := runContract(t, "run", "-url", srv.URL+"/search?q=x", "-params", list, "-no-paths", "-depth", "0", "-timeout", "15s", "-db", db)
	if code != exitOK {
		t.Fatalf("exit %d, notes %q", code, rep.Notes)
	}
	got := queryParams(t, db)[srv.URL+"/search?q=x"]
	slices.Sort(got)
	if !slices.Equal(got, []string{"q", "zebra"}) {
		t.Errorf("query lists %v for the row, want [q zebra]", got)
	}
}
